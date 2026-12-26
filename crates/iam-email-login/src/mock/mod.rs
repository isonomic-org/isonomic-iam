// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A stand-in email login that runs in memory, for tests.
//!
//! It answers every [`Call`] the way the email login is meant to, with the
//! same limits, and never leaves the process: codes and notices go to an
//! outbox a test reads, the clock is set by hand, and its managed keys
//! live in memory and sign once each. [`MockService::save`] gives
//! everything it holds as bytes, private keys included. It is not the email
//! login: it protects nothing, and is for test accounts only.

mod join;
mod keys;
mod look;
mod members;
mod saved;
mod wallet_email;

use crate::client::{ahead, CHECKS};
use crate::{
    AccountCopy, AdmissionRecord, Answer, Call, ChallengeId, Code, Found, Refusal, Reply, Request,
    CLOCK_SKEW_SECS, CODES_PER_DAY, CODES_PER_HOUR, CODE_SECS, CODE_TRIES, MAX_BYTES, RESEND_SECS,
};
use iam_account::managed::has_managed;
use iam_account::Email;
use id_core::log::replay;
use id_core::{to_cbor, Digest, KeyAlg, PrincipalId, PublicKey, Signed, Signer, Timestamp};
use id_eth::owner_address;
use id_keys::StoredKey;
use keys::PlainKeys;
use ring::rand::SystemRandom;
use std::collections::BTreeMap;
use std::sync::Arc;

/// What a piece of mail says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailKind {
    /// A one-time code.
    Code(Code),
    /// A new computer signed in to the account.
    NewComputer,
}

/// One piece of mail the mock would have sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mail {
    pub to: String,
    pub kind: MailKind,
    pub at: Timestamp,
}

enum Stage {
    /// The code is not checked yet.
    Open,
    /// The code was right.
    Verified,
    /// A first managed key waits for the log that commits it.
    Reserved(PrincipalId, StoredKey),
}

struct Pending {
    email: String,
    device: PublicKey,
    salt: [u8; 16],
    code: Digest,
    expires_at: Timestamp,
    resend_at: Timestamp,
    tries: u8,
    stage: Stage,
}

struct Row {
    email: String,
    log: Vec<Signed>,
    managed: StoredKey,
    strict: bool,
    admissions: Vec<AdmissionRecord>,
    /// When each computer was let in on the code alone, for the daily limit.
    let_in: Vec<Timestamp>,
}

/// The mock email login. See the module text.
pub struct MockService {
    now: Timestamp,
    offline: bool,
    test_addresses_only: bool,
    store: Arc<PlainKeys>,
    rng: SystemRandom,
    made: u64,
    pending: BTreeMap<ChallengeId, Pending>,
    sent: BTreeMap<String, Vec<Timestamp>>,
    accounts: BTreeMap<PrincipalId, Row>,
    emails: BTreeMap<String, PrincipalId>,
    /// The identities whose managed key the kit took out, each with how
    /// long its key log was then and its head.
    left: BTreeMap<PrincipalId, (usize, Digest)>,
    outbox: Vec<Mail>,
    /// The calls that may come only once, by digest, with the last time
    /// the clock window takes them.
    seen: BTreeMap<Digest, Timestamp>,
    /// The addresses wallet accounts added, each with its key log.
    wallet_emails: BTreeMap<String, Vec<Signed>>,
    /// The key log a wallet account had when its address went, which an
    /// address it adds later must continue.
    wallet_logs: BTreeMap<PrincipalId, Vec<Signed>>,
}

/// The room in an account's copy that only entries taking a computer out
/// may use.
const RESERVE: usize = 8 * 1024;

/// Whether the account's copy can be sent in `room` bytes.
fn fits(copy: AccountCopy, room: usize) -> bool {
    Reply::encode(Answer::Account(copy)).is_ok_and(|bytes| bytes.len() <= room)
}

fn refuse<T>(why: Refusal) -> Result<T, Refusal> {
    Err(why)
}

/// True for an address that can be nobody's: under `.test`, or at
/// `example.com`. Both are reserved, so no mail is ever delivered there.
#[must_use]
pub fn is_test_address(email: &Email) -> bool {
    let domain = email.as_str().rsplit('@').next().unwrap_or_default();
    domain == "example.com" || domain.ends_with(".test")
}

/// What accounts and limits are kept under. Capital letters do not make
/// another address: mail to both reaches one person.
fn account_name(email: &Email) -> String {
    email.as_str().to_lowercase()
}

fn code_digest(salt: &[u8; 16], code: &str) -> Digest {
    Digest::of(
        "email-login-code",
        &[salt.as_slice(), code.as_bytes()].concat(),
    )
}

impl MockService {
    /// An empty email login whose clock reads `now`.
    pub fn new(now: Timestamp) -> Self {
        MockService {
            now,
            offline: false,
            test_addresses_only: false,
            store: Arc::new(PlainKeys::default()),
            rng: SystemRandom::new(),
            made: 0,
            pending: BTreeMap::new(),
            sent: BTreeMap::new(),
            accounts: BTreeMap::new(),
            emails: BTreeMap::new(),
            left: BTreeMap::new(),
            outbox: Vec::new(),
            seen: BTreeMap::new(),
            wallet_emails: BTreeMap::new(),
            wallet_logs: BTreeMap::new(),
        }
    }

    fn random<const N: usize>(&self) -> [u8; N] {
        // The system generator failing is not a state the mock can run in.
        let made = ring::rand::generate(&self.rng).expect("system random generator");
        made.expose()
    }

    fn new_code(&self) -> String {
        loop {
            let n = u32::from_be_bytes(self.random());
            // Drop the top of the range so every code is as likely.
            if n < 4_294_000_000 {
                return format!("{:06}", n % 1_000_000);
            }
        }
    }

    fn new_key(&mut self) -> StoredKey {
        self.made += 1;
        let label = format!("managed-{}", self.made);
        // The memory store makes P-256 keys and the label is new.
        StoredKey::generate(self.store.clone(), KeyAlg::P256, &label).expect("managed key")
    }

    /// Drops every request for a code that `keep` does not keep. A first
    /// managed key that waited for its log is destroyed unused.
    fn forget(&mut self, keep: impl Fn(&ChallengeId, &Pending) -> bool) {
        let all = std::mem::take(&mut self.pending);
        for (id, pending) in all {
            if keep(&id, &pending) {
                self.pending.insert(id, pending);
            } else if let Stage::Reserved(_, unused) = pending.stage {
                let _ = unused.destroy();
            }
        }
    }

    fn handle(&mut self, bytes: &[u8]) -> Result<Answer, Refusal> {
        if bytes.len() > MAX_BYTES {
            return refuse(Refusal::BadRequest);
        }
        let (request, device) = Request::open(bytes).map_err(|_| Refusal::BadRequest)?;
        if request.at.abs_diff(self.now) > CLOCK_SKEW_SECS {
            return refuse(Refusal::Clock);
        }
        let now = self.now;
        self.forget(|_, p| p.expires_at > now);
        self.seen.retain(|_, until| *until >= now);
        if request.call.once() {
            let both = to_cbor(&(&device, &request)).map_err(|_| Refusal::BadRequest)?;
            let digest = Digest::of("email-login-seen", &both);
            if self.seen.contains_key(&digest) {
                return refuse(Refusal::Repeated);
            }
            self.seen.insert(digest, request.at + CLOCK_SKEW_SECS);
        }
        match request.call {
            Call::Begin { email } => self.begin(&email, device),
            Call::Verify { challenge, code } => self.verify(challenge, code.text(), &device),
            Call::NewAccount { challenge, id } => self.new_account(challenge, id, &device),
            Call::Register { challenge, log } => self.register(challenge, log, &device),
            Call::Join {
                challenge,
                head,
                rotation,
                approval,
            } => self.join(challenge, head, rotation, approval, device),
            Call::Fetch { id } => self.fetch(&id, &device),
            Call::Update { log } => self.update(log, &device),
            Call::SetStrict { id, on } => self.set_strict(&id, on, &device),
            Call::AddEmail { challenge, log } => self.add_email(challenge, log, &device),
            Call::RemoveEmail { email, log } => self.remove_email(&email, log, &device),
        }
    }

    fn begin(&mut self, email: &str, device: PublicKey) -> Result<Answer, Refusal> {
        let email = Email::parse(email).map_err(|_| Refusal::BadEmail)?;
        if self.test_addresses_only && !is_test_address(&email) {
            return refuse(Refusal::TestAddressOnly);
        }
        let email = account_name(&email);
        // Lower case can be longer.
        Email::parse(&email).map_err(|_| Refusal::BadEmail)?;
        let same = |p: &Pending| p.email == email && p.device == device;
        if let Some(open) = self.pending.values().find(|p| same(p)) {
            if self.now < open.resend_at {
                return refuse(Refusal::TooSoon(open.resend_at - self.now));
            }
        }
        let times = self.sent.entry(email.clone()).or_default();
        times.retain(|t| self.now - t < 86_400);
        let in_hour = times.iter().filter(|t| self.now - **t < 3_600).count();
        if in_hour >= CODES_PER_HOUR || times.len() >= CODES_PER_DAY {
            return refuse(Refusal::TooManyCodes);
        }
        times.push(self.now);
        // A fresh code replaces the one asked for before.
        self.forget(|_, p| !same(p));
        let (code, salt) = (self.new_code(), self.random());
        let challenge = ChallengeId(self.random());
        self.pending.insert(
            challenge,
            Pending {
                email: email.clone(),
                device,
                salt,
                code: code_digest(&salt, &code),
                expires_at: self.now + CODE_SECS,
                resend_at: self.now + RESEND_SECS,
                tries: CODE_TRIES,
                stage: Stage::Open,
            },
        );
        self.outbox.push(Mail {
            to: email,
            kind: MailKind::Code(Code::parse(&code).map_err(|_| Refusal::BadRequest)?),
            at: self.now,
        });
        Ok(Answer::CodeSent {
            challenge,
            expires_in: CODE_SECS,
            resend_in: RESEND_SECS,
        })
    }

    /// The request for a code, if it is this computer's.
    fn own(&mut self, id: ChallengeId, device: &PublicKey) -> Result<&mut Pending, Refusal> {
        let pending = self.pending.get_mut(&id).ok_or(Refusal::NoChallenge)?;
        if pending.device != *device {
            return refuse(Refusal::OtherComputer);
        }
        Ok(pending)
    }

    /// The same, once its code was checked.
    fn checked(&mut self, id: ChallengeId, device: &PublicKey) -> Result<&mut Pending, Refusal> {
        let pending = self.own(id, device)?;
        match pending.stage {
            Stage::Open => refuse(Refusal::NotVerified),
            _ => Ok(pending),
        }
    }

    fn verify(
        &mut self,
        id: ChallengeId,
        code: &str,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        let pending = self.own(id, device)?;
        if code_digest(&pending.salt, code) != pending.code {
            pending.tries -= 1;
            let left = pending.tries;
            if left == 0 {
                self.forget(|other, _| *other != id);
                return refuse(Refusal::NoTriesLeft);
            }
            return refuse(Refusal::WrongCode(left));
        }
        if matches!(pending.stage, Stage::Open) {
            pending.stage = Stage::Verified;
        }
        let email = pending.email.clone();
        if let Some(log) = self.wallet_emails.get(&email) {
            let found = Found::Wallet(log.clone());
            self.forget(|other, _| *other != id);
            return Ok(Answer::Verified(found));
        }
        Ok(Answer::Verified(match self.emails.get(&email) {
            None => Found::NoAccount,
            Some(account) => Found::Account(self.copy(account)?),
        }))
    }

    fn copy(&self, id: &PrincipalId) -> Result<AccountCopy, Refusal> {
        let row = self.accounts.get(id).ok_or(Refusal::NoAccount)?;
        // Once a wallet owns the account the code alone is not enough.
        let state = replay(&row.log, CHECKS).map_err(|_| Refusal::BadLog)?;
        let owned = owner_address(&state).is_some();
        Ok(AccountCopy {
            log: row.log.clone(),
            managed: row.managed.public_key().fingerprint(),
            strict: row.strict || owned,
            admissions: row.admissions.clone(),
        })
    }

    fn new_account(
        &mut self,
        challenge: ChallengeId,
        id: PrincipalId,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        let email = self.checked(challenge, device)?.email.clone();
        if self.emails.contains_key(&email)
            || self.wallet_emails.contains_key(&email)
            || self.accounts.contains_key(&id)
        {
            return refuse(Refusal::HasAccount);
        }
        let fresh = self.new_key();
        let key = fresh.public_key().fingerprint();
        let pending = self.checked(challenge, device)?;
        let stage = std::mem::replace(&mut pending.stage, Stage::Reserved(id, fresh));
        if let Stage::Reserved(_, unused) = stage {
            // Asked twice: the key made first is never used.
            let _ = unused.destroy();
        }
        Ok(Answer::ManagedKey(key))
    }

    fn register(
        &mut self,
        challenge: ChallengeId,
        log: Vec<Signed>,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        let pending = self.checked(challenge, device)?;
        let Stage::Reserved(id, key) = &pending.stage else {
            return refuse(Refusal::NotVerified);
        };
        let (id, key) = (id.clone(), key.public_key().fingerprint());
        let email = pending.email.clone();
        let state = replay(&log, CHECKS).map_err(|_| Refusal::BadLog)?;
        let owned = owner_address(&state).is_some();
        if state.id != id || !has_managed(&state, &key) || owned {
            return refuse(Refusal::BadLog);
        }
        if ahead(state.at, 0, self.now) {
            return refuse(Refusal::Clock);
        }
        // An identity that left comes back with the log it left with or a
        // longer one, so nobody it took out comes back with an older one.
        if let Some((len, head)) = self.left.get(&id) {
            let then = log.get(..*len).and_then(|log| replay(log, CHECKS).ok());
            if then.is_none_or(|state| state.head != *head) {
                return refuse(Refusal::NotAContinuation);
            }
        }
        let copy = AccountCopy {
            log: log.clone(),
            managed: key,
            strict: false,
            admissions: Vec::new(),
        };
        if !fits(copy, MAX_BYTES - RESERVE) {
            return refuse(Refusal::TooLarge);
        }
        if !state.keys.contains_key(device) {
            return refuse(Refusal::NotAComputer);
        }
        if self.emails.contains_key(&email)
            || self.wallet_emails.contains_key(&email)
            || self.accounts.contains_key(&id)
        {
            return refuse(Refusal::HasAccount);
        }
        let Some(pending) = self.pending.remove(&challenge) else {
            return refuse(Refusal::NoChallenge);
        };
        let Stage::Reserved(id, managed) = pending.stage else {
            return refuse(Refusal::NotVerified);
        };
        self.left.remove(&id);
        self.emails.insert(pending.email.clone(), id.clone());
        self.accounts.insert(
            id,
            Row {
                email: pending.email,
                log,
                managed,
                strict: false,
                admissions: Vec::new(),
                let_in: Vec::new(),
            },
        );
        Ok(Answer::Registered)
    }
}
