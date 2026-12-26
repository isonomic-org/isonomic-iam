// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The steps a computer takes with the email login.

use crate::wire::entry_of;
use crate::{
    AccountCopy, AdmissionRecord, Answer, Approval, Call, Challenge, Code, Found, LoginError,
    Reply, Request, Service, CLOCK_SKEW_SECS,
};
use iam_account::managed::{admission_next, has_managed, Handover};
use iam_account::{Email, Reach};
use id_core::log::{BindingCheck, Commitment, Log, Op};
use id_core::{Digest, PublicKey, Signed, Signer, Timestamp};
use id_eth::{owner_address, EthBinding};

/// The checks a key log's wallet bindings are verified with.
pub(crate) const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

/// An account as the email login holds it, verified on this computer.
#[derive(Clone, Debug)]
pub struct Held {
    /// The key log, verified entry by entry.
    pub log: Log,
    /// The fingerprint of the managed key the log commits now.
    pub managed: Digest,
    /// Whether a new computer needs more than the email code: strict
    /// sign-in is on, or a wallet owns the account.
    pub strict: bool,
    /// The computers the email login says it let in.
    pub admissions: Vec<AdmissionRecord>,
}

impl Held {
    fn read(copy: AccountCopy) -> Result<Self, LoginError> {
        let log = Log::open(copy.log, CHECKS).map_err(LoginError::Log)?;
        if !has_managed(log.state(), &copy.managed) {
            return Err(LoginError::NotManaged);
        }
        Ok(Held {
            log,
            managed: copy.managed,
            strict: copy.strict,
            admissions: copy.admissions,
        })
    }
}

/// What a checked code found.
#[derive(Clone, Debug)]
pub enum Verified {
    /// No account signs in with the address. This computer's identity can
    /// become one: [`Client::new_account`], then [`Client::register`].
    NoAccount,
    /// The address signs in to this account: [`Client::join`].
    Account(Box<Held>),
}

/// This computer after the email login let it in.
#[derive(Clone, Debug)]
pub struct Joined {
    /// The account's key log, now with this computer in it.
    pub log: Log,
    /// The fingerprint of the managed key the log commits now.
    pub managed: Digest,
}

/// One computer talking to the email login. Every request is signed by its
/// device key, and nothing is signed or sent while "Only this device" is on.
pub struct Client<'a> {
    device: &'a dyn Signer,
    reach: Reach,
}

impl<'a> Client<'a> {
    /// A client for the computer whose device key is `device`.
    pub fn new(device: &'a dyn Signer, reach: Reach) -> Self {
        Client { device, reach }
    }

    fn ask(
        &self,
        service: &mut dyn Service,
        call: Call,
        at: Timestamp,
    ) -> Result<Answer, LoginError> {
        if !self.reach.email_login() {
            return Err(LoginError::OnlyThisDevice);
        }
        let request = Request::seal(call, at, self.device).map_err(LoginError::Request)?;
        let reply = service
            .call(&request)
            .map_err(|_| LoginError::Unreachable)?;
        match Reply::decode(&reply).map_err(|_| LoginError::BadAnswer)? {
            Answer::Refused(why) => Err(LoginError::Refused(why)),
            answer => Ok(answer),
        }
    }

    /// Asks for a code to be sent to `email`. Asking again for the same
    /// address sends a fresh code once [`Challenge::can_resend`] is true;
    /// the earlier code then stops working.
    pub fn begin(
        &self,
        service: &mut dyn Service,
        email: &Email,
        at: Timestamp,
    ) -> Result<Challenge, LoginError> {
        let email = email.as_str().to_string();
        match self.ask(service, Call::Begin { email }, at)? {
            Answer::CodeSent {
                challenge,
                expires_in,
                resend_in,
            } => Ok(Challenge {
                id: challenge,
                // In this computer's time, which may not be the email
                // login's.
                expires_at: at.saturating_add(expires_in),
                resend_at: at.saturating_add(resend_in),
            }),
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// Sends the code the person typed. When the address has an account,
    /// its key log is verified here before anything is returned.
    pub fn verify(
        &self,
        service: &mut dyn Service,
        challenge: &Challenge,
        code: &Code,
        at: Timestamp,
    ) -> Result<Verified, LoginError> {
        let call = Call::Verify {
            challenge: challenge.id,
            code: code.clone().into(),
        };
        match self.ask(service, call, at)? {
            Answer::Verified(Found::NoAccount) => Ok(Verified::NoAccount),
            Answer::Verified(Found::Account(copy)) => {
                Ok(Verified::Account(Box::new(Held::read(copy)?)))
            }
            Answer::Verified(Found::Wallet(entries)) => {
                let log = Log::open(entries, CHECKS).map_err(LoginError::Log)?;
                match owner_address(log.state()) {
                    Some(_) => Err(LoginError::WalletAccount(log.entries().to_vec())),
                    None => Err(LoginError::BadAnswer),
                }
            }
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// First sign-in: asks for the first managed key of the identity whose
    /// key log is `log` and returns its fingerprint. The computer then
    /// commits it with [`iam_account::managed::commit_managed_entry`] in a
    /// copy of the log and calls [`Client::register`].
    ///
    /// The log need not commit a recovery key. Without one, nothing takes the
    /// managed key out later: the email login can let computers in for as
    /// long as the account exists.
    ///
    /// The copy takes the log's place only once `register` has succeeded.
    /// When a first sign-in stops before that and is started over, it
    /// starts from the log without the entry: every attempt gets another
    /// managed key, and the ones before would stay committed for good. If
    /// only the answer to `register` was lost, [`Client::verify`] finds the
    /// account, and the log it returns is the one to keep.
    pub fn new_account(
        &self,
        service: &mut dyn Service,
        challenge: &Challenge,
        log: &Log,
        at: Timestamp,
    ) -> Result<Digest, LoginError> {
        no_owner(log)?;
        let call = Call::NewAccount {
            challenge: challenge.id,
            id: log.id().clone(),
        };
        match self.ask(service, call, at)? {
            Answer::ManagedKey(key) => Ok(key),
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// First sign-in, last step: sends the key log that now commits the
    /// managed key. Afterwards the address signs in to this identity, and
    /// [`iam_account::Account::sign_in_with_email_checked`] records it here.
    ///
    /// The log is checked first: this computer must be in it and it must
    /// commit `managed`. An identity a wallet owns does not become an email
    /// account: [`LoginError::OwnerWallet`], here and from
    /// [`Client::new_account`].
    pub fn register(
        &self,
        service: &mut dyn Service,
        challenge: &Challenge,
        log: &Log,
        managed: Digest,
        at: Timestamp,
    ) -> Result<(), LoginError> {
        self.in_log(log)?;
        if !has_managed(log.state(), &managed) {
            return Err(LoginError::NotManaged);
        }
        no_owner(log)?;
        if ahead(log.state().at, 0, at) {
            return Err(LoginError::DatedAhead);
        }
        let call = Call::Register {
            challenge: challenge.id,
            log: log.entries().to_vec(),
        };
        match self.ask(service, call, at)? {
            Answer::Registered => Ok(()),
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// Signs this computer in to the account `held`, which
    /// [`Client::verify`] found. `rotation` is the fingerprint of this
    /// computer's first rotation key. `approval` is one made by
    /// [`Client::approve`] on a computer already in the account, needed
    /// when strict sign-in is on.
    ///
    /// The entry the email login signed is accepted only if it is exactly
    /// this admission: signed by the managed key, adding this computer's
    /// device key and nothing else, committing `rotation` and the next
    /// managed key, leaving every other commitment as it was, and not dated
    /// ahead of this computer's clock.
    ///
    /// If the account's log moved on after `held` was read, the email login
    /// signs nothing and answers [`crate::Refusal::NotAContinuation`]:
    /// [`Client::verify`] with the same code reads the newer log, and the
    /// join is asked again.
    pub fn join(
        &self,
        service: &mut dyn Service,
        challenge: &Challenge,
        held: &Held,
        rotation: Digest,
        approval: Option<Signed>,
        at: Timestamp,
    ) -> Result<Joined, LoginError> {
        let call = Call::Join {
            challenge: challenge.id,
            head: held.log.state().head,
            rotation,
            approval,
        };
        let (entry, then) = match self.ask(service, call, at)? {
            Answer::Admitted { entry, managed } => (entry, managed),
            _ => return Err(LoginError::BadAnswer),
        };
        let before = held.log.state();
        let keys = Handover {
            now: held.managed,
            then,
        };
        let body = entry_of(&entry).map_err(|_| LoginError::BadAdmission)?;
        let own = self.device.public_key();
        let fresh = |key: &Digest| !before.next.iter().any(|c| c.key == *key);
        if entry.signer().fingerprint() != held.managed
            // A date far ahead would hold up every entry after it.
            || ahead(body.at, before.at, at)
            || body.ops != [Op::add(own.clone())]
            || before.keys.contains_key(&own)
            || then == rotation
            || !fresh(&then)
            || !fresh(&rotation)
            || sorted(&body.next) != sorted(&admission_next(before, keys, rotation))
        {
            return Err(LoginError::BadAdmission);
        }
        let mut entries = held.log.entries().to_vec();
        entries.push(entry);
        let log = Log::open(entries, CHECKS).map_err(LoginError::Log)?;
        Ok(Joined { log, managed: then })
    }

    /// Reads the account from the email login, to learn of computers that
    /// signed in since. `have` is the key log this computer holds; the
    /// one fetched must be the same log or a longer continuation of it.
    /// Pass the result to [`crate::notices`].
    pub fn fetch(
        &self,
        service: &mut dyn Service,
        have: &Log,
        at: Timestamp,
    ) -> Result<Held, LoginError> {
        let call = Call::Fetch {
            id: have.id().clone(),
        };
        let held = match self.ask(service, call, at)? {
            Answer::Account(copy) => Held::read(copy)?,
            _ => return Err(LoginError::BadAnswer),
        };
        let (old, new) = (have.entries(), held.log.entries());
        if !agree(old, new) {
            return Err(LoginError::Fork);
        }
        if new.len() < old.len() {
            return Err(LoginError::Behind);
        }
        Ok(held)
    }

    /// Sends the key log after this computer added to it, so the email
    /// login's copy keeps up: after signing out
    /// ([`iam_account::sign_out_entry`]), a new rotation key or a linked
    /// wallet, or after the recovery kit brought this computer in.
    /// `before` is the log as it was. This computer has to be in one of
    /// the two. A computer that no longer has the log as it was, or that is
    /// [`LoginError::Behind`]'s cause, passes the newer log as both.
    ///
    /// When the answer was lost, send the same again. A log the email login
    /// holds already is answered as before, also to a computer that signed
    /// itself out with it. After the kit took the managed key out the
    /// answer is [`crate::Refusal::NoAccount`]: it had gone through.
    ///
    /// Returns whether the email login still holds a managed key for the
    /// account. It is false after the recovery kit took the managed key
    /// out: the email login then forgot the account and its address.
    pub fn update(
        &self,
        service: &mut dyn Service,
        before: &Log,
        log: &Log,
        at: Timestamp,
    ) -> Result<bool, LoginError> {
        self.in_log(before).or_else(|_| self.in_log(log))?;
        let (old, new) = (before.entries(), log.entries());
        if new.len() < old.len() || !agree(old, new) {
            return Err(LoginError::NotThisAccount);
        }
        if ahead(log.state().at, before.state().at, at) {
            return Err(LoginError::DatedAhead);
        }
        let call = Call::Update { log: new.to_vec() };
        match self.ask(service, call, at)? {
            Answer::Updated { managed } => Ok(managed),
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// A wallet account adds the address whose code [`Client::verify`]
    /// found no account for, so that a new computer finds the account with
    /// a code. The email login keeps no key for it, and the code lets no
    /// computer in. Afterwards [`iam_account::Account::add_email`] records
    /// it here, and [`Client::update`] keeps the email login's copy of the
    /// log current.
    ///
    /// If the answer was lost, send the same again while the code lasts;
    /// later, a new code finds the account ([`LoginError::WalletAccount`])
    /// when it went through.
    ///
    /// An account that has an address already changes it for this one,
    /// and [`iam_account::Account::change_email`] records that.
    ///
    /// The email login keeps the newest log the account's computers sent,
    /// and `log` must be it or newer, so a computer taken out in a log sent
    /// there can add no address. A computer that takes another out sends
    /// `update` at once. `update` answers false while it holds no address:
    /// after [`Client::remove_email`], once no wallet owns the account, or
    /// once its log grew too large to hand to a new computer.
    ///
    /// # Errors
    ///
    /// [`LoginError::NotOwnedByWallet`] when no wallet owns the identity,
    /// and [`LoginError::NotThisAccount`] when this computer is not in it.
    pub fn add_email(
        &self,
        service: &mut dyn Service,
        challenge: &Challenge,
        log: &Log,
        at: Timestamp,
    ) -> Result<(), LoginError> {
        if owner_address(log.state()).is_none() {
            return Err(LoginError::NotOwnedByWallet);
        }
        self.in_log(log)?;
        if ahead(log.state().at, 0, at) {
            return Err(LoginError::DatedAhead);
        }
        let call = Call::AddEmail {
            challenge: challenge.id,
            log: log.entries().to_vec(),
        };
        match self.ask(service, call, at)? {
            Answer::Registered => Ok(()),
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// A wallet account removes `email`, the address it added, so a code
    /// to it finds no account any more. Returns true when this removed it,
    /// and false when the email login holds no address for the account
    /// (removed already: a lost answer asked again). Either way
    /// [`iam_account::Account::remove_email`] records it here.
    /// [`Client::update`] still keeps the email login's copy of the log
    /// current afterwards.
    ///
    /// # Errors
    ///
    /// [`LoginError::NotOwnedByWallet`] when no wallet owns the identity,
    /// and [`LoginError::NotThisAccount`] when this computer is not in the
    /// account. `Refused(HasAccount)` when the email login holds another
    /// address for it, which another computer changed it to, or it is an
    /// email account: nothing was removed.
    pub fn remove_email(
        &self,
        service: &mut dyn Service,
        email: &Email,
        log: &Log,
        at: Timestamp,
    ) -> Result<bool, LoginError> {
        if owner_address(log.state()).is_none() {
            return Err(LoginError::NotOwnedByWallet);
        }
        self.in_log(log)?;
        if ahead(log.state().at, 0, at) {
            return Err(LoginError::DatedAhead);
        }
        let call = Call::RemoveEmail {
            email: email.as_str().to_string(),
            log: log.entries().to_vec(),
        };
        match self.ask(service, call, at) {
            Ok(Answer::Updated { managed: false }) => Ok(true),
            Err(LoginError::Refused(crate::Refusal::NoAccount)) => Ok(false),
            Ok(_) => Err(LoginError::BadAnswer),
            Err(other) => Err(other),
        }
    }

    /// Turns strict sign-in on or off for the account `log` is the key log
    /// of. Returns what it now is. Afterwards
    /// [`iam_account::Account::set_strict`] records it here.
    pub fn set_strict(
        &self,
        service: &mut dyn Service,
        log: &Log,
        on: bool,
        at: Timestamp,
    ) -> Result<bool, LoginError> {
        self.in_log(log)?;
        let id = log.id().clone();
        match self.ask(service, Call::SetStrict { id, on }, at)? {
            Answer::Strict(now) => Ok(now),
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// On a computer already in the account: approves the computer whose
    /// device key is `device`, so it can join while strict sign-in is on.
    /// Nothing is sent; the approval is handed to the other computer.
    pub fn approve(
        &self,
        log: &Log,
        device: PublicKey,
        at: Timestamp,
    ) -> Result<Signed, LoginError> {
        if !self.reach.email_login() {
            return Err(LoginError::OnlyThisDevice);
        }
        self.in_log(log)?;
        let approval = Approval {
            account: log.id().clone(),
            device,
            at,
        };
        approval.seal(self.device).map_err(LoginError::Request)
    }

    fn in_log(&self, log: &Log) -> Result<(), LoginError> {
        if log.state().keys.contains_key(&self.device.public_key()) {
            Ok(())
        } else {
            Err(LoginError::NotThisAccount)
        }
    }
}

/// Whether an entry's date is further ahead than two clocks may differ,
/// and than the entry before it. Nothing can be written after it until
/// then, by any computer.
pub(crate) fn ahead(date: Timestamp, before: Timestamp, now: Timestamp) -> bool {
    date > before.max(now.saturating_add(CLOCK_SKEW_SECS))
}

/// Whether two logs hold the same entries as far as both go. An entry is
/// what was signed: the same one signed twice has two signatures.
pub(crate) fn agree(a: &[Signed], b: &[Signed]) -> bool {
    let id = |entry: &Signed| entry.id(id_core::log::DOMAIN);
    a.iter().zip(b).all(|(a, b)| a == b || id(a) == id(b))
}

fn no_owner(log: &Log) -> Result<(), LoginError> {
    match owner_address(log.state()) {
        None => Ok(()),
        Some(_) => Err(LoginError::OwnerWallet),
    }
}

fn sorted(next: &[Commitment]) -> Vec<Commitment> {
    let mut out = next.to_vec();
    out.sort();
    out
}
