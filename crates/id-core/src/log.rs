// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The key log.
//!
//! An identity is a small, append-only, signed log that its owner keeps. The
//! ID is the digest of the first entry, so it never changes. Every later
//! entry names the entry before it and is signed by a rotation key that the
//! previous entry committed to by fingerprint. A rotation key is used once.
//! One kind of entry needs none: a device key adds itself on the word of an
//! outside account the log binds ([`Vouch`]).
//!
//! Two kinds of key never mix:
//!
//! - **Signing keys**, one per device, sign grants and data. They are listed
//!   in the log and have no power to change it.
//! - **Rotation keys** change the log. Each is committed in advance with a
//!   role: `device` for everyday changes, `recovery` for the recovery kit.
//!   Only a recovery key may change which recovery keys are committed, so a
//!   stolen device cannot lock the owner's kit out.
//!
//! Anyone handed the log can verify all of it offline with [`replay`]. A
//! [`Directory`] remembers what it has accepted and refuses a log that is
//! not a continuation of it.

use crate::{from_cbor, to_cbor, Digest, Error, PrincipalId, PublicKey, Signed, Signer, Timestamp};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::collections::{BTreeMap, BTreeSet};

mod error;
pub use error::LogError;

mod directory;
pub use directory::Directory;

/// The signing and hashing domain of log entries.
pub const DOMAIN: &str = "log";
/// The only entry version this crate reads and writes.
pub const VERSION: u8 = 1;
/// The longest log [`replay`] accepts.
pub const MAX_ENTRIES: usize = 4096;
/// How many entries at the end of the longest log only a recovery key may
/// sign, so that the recovery kit always has room to act.
pub const RECOVERY_ENTRIES: usize = 64;
/// The first position only a recovery key may sign at.
const FIRST_RECOVERY_ENTRY: u64 = (MAX_ENTRIES - RECOVERY_ENTRIES) as u64;

/// What kind of principal a log belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    #[serde(rename = "person")]
    Person,
    #[serde(rename = "agent")]
    Agent,
    #[serde(rename = "app")]
    App,
}

/// What a rotation key is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Role {
    /// Held by one device, for everyday changes.
    #[serde(rename = "device")]
    Device,
    /// Derived from the recovery kit.
    #[serde(rename = "recovery")]
    Recovery,
}

/// A promise that the key with this fingerprint may sign the next entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Commitment {
    #[serde(rename = "k")]
    pub key: Digest,
    #[serde(rename = "r")]
    pub role: Role,
}

impl Commitment {
    /// Commits to a device's next rotation key.
    pub fn device(key: &PublicKey) -> Self {
        Commitment {
            key: key.fingerprint(),
            role: Role::Device,
        }
    }

    /// Commits to the recovery kit's next rotation key.
    pub fn recovery(key: &PublicKey) -> Self {
        Commitment {
            key: key.fingerprint(),
            role: Role::Recovery,
        }
    }
}

/// What only the first entry carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Genesis {
    #[serde(rename = "kind")]
    pub kind: Kind,
    /// For an agent or an app: the principal that owns it.
    #[serde(rename = "ctl", default, skip_serializing_if = "Option::is_none")]
    pub controller: Option<PrincipalId>,
    /// Random bytes, so two logs never share an ID.
    #[serde(rename = "n", with = "serde_bytes")]
    pub nonce: [u8; 16],
}

/// A link to an account outside Isonomic, proved from both sides: the log
/// entry is signed by the identity, and `proof` is signed by the account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    /// Which kind of account, for example `eth`.
    #[serde(rename = "s")]
    pub scheme: String,
    /// The account, in the scheme's own encoding.
    #[serde(rename = "a", with = "serde_bytes")]
    pub subject: Vec<u8>,
    /// The account's signature over this identity's ID.
    #[serde(rename = "p", with = "serde_bytes")]
    pub proof: Vec<u8>,
}

/// Checks bindings of one scheme. The Ethereum crate provides one; this
/// crate knows no scheme itself.
pub trait BindingCheck {
    /// The scheme this checker understands.
    fn scheme(&self) -> &str;
    /// True when `binding.proof` is the account's signature over `id`.
    fn verify(&self, id: &PrincipalId, binding: &Binding) -> bool;
    /// True when `binding` is an owner's: its account agreed, when it was
    /// bound, to let devices in. A scheme with no owners keeps this answer.
    fn owns(&self, _id: &PrincipalId, _binding: &Binding) -> bool {
        false
    }
    /// True when `binding` is an owner's and `newcomer.vouch.proof` is its
    /// signature letting this device in.
    fn vouches(&self, _id: &PrincipalId, _binding: &Binding, _newcomer: &Newcomer<'_>) -> bool {
        false
    }
}

/// An outside account's word for one new device, carried by the entry that
/// adds it. What the account signs is its scheme's own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vouch {
    /// The scheme of the account, which the log binds.
    #[serde(rename = "s")]
    pub scheme: String,
    /// The account on the chain it signed for, as the scheme writes one. It
    /// is not the outside account itself, which the log's binding names.
    #[serde(rename = "a", with = "serde_bytes")]
    pub account: Vec<u8>,
    /// The last time at which the word counts.
    #[serde(rename = "exp")]
    pub deadline: Timestamp,
    /// The chain the account signed for.
    #[serde(rename = "c")]
    pub chain_id: u64,
    /// The account's signature.
    #[serde(rename = "p", with = "serde_bytes")]
    pub proof: Vec<u8>,
}

/// What an outside account has to have signed for a [`Vouch`] to hold.
#[derive(Clone, Copy, Debug)]
pub struct Newcomer<'a> {
    /// The device key the entry adds, which also signs it.
    pub key: &'a PublicKey,
    /// The rotation key the entry commits to for the device.
    pub rotation: &'a Digest,
    /// The entry's position.
    pub seq: u64,
    /// The word itself.
    pub vouch: &'a Vouch,
}

/// One change to an identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    /// Adds a signing key, with the encryption key that goes with it.
    #[serde(rename = "add")]
    AddKey {
        #[serde(rename = "k")]
        key: PublicKey,
        #[serde(rename = "e", default, skip_serializing_if = "Option::is_none")]
        enc: Option<ByteBuf>,
    },
    /// Removes a signing key.
    #[serde(rename = "remove")]
    RemoveKey(PublicKey),
    /// Binds an outside account, replacing any binding of the same scheme.
    /// It cannot appear in the first entry, because its proof signs the ID.
    #[serde(rename = "bind")]
    Bind(Binding),
    /// Drops the binding of a scheme.
    #[serde(rename = "unbind")]
    Unbind(String),
    /// Moves an agent or an app to a new owner.
    #[serde(rename = "ctl")]
    SetController(PrincipalId),
}

impl Op {
    /// Adds a signing key with no encryption key.
    pub fn add(key: PublicKey) -> Self {
        Op::AddKey { key, enc: None }
    }
}

/// The body of a log entry, before signing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    #[serde(rename = "v")]
    pub version: u8,
    #[serde(rename = "seq")]
    pub seq: u64,
    #[serde(rename = "prev", default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<Digest>,
    #[serde(rename = "gen", default, skip_serializing_if = "Option::is_none")]
    pub genesis: Option<Genesis>,
    #[serde(rename = "ops")]
    pub ops: Vec<Op>,
    /// The keys that may sign the next entry.
    #[serde(rename = "next")]
    pub next: Vec<Commitment>,
    /// When the author says the entry was written. Never goes backwards.
    #[serde(rename = "at")]
    pub at: Timestamp,
    /// The word of an outside account, in place of a committed signer.
    #[serde(rename = "vch", default, skip_serializing_if = "Option::is_none")]
    pub vouch: Option<Vouch>,
}

impl Entry {
    /// The new device and its rotation key, when this entry has the one
    /// shape an outside account can vouch for: it adds its own signer, and
    /// commits to what `before` held, in that order, then to one key more
    /// under the role `device`.
    fn newcomer(&self, before: &[Commitment], signer: &PublicKey) -> Option<Newcomer<'_>> {
        let [Op::AddKey { key, .. }] = self.ops.as_slice() else {
            return None;
        };
        let (new, kept) = self.next.split_last()?;
        let fits = key == signer
            && kept == before
            && new.role == Role::Device
            && before.iter().all(|c| c.key != new.key);
        Some(Newcomer {
            key,
            rotation: &new.key,
            seq: self.seq,
            vouch: self.vouch.as_ref().filter(|_| fits)?,
        })
    }
}

/// What a verified log says about its identity right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub id: PrincipalId,
    pub kind: Kind,
    pub controller: Option<PrincipalId>,
    /// Current signing keys, each with its encryption key if it has one.
    pub keys: BTreeMap<PublicKey, Option<Vec<u8>>>,
    /// The keys that may sign the next entry.
    pub next: Vec<Commitment>,
    /// Bound outside accounts, by scheme.
    pub bindings: BTreeMap<String, Binding>,
    /// The schemes whose bound account is an owner now: its word alone lets
    /// a device in. Only a person has any, and an entry signed by a recovery
    /// key ends them all, except those it binds itself.
    pub owners: BTreeSet<String>,
    /// The digest of the latest entry. This is what gets anchored later.
    pub head: Digest,
    pub seq: u64,
    pub at: Timestamp,
}

fn open(n: u64, signed: &Signed) -> Result<Entry, LogError> {
    signed
        .verify(DOMAIN)
        .map_err(|_| LogError::BadSignature(n))?;
    let entry: Entry = from_cbor(signed.payload()).map_err(|_| LogError::Malformed(n))?;
    if entry.version != VERSION || entry.seq != n {
        return Err(LogError::Malformed(n));
    }
    Ok(entry)
}

fn recovery_keys(next: &[Commitment]) -> BTreeSet<Digest> {
    let recovery = next.iter().filter(|c| c.role == Role::Recovery);
    recovery.map(|c| c.key).collect()
}

/// The role under which `signer` may sign after `next`. A key committed
/// under both roles acts as a recovery key, whatever the order.
fn committed_role(next: &[Commitment], signer: &Digest) -> Option<Role> {
    let mut roles = next.iter().filter(|c| c.key == *signer).map(|c| c.role);
    let first = roles.next()?;
    let recovery = first == Role::Recovery || roles.any(|r| r == Role::Recovery);
    Some(if recovery { Role::Recovery } else { first })
}

impl State {
    fn start(first: &Signed, checks: &[&dyn BindingCheck]) -> Result<Self, LogError> {
        let entry = open(0, first)?;
        let genesis = entry.genesis.clone().ok_or(LogError::BrokenChain(0))?;
        if entry.prev.is_some() {
            return Err(LogError::BrokenChain(0));
        }
        if entry.vouch.is_some() {
            return Err(LogError::NotVouched(0));
        }
        let head = first.id(DOMAIN);
        let mut state = State {
            id: PrincipalId::from_genesis(&head),
            kind: genesis.kind,
            controller: genesis.controller,
            keys: BTreeMap::new(),
            next: Vec::new(),
            bindings: BTreeMap::new(),
            owners: BTreeSet::new(),
            head,
            seq: 0,
            at: entry.at,
        };
        state.run(entry, checks)?;
        if !state.keys.contains_key(first.signer()) {
            return Err(LogError::GenesisSigner);
        }
        Ok(state)
    }

    fn step(&mut self, signed: &Signed, checks: &[&dyn BindingCheck]) -> Result<(), LogError> {
        let n = self.seq + 1;
        let entry = open(n, signed)?;
        if entry.genesis.is_some() || entry.prev != Some(self.head) || entry.at < self.at {
            return Err(LogError::BrokenChain(n));
        }
        let signer = signed.signer().fingerprint();
        let role = match (committed_role(&self.next, &signer), &entry.vouch) {
            (Some(role), None) => role,
            (None, None) => return Err(LogError::NotCommitted(n)),
            (None, Some(_)) if self.vouched(&entry, signed.signer(), checks) => Role::Device,
            (_, Some(_)) => return Err(LogError::NotVouched(n)),
        };
        if entry.next.iter().any(|c| c.key == signer) {
            return Err(LogError::Reused(n));
        }
        if role == Role::Device && recovery_keys(&entry.next) != recovery_keys(&self.next) {
            return Err(LogError::RecoveryChanged(n));
        }
        if role == Role::Device && n >= FIRST_RECOVERY_ENTRY {
            return Err(LogError::KeptForRecovery(n));
        }
        self.head = signed.id(DOMAIN);
        self.seq = n;
        self.at = entry.at;
        if role == Role::Recovery {
            self.owners.clear();
        }
        self.run(entry, checks)
    }

    /// True when an account this log binds lets the entry's signer in. Never
    /// so in a normal build: the format is a draft, for test builds with the
    /// feature `wallet-join-draft`.
    fn vouched(&self, entry: &Entry, signer: &PublicKey, checks: &[&dyn BindingCheck]) -> bool {
        let new = entry.newcomer(&self.next, signer);
        crate::WALLET_JOIN_DRAFT
            && new.is_some_and(|new| {
                let binding = self.bindings.get(&new.vouch.scheme);
                let check = checks.iter().find(|c| c.scheme() == new.vouch.scheme);
                self.owners.contains(&new.vouch.scheme)
                    && !self.keys.contains_key(new.key)
                    && entry.at <= new.vouch.deadline
                    && binding
                        .zip(check)
                        .is_some_and(|(b, c)| c.vouches(&self.id, b, &new))
            })
    }

    fn run(&mut self, entry: Entry, checks: &[&dyn BindingCheck]) -> Result<(), LogError> {
        for op in entry.ops {
            match op {
                Op::AddKey { key, enc } => {
                    if !key.has_valid_len() {
                        return Err(LogError::Malformed(entry.seq));
                    }
                    self.keys.insert(key, enc.map(ByteBuf::into_vec));
                }
                Op::RemoveKey(key) => {
                    self.keys.remove(&key);
                }
                Op::Bind(binding) => {
                    let check = checks.iter().find(|c| c.scheme() == binding.scheme);
                    let check = check.filter(|c| c.verify(&self.id, &binding));
                    let check = check.filter(|_| entry.seq > 0);
                    let check = check.ok_or(LogError::Binding(entry.seq))?;
                    self.owners.remove(&binding.scheme);
                    if self.kind == Kind::Person && check.owns(&self.id, &binding) {
                        self.owners.insert(binding.scheme.clone());
                    }
                    self.bindings.insert(binding.scheme.clone(), binding);
                }
                Op::Unbind(scheme) => {
                    self.bindings.remove(&scheme);
                    self.owners.remove(&scheme);
                }
                Op::SetController(owner) => self.controller = Some(owner),
            }
        }
        self.next = entry.next;
        Ok(())
    }
}

/// Verifies a whole log from its first entry, with nothing but the log.
pub fn replay(log: &[Signed], checks: &[&dyn BindingCheck]) -> Result<State, LogError> {
    let (first, rest) = log.split_first().ok_or(LogError::Empty)?;
    if log.len() > MAX_ENTRIES {
        return Err(LogError::TooLong);
    }
    let mut state = State::start(first, checks)?;
    for signed in rest {
        state.step(signed, checks)?;
    }
    Ok(state)
}

fn seal(entry: &Entry, signer: &dyn Signer) -> Result<Signed, LogError> {
    let payload = to_cbor(entry).map_err(|_| LogError::Malformed(entry.seq))?;
    Signed::seal(DOMAIN, payload, signer).map_err(|e| match e {
        Error::TooLarge => LogError::Malformed(entry.seq),
        _ => LogError::Signing,
    })
}

/// A log its owner can add to.
#[derive(Clone, Debug)]
pub struct Log {
    entries: Vec<Signed>,
    state: State,
}

impl Log {
    /// Starts an identity. `signer` must be one of the keys `ops` adds.
    pub fn create(
        kind: Kind,
        controller: Option<PrincipalId>,
        ops: Vec<Op>,
        next: Vec<Commitment>,
        at: Timestamp,
        signer: &dyn Signer,
    ) -> Result<Self, LogError> {
        let mut nonce = [0u8; 16];
        // The system generator failing is not a state this library can run in.
        SystemRandom::new()
            .fill(&mut nonce)
            .expect("system random generator");
        let entry = Entry {
            version: VERSION,
            seq: 0,
            prev: None,
            genesis: Some(Genesis {
                kind,
                controller,
                nonce,
            }),
            ops,
            next,
            at,
            vouch: None,
        };
        let first = seal(&entry, signer)?;
        let state = State::start(&first, &[])?;
        Ok(Log {
            entries: vec![first],
            state,
        })
    }

    /// Verifies stored entries and takes them up again.
    pub fn open(entries: Vec<Signed>, checks: &[&dyn BindingCheck]) -> Result<Self, LogError> {
        let state = replay(&entries, checks)?;
        Ok(Log { entries, state })
    }

    /// Adds an entry signed by a committed rotation key. The caller destroys
    /// that key afterwards. Nothing changes if the entry is refused.
    pub fn append(
        &mut self,
        ops: Vec<Op>,
        next: Vec<Commitment>,
        at: Timestamp,
        rotation_key: &dyn Signer,
        checks: &[&dyn BindingCheck],
    ) -> Result<&State, LogError> {
        self.add(ops, next, at, None, rotation_key, checks)
    }

    /// Adds the entry that lets a new device in on the word of an outside
    /// account this log binds. `device_key` signs it and is what it adds;
    /// `rotation` is the fingerprint of the rotation key the device brings.
    /// Nothing changes if the entry is refused, as it always is without the
    /// feature `wallet-join-draft` ([`LogError::NotVouched`]).
    pub fn append_vouched(
        &mut self,
        rotation: Digest,
        vouch: Vouch,
        at: Timestamp,
        device_key: &dyn Signer,
        checks: &[&dyn BindingCheck],
    ) -> Result<&State, LogError> {
        let ops = vec![Op::add(device_key.public_key())];
        let mut next = self.state.next.clone();
        next.push(Commitment {
            key: rotation,
            role: Role::Device,
        });
        self.add(ops, next, at, Some(vouch), device_key, checks)
    }

    fn add(
        &mut self,
        ops: Vec<Op>,
        next: Vec<Commitment>,
        at: Timestamp,
        vouch: Option<Vouch>,
        signer: &dyn Signer,
        checks: &[&dyn BindingCheck],
    ) -> Result<&State, LogError> {
        if self.entries.len() >= MAX_ENTRIES {
            return Err(LogError::TooLong);
        }
        let entry = Entry {
            version: VERSION,
            seq: self.state.seq + 1,
            prev: Some(self.state.head),
            genesis: None,
            ops,
            next,
            at,
            vouch,
        };
        let signed = seal(&entry, signer)?;
        let mut state = self.state.clone();
        state.step(&signed, checks)?;
        self.entries.push(signed);
        self.state = state;
        Ok(&self.state)
    }

    /// The signed entries, oldest first. This is what is stored and shared.
    pub fn entries(&self) -> &[Signed] {
        &self.entries
    }

    /// The identity's current state.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The identity's ID.
    pub fn id(&self) -> &PrincipalId {
        &self.state.id
    }
}
