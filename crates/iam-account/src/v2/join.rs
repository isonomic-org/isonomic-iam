// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A computer joins a version 2 account: on its wallet's admission, or on
//! what the email login asks for.

use super::{login_of, signed, Id, KeyLog, Signs, StepError};
use id_core::{PublicKey, Timestamp};
use id_eth::admission::{Admission, Commit, Key};
use id_eth::change::LoginChange;
use id_eth::log::{Body, Entry, Proof, Request, Signature};

/// A computer that joins: its device key, its encryption key, the ID of
/// the rotation key it commits to, and the date of the entry that adds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Newcomer {
    /// The computer's device key.
    pub device_key: PublicKey,
    /// The key the account's data is to be sealed to for it.
    pub encryption_key: Vec<u8>,
    /// The ID of its first rotation key.
    pub rotation: Id,
    /// When the entry is written.
    pub at: Timestamp,
}

impl Newcomer {
    /// Its signing key's ID.
    #[must_use]
    pub fn id(&self) -> Id {
        Key::Public(self.device_key.clone()).id()
    }
}

impl KeyLog {
    /// The entry by which a computer the account's wallet admitted adds
    /// itself, signed by its device key `device`.
    ///
    /// # Errors
    ///
    /// [`StepError::NotThisJoin`] when the admission names another computer
    /// or encryption key, or `device` is not the newcomer's key,
    /// [`StepError::NotInAccount`] when the computer is in the account
    /// already, and [`StepError::Log`] when the log would refuse the entry.
    pub fn join(
        &self,
        (admission, wallet_signature): (Admission, Vec<u8>),
        newcomer: &Newcomer,
        device: &dyn Signs,
    ) -> Result<Entry, StepError> {
        if admission.device_key != newcomer.device_key
            || admission.encryption_key != newcomer.encryption_key
            || device.public_key() != newcomer.device_key
        {
            return Err(StepError::NotThisJoin);
        }
        let body = self.body_adding(newcomer, None)?;
        let change = body.change(&self.account.contract);
        let computer = signed(&self.account, &change.struct_hash(), device)?;
        self.checked(Entry {
            body,
            proof: Proof::Admission {
                admission,
                wallet_signature,
                computer,
                approval: None,
            },
        })
    }

    /// What the email login runs once the person's code was right: its key
    /// `login` asks for the entry that adds `newcomer` and hands the login
    /// on to the key with the ID `next_login`. The request has the number
    /// `counter`, and the chain takes it until `deadline`. With the
    /// `approval` of a computer in the account ([`KeyLog::approve_join`]) it
    /// applies at once; without, it waits.
    ///
    /// # Errors
    ///
    /// [`StepError::NotThisJoin`] when `login` is not the account's login,
    /// [`StepError::NotInAccount`] when the computer is in the account
    /// already, [`StepError::Signing`] when the key store does not sign,
    /// and [`StepError::Log`] when the log would refuse the entry, for
    /// instance as the approval is not over it.
    pub fn grant(
        &self,
        newcomer: &Newcomer,
        (login, next_login): (&dyn Signs, Id),
        (counter, deadline): (u64, Timestamp),
        approval: Option<Signature>,
    ) -> Result<Request, StepError> {
        let key = Key::Public(login.public_key());
        if login_of(&self.end()?) != Some(key.id()) {
            return Err(StepError::NotThisJoin);
        }
        let at_once = approval.is_some();
        let (body, asked) =
            self.join_request(newcomer, next_login, (counter, deadline, at_once))?;
        let request = Request {
            counter,
            deadline,
            at_once,
            removed: asked.removed.clone(),
            added: asked.added,
            login: key,
            signature: signed(&self.account, &asked.struct_hash(), login)?.signature,
            approval,
        };
        self.checked(Entry {
            body,
            proof: Proof::Request(request.clone()),
        })?;
        Ok(request)
    }

    /// A computer in the account approves, before the email login signs
    /// it, the request that adds `newcomer` at once, as
    /// [`KeyLog::grant`] is to ask for it.
    ///
    /// # Errors
    ///
    /// As for [`KeyLog::grant`], but for the login.
    pub fn approve_join(
        &self,
        newcomer: &Newcomer,
        next_login: Id,
        (counter, deadline): (u64, Timestamp),
        by: &dyn Signs,
    ) -> Result<Signature, StepError> {
        let (_, asked) = self.join_request(newcomer, next_login, (counter, deadline, true))?;
        signed(&self.account, &asked.struct_hash(), by)
    }

    /// What the newcomer makes of the email login's `request`: the entry
    /// that adds it, with the login handed on to `next_login`, as it would
    /// have asked for itself.
    ///
    /// # Errors
    ///
    /// [`StepError::NotThisJoin`] when the request adds another computer or
    /// removes one, [`StepError::NotInAccount`] when the computer is in the
    /// account already, and [`StepError::Log`] when the log would refuse
    /// the entry, for instance as the login signed another one.
    pub fn asked(
        &self,
        newcomer: &Newcomer,
        next_login: Id,
        request: Request,
    ) -> Result<Entry, StepError> {
        if request.added != Some(newcomer.id()) || !request.removed.is_empty() {
            return Err(StepError::NotThisJoin);
        }
        self.checked(Entry {
            body: self.body_adding(newcomer, Some(next_login))?,
            proof: Proof::Request(request),
        })
    }

    /// The body that adds `newcomer` by the login, and what the login and
    /// an approving computer sign for it.
    fn join_request(
        &self,
        newcomer: &Newcomer,
        next_login: Id,
        (counter, deadline, at_once): (u64, Timestamp, bool),
    ) -> Result<(Body, LoginChange), StepError> {
        let body = self.body_adding(newcomer, Some(next_login))?;
        let asked = LoginChange {
            counter,
            deadline,
            at_once,
            removed: Vec::new(),
            added: Some(newcomer.id()),
            change: body.change(&self.account.contract),
        };
        Ok((body, asked))
    }

    /// The next body, with `newcomer` added and, where the login asks, the
    /// login handed on to `next_login`.
    fn body_adding(&self, newcomer: &Newcomer, next_login: Option<Id>) -> Result<Body, StepError> {
        let state = self.end()?;
        let id = newcomer.id();
        if state.encryption.contains_key(&id) {
            return Err(StepError::NotInAccount);
        }
        let mut body = self.next(&state, newcomer.at);
        body.signers.push(Key::Public(newcomer.device_key.clone()));
        if let Some(next_login) = next_login {
            let mut logins = body.next.iter_mut().filter_map(|c| match c {
                Commit::Login(fingerprint) => Some(fingerprint),
                _ => None,
            });
            match (logins.next(), logins.next()) {
                (Some(login), None) => *login = next_login,
                _ => return Err(StepError::NotThisJoin),
            }
        }
        body.next.push(Commit::Device {
            fingerprint: newcomer.rotation,
            device: id,
        });
        body.encryption.push((id, newcomer.encryption_key.clone()));
        Ok(body)
    }
}
