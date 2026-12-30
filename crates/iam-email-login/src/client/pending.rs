// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An email account's sign-out while the service may still admit this computer.

use super::{continuation, entry_of, Client, CHECKS};
use crate::{LoginError, Refusal, Service};
// Device rotations and the managed key share the device commitment role.
use iam_account::managed::has_managed as is_device_commitment;
use iam_account::{sign_out_entry, sign_out_next, AccountError};
use id_core::log::{Log, Op};
use id_core::{Digest, PublicKey, Signed, Signer, Timestamp};

/// A restricted client. It can finish leaving, never act as a signed-in
/// computer. The caller must also block other sessions and persist the
/// intent across restarts. Dropping this value does not finish sign-out.
#[must_use]
pub struct PendingSignOut<'log> {
    device: PublicKey,
    committed: &'log mut Log,
    rotation: Digest,
    // The last verified service copy and the exact proposal sent against it.
    attempt: Option<(Log, Log)>,
}

impl Client<'_> {
    /// After the account's sign-out guard allows leaving, surrender the
    /// active client. Supply the last acknowledged log and this computer's
    /// rotation fingerprint from local key storage. The log alone cannot
    /// tell which computer owns a rotation key. Nothing is signed here.
    pub fn pending_sign_out<'log>(
        self,
        committed: &'log mut Log,
        rotation: Digest,
    ) -> PendingSignOut<'log> {
        PendingSignOut {
            device: self.device.public_key(),
            committed,
            rotation,
            attempt: None,
        }
    }
}

impl PendingSignOut<'_> {
    /// Try once and retry one competing update. On any error keep this
    /// pending and retry later. Without the rotation key, wait for it or
    /// have a surviving computer confirm an earlier submission. Supply
    /// a fresh client for the original device with its current reach.
    pub fn retry(
        &mut self,
        leaving: Client<'_>,
        service: &mut dyn Service,
        rotation: &dyn Signer,
        at: Timestamp,
    ) -> Result<(), LoginError> {
        leaving.in_log(self.committed)?;
        if leaving.device.public_key() != self.device
            || rotation.public_key().fingerprint() != self.rotation
            || !is_device_commitment(self.committed.state(), &self.rotation)
        {
            return Err(LoginError::NotThisAccount);
        }
        match self.submit(&leaving, service, rotation, at) {
            Err(LoginError::Refused(Refusal::NotAContinuation)) => {
                self.submit(&leaving, service, rotation, at)
            }
            result => result,
        }
    }

    fn submit(
        &mut self,
        leaving: &Client<'_>,
        service: &mut dyn Service,
        rotation: &dyn Signer,
        at: Timestamp,
    ) -> Result<(), LoginError> {
        let base = self
            .attempt
            .as_ref()
            .map_or(&*self.committed, |(log, _)| log);
        let held = leaving.fetch(service, base, at)?;
        leaving.in_log(&held.log)?;
        reject_readmission(self.committed, &held.log, &self.device)?;
        if held.managed == self.rotation || !is_device_commitment(held.log.state(), &self.rotation)
        {
            return Err(LoginError::NotThisAccount);
        }

        // Only an unchanged head permits retransmission of the same entry.
        // Never discard evidence of an uncertain write on a failed fetch.
        if self.attempt.is_none() || held.log.entries().len() > base.entries().len() {
            let mut proposal = held.log.clone();
            let next = sign_out_next(proposal.state(), &self.rotation);
            sign_out_entry(&mut proposal, leaving.device, next, at, rotation, CHECKS).map_err(
                |error| match error {
                    AccountError::Log(error) => LoginError::Log(error),
                    _ => LoginError::NotThisAccount,
                },
            )?;
            self.attempt = Some((held.log, proposal));
        }
        let (before, proposal) = self.attempt.as_ref().ok_or(LoginError::BadAnswer)?;
        if !leaving.update(service, before, proposal, at)? {
            return Err(LoginError::NotManaged);
        }
        *self.committed = proposal.clone();
        Ok(())
    }

    /// Resolve a lost answer with a surviving computer's authenticated
    /// fetch. Its own acknowledged history and the submitted removal must
    /// both be prefixes. A refusal or absence alone proves nothing.
    pub fn confirm_with_peer(
        &mut self,
        peer: &Client<'_>,
        peer_log: &Log,
        service: &mut dyn Service,
        at: Timestamp,
    ) -> Result<(), LoginError> {
        let removal = self.submitted_removal().ok_or(LoginError::NotThisAccount)?;
        let evidence = peer.fetch_sign_out_evidence(service, peer_log, at)?;
        let confirmed = evidence.verify(self.committed, &self.device, removal)?;
        *self.committed = confirmed;
        Ok(())
    }

    /// The exact entry of the latest attempt, including its signature.
    /// For crash safety, also journal the last entry of the outgoing
    /// Update before forwarding it through the service transport.
    pub fn submitted_removal(&self) -> Option<&Signed> {
        self.attempt.as_ref()?.1.entries().last()
    }
}

/// A verified service copy fetched by a current member from its trusted
/// history. Obtain fresh evidence for each reconciliation. The service
/// cannot independently prove that it supplied the newest head.
pub struct SignOutEvidence {
    peer: PublicKey,
    latest: Log,
}

impl Client<'_> {
    /// Authenticate as this computer and check the returned history
    /// against its acknowledged log before offering it as evidence.
    pub fn fetch_sign_out_evidence(
        &self,
        service: &mut dyn Service,
        peer_log: &Log,
        at: Timestamp,
    ) -> Result<SignOutEvidence, LoginError> {
        self.in_log(peer_log)?;
        let latest = self.fetch(service, peer_log, at)?.log;
        self.in_log(&latest)?;
        Ok(SignOutEvidence {
            peer: self.device.public_key(),
            latest,
        })
    }
}

impl SignOutEvidence {
    /// Verify locally, including after restart. Supply the departing
    /// computer's acknowledged base, device key and exact signed entry
    /// saved before send. Never derive them from the reply being checked.
    /// Keep sign-out pending on every error or missing input.
    pub fn verify(
        self,
        acknowledged: &Log,
        device: &PublicKey,
        removal: &Signed,
    ) -> Result<Log, LoginError> {
        let Self { peer, latest } = self;
        if latest.id() != acknowledged.id() || !acknowledged.state().keys.contains_key(device) {
            return Err(LoginError::NotThisAccount);
        }
        continuation(acknowledged, &latest)?;

        // Entry IDs ignore signatures. Require the actual submitted envelope.
        removal
            .verify(id_core::log::DOMAIN)
            .map_err(|_| LoginError::BadAnswer)?;
        let entry = entry_of(removal).map_err(|_| LoginError::BadAnswer)?;
        let index = usize::try_from(entry.seq).map_err(|_| LoginError::BadAnswer)?;
        if index < acknowledged.entries().len() {
            return Err(LoginError::Fork);
        }
        let actual = latest.entries().get(index).ok_or(LoginError::Behind)?;
        if actual != removal {
            return Err(LoginError::Fork);
        }
        let before =
            Log::open(latest.entries()[..index].to_vec(), CHECKS).map_err(LoginError::Log)?;
        let rotation = removal.signer().fingerprint();
        if !before.state().keys.contains_key(&peer)
            || !before.state().keys.contains_key(device)
            || !is_device_commitment(before.state(), &rotation)
            || entry.ops != [Op::RemoveKey(device.clone())]
            || entry.next != sign_out_next(before.state(), &rotation)
            || latest.state().keys.contains_key(device)
        {
            return Err(LoginError::NotThisAccount);
        }
        reject_readmission(acknowledged, &latest, device)?;
        for signed in &latest.entries()[index..] {
            let change = entry_of(signed).map_err(|_| LoginError::BadAnswer)?;
            if change.ops.contains(&Op::RemoveKey(peer.clone())) {
                return Err(LoginError::Fork);
            }
        }
        Ok(latest)
    }
}

// Called only after checking the acknowledged prefix. A later removal
// cannot undo the conflict caused by re-admitting the departing key.
fn reject_readmission(base: &Log, latest: &Log, device: &PublicKey) -> Result<(), LoginError> {
    for signed in &latest.entries()[base.entries().len()..] {
        let change = entry_of(signed).map_err(|_| LoginError::BadAnswer)?;
        for op in change.ops {
            if matches!(op, Op::AddKey { key, .. } if &key == device) {
                return Err(LoginError::Fork);
            }
        }
    }
    Ok(())
}
