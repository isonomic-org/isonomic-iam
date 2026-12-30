// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An email account's sign-out while the service may still admit this computer.

use super::{continuation, Client, CHECKS};
use crate::{LoginError, Refusal, Service};
// Device rotations and the managed key share the device commitment role.
use iam_account::managed::has_managed as is_device_commitment;
use iam_account::{sign_out_entry, sign_out_next, AccountError};
use id_core::log::Log;
use id_core::{Digest, PublicKey, Signer, Timestamp};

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
        if held.managed == self.rotation
            || !is_device_commitment(held.log.state(), &self.rotation)
        {
            return Err(LoginError::NotThisAccount);
        }

        // Only an unchanged head permits retransmission of the same entry.
        // Never discard evidence of an uncertain write on a failed fetch.
        if self.attempt.is_none() || held.log.entries().len() > base.entries().len() {
            let mut proposal = held.log.clone();
            let next = sign_out_next(proposal.state(), &self.rotation);
            sign_out_entry(&mut proposal, leaving.device, next, at, rotation, CHECKS)
                .map_err(|error| match error {
                    AccountError::Log(error) => LoginError::Log(error),
                    _ => LoginError::NotThisAccount,
                })?;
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
        if !self.committed.state().keys.contains_key(&self.device) {
            return Err(LoginError::NotThisAccount);
        }
        let (_, proposal) = self.attempt.as_ref().ok_or(LoginError::NotThisAccount)?;
        peer.in_log(peer_log)?;
        peer.in_log(proposal)?;
        let held = peer.fetch(service, peer_log, at)?;
        peer.in_log(&held.log)?;
        continuation(proposal, &held.log)?;
        if held.log.state().keys.contains_key(&self.device) {
            return Err(LoginError::NotThisAccount);
        }
        *self.committed = held.log;
        Ok(())
    }
}
