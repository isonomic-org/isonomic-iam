// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A computer's signed request to the backup service, in the envelope
//! under [`super::OP`]. The envelope's key is the one that asks: a
//! computer's signing key, or the key that opens a backup when no computer
//! is left. Whether it may is the service's question, from the key log.

use super::{OP, OP_BODY};
use crate::{from_cbor, to_cbor, Digest, Error, PrincipalId, Signed, Signer, Timestamp};
use serde::{Deserialize, Serialize};

/// The only request version this crate reads and writes.
pub const VERSION: u8 = 1;
/// The longest operation name, in bytes.
pub const MAX_OP_LEN: usize = 32;

/// What a request asks, and of which machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// Format version. Always [`VERSION`].
    #[serde(rename = "v")]
    pub version: u8,
    /// The operation: 1 to [`MAX_OP_LEN`] bytes of `a` to `z` and `-`.
    #[serde(rename = "op")]
    pub op: String,
    /// The person whose backup it is.
    #[serde(rename = "iss")]
    pub person: PrincipalId,
    /// The backup's name ([`super::LEAF_NAME`]).
    #[serde(rename = "leaf")]
    pub leaf: Digest,
    /// The fingerprint of the machine key it is for, so no other machine
    /// takes it.
    #[serde(rename = "to")]
    pub to: Digest,
    /// Counts up from 1 for each pair of machine and signing key, so the
    /// machine takes each request once.
    #[serde(rename = "ctr")]
    pub counter: u64,
    /// The digest of the arguments and payload: [`body_digest`].
    #[serde(rename = "body")]
    pub body: Digest,
    /// When the signer says it asked.
    #[serde(rename = "iat")]
    pub at: Timestamp,
}

/// The digest a request carries of its arguments and payload. The payload
/// goes in by its SHA-256 and length, so it can be checked as it streams:
/// `digest("backup-op-body", len(args) ‖ args ‖ payload_len ‖ payload_sha256)`,
/// the lengths 8 bytes big-endian.
pub fn body_digest(args: &[u8], payload_sha256: &[u8; 32], payload_len: u64) -> Digest {
    let mut data = Vec::with_capacity(48 + args.len());
    data.extend_from_slice(&(args.len() as u64).to_be_bytes());
    data.extend_from_slice(args);
    data.extend_from_slice(&payload_len.to_be_bytes());
    data.extend_from_slice(payload_sha256);
    Digest::of(OP_BODY, &data)
}

fn well_formed(op: &str) -> bool {
    (1..=MAX_OP_LEN).contains(&op.len()) && op.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
}

impl Request {
    /// Signs the request. Refuses a version other than [`VERSION`] or an
    /// operation that is not well formed, as [`Request::open`] would.
    pub fn seal(&self, signer: &dyn Signer) -> Result<Signed, Error> {
        if self.version != VERSION || !well_formed(&self.op) {
            return Err(Error::Malformed("backup request"));
        }
        Signed::seal(OP, to_cbor(self)?, signer)
    }

    /// The request in `signed`, once its signature, version and operation
    /// check. The key that signed is `signed.signer()`.
    pub fn open(signed: &Signed) -> Result<Self, Error> {
        signed.verify(OP)?;
        let request: Self = from_cbor(signed.payload())?;
        if request.version != VERSION || !well_formed(&request.op) {
            return Err(Error::Malformed("backup request"));
        }
        Ok(request)
    }
}
