// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The stand-in as bytes, so that a test program can start again where it
//! stopped.
//!
//! The bytes are records, each behind its length, since one encoded value
//! may not pass [`crate::MAX_BYTES`] and all the accounts together can. They
//! hold the managed keys in the clear.

use super::{MockService, Row};
use crate::client::CHECKS;
use crate::AdmissionRecord;
use iam_account::managed::has_managed;
use iam_account::Email;
use id_core::log::replay;
use id_core::{from_cbor, to_cbor, Digest, Error, KeyAlg, PrincipalId, Signed, Signer, Timestamp};
use id_keys::StoredKey;
use serde::{Deserialize, Serialize};

const VERSION: u8 = 1;

#[derive(Serialize, Deserialize)]
enum Record {
    /// The first record.
    Start {
        version: u8,
        /// How many managed keys were ever made, which names the next.
        made: u64,
        /// What the clock read.
        at: Timestamp,
    },
    /// An account. The entries of its key log follow, one record each.
    Account {
        email: String,
        label: String,
        #[serde(with = "serde_bytes")]
        key: Vec<u8>,
        strict: bool,
        admissions: Vec<AdmissionRecord>,
        let_in: Vec<Timestamp>,
        entries: usize,
    },
    Entry(Signed),
    /// An identity whose managed key the kit took out.
    Left {
        id: PrincipalId,
        len: usize,
        head: Digest,
    },
    /// When codes were sent to an address.
    Sent {
        email: String,
        times: Vec<Timestamp>,
    },
    /// A request that may not come again before this time.
    Seen {
        request: Digest,
        until: Timestamp,
    },
    /// The last record. Without it the bytes were cut short.
    End,
}

fn bad<T>() -> Result<T, Error> {
    Err(Error::Malformed("saved email login"))
}

/// The next record and what follows it, or `None` at the end.
fn next(bytes: &[u8]) -> Result<Option<(Record, &[u8])>, Error> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let Some((len, rest)) = bytes.split_first_chunk::<4>() else {
        return bad();
    };
    let len = u32::from_be_bytes(*len) as usize;
    if rest.len() < len {
        return bad();
    }
    let (record, rest) = rest.split_at(len);
    Ok(Some((from_cbor(record)?, rest)))
}

impl MockService {
    /// Everything it holds, **the private managed keys included**, but for
    /// the sign-ins under way: after [`MockService::restore`] a person asks
    /// for a new code. Mail still in the outbox is not in it either.
    ///
    /// # Errors
    ///
    /// When a record is too large to encode.
    pub fn save(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        let mut put = |record: &Record| -> Result<(), Error> {
            let bytes = to_cbor(record)?;
            let len = u32::try_from(bytes.len()).map_err(|_| Error::Malformed("record"))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&bytes);
            Ok(())
        };
        put(&Record::Start {
            version: VERSION,
            made: self.made,
            at: self.now,
        })?;
        for row in self.accounts.values() {
            let handle = row.managed.handle();
            let key = self.store.plain(handle);
            put(&Record::Account {
                email: row.email.clone(),
                label: handle.0.clone(),
                key: key.map_err(|e| Error::Signer(e.to_string()))?,
                strict: row.strict,
                admissions: row.admissions.clone(),
                let_in: row.let_in.clone(),
                entries: row.log.len(),
            })?;
            for entry in &row.log {
                put(&Record::Entry(entry.clone()))?;
            }
        }
        for (id, (len, head)) in &self.left {
            put(&Record::Left {
                id: id.clone(),
                len: *len,
                head: *head,
            })?;
        }
        for (email, times) in &self.sent {
            put(&Record::Sent {
                email: email.clone(),
                times: times.clone(),
            })?;
        }
        for (request, until) in &self.seen {
            put(&Record::Seen {
                request: *request,
                until: *until,
            })?;
        }
        put(&Record::End)?;
        Ok(out)
    }

    /// The stand-in [`MockService::save`] wrote down, with its clock at
    /// `now`. Every key log is verified, and has to commit the managed key
    /// kept for it.
    ///
    /// # Errors
    ///
    /// When the bytes are not a whole saved stand-in.
    pub fn restore(bytes: &[u8], now: Timestamp) -> Result<Self, Error> {
        let Some((Record::Start { version, made, at }, mut rest)) = next(bytes)? else {
            return bad();
        };
        if version != VERSION {
            return bad();
        }
        let mut mock = MockService::new(at);
        mock.made = made;
        while let Some((record, after)) = next(rest)? {
            rest = after;
            match record {
                Record::End if rest.is_empty() => {
                    mock.set_now(now);
                    return Ok(mock);
                }
                Record::Account {
                    email,
                    label,
                    key,
                    strict,
                    admissions,
                    let_in,
                    entries,
                } => {
                    let mut log = Vec::new();
                    for _ in 0..entries {
                        let Some((Record::Entry(entry), after)) = next(rest)? else {
                            return bad();
                        };
                        log.push(entry);
                        rest = after;
                    }
                    let handle = mock.store.insert(&label, key).or_else(|_| bad())?;
                    let managed = StoredKey::open(mock.store.clone(), handle).or_else(|_| bad())?;
                    let state = replay(&log, CHECKS).or_else(|_| bad())?;
                    let fits = has_managed(&state, &managed.public_key().fingerprint())
                        && managed.public_key().alg == KeyAlg::P256
                        && Email::parse(&email).is_ok_and(|e| e.as_str() == email)
                        && !mock.accounts.contains_key(&state.id)
                        && !mock.emails.contains_key(&email);
                    if !fits {
                        return bad();
                    }
                    mock.emails.insert(email.clone(), state.id.clone());
                    let row = Row {
                        email,
                        log,
                        managed,
                        strict,
                        admissions,
                        let_in,
                    };
                    mock.accounts.insert(state.id, row);
                }
                Record::Left { id, len, head } => {
                    mock.left.insert(id, (len, head));
                }
                Record::Sent { email, times } => {
                    mock.sent.insert(email, times);
                }
                Record::Seen { request, until } => {
                    mock.seen.insert(request, until);
                }
                Record::Start { .. } | Record::Entry(_) | Record::End => return bad(),
            }
        }
        bad()
    }
}
