// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The stand-in as bytes, so that a test program can start again where it
//! stopped.
//!
//! The bytes are records, each behind its length, since one encoded value
//! may not pass [`crate::MAX_BYTES`] and all the accounts together can. They
//! hold the managed keys in the clear.

use super::mark::Mark;
use super::wallet_email::Wallet;
use super::{MockService, Pending, Row, Stage};
use crate::client::CHECKS;
use crate::{AdmissionRecord, ChallengeId, CODE_SECS, CODE_TRIES};
use iam_account::managed::has_managed;
use iam_account::Email;
use id_core::log::replay;
use id_core::{
    from_cbor, to_cbor, Digest, Error, KeyAlg, PrincipalId, PublicKey, Signed, Signer, Timestamp,
};
use id_keys::StoredKey;
use serde::{Deserialize, Serialize};

/// Version 2 adds the sign-ins under way, version 3 the addresses of
/// wallet accounts. The earlier versions are still read.
const VERSION: u8 = 4;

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
    /// A sign-in under way: a code asked for, checked or not.
    Pending {
        challenge: ChallengeId,
        email: String,
        device: PublicKey,
        #[serde(with = "serde_bytes")]
        salt: [u8; 16],
        code: Digest,
        expires_at: Timestamp,
        resend_at: Timestamp,
        tries: u8,
        stage: SavedStage,
    },
    /// The address a wallet account added, as version 3 wrote it. The
    /// entries of its key log follow, one record each.
    WalletEmail {
        email: String,
        entries: usize,
    },
    /// A wallet account: the mark of the newest log its computers sent and
    /// the address it holds, if any. The entries of the log kept with the
    /// address follow, one record each.
    Wallet {
        id: PrincipalId,
        len: usize,
        head: Digest,
        email: Option<String>,
        entries: usize,
    },
    /// The last record. Without it the bytes were cut short.
    End,
}

/// [`Stage`], with a first managed key in the clear.
#[derive(Serialize, Deserialize)]
enum SavedStage {
    Open,
    Verified,
    Reserved {
        id: PrincipalId,
        label: String,
        #[serde(with = "serde_bytes")]
        key: Vec<u8>,
    },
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

/// A wallet account, marked at `mark`, and its address with the log kept
/// for it. The address is a well-formed one nobody else holds, and its log
/// is the account's, owned by a wallet and no further than the mark.
fn restore_wallet(
    mock: &mut MockService,
    id: PrincipalId,
    mark: Mark,
    address: Option<(String, Vec<Signed>)>,
) -> Result<(), Error> {
    if let Some((email, log)) = &address {
        let state = replay(log, CHECKS).or_else(|_| bad())?;
        let fits = *email == email.to_lowercase()
            && Email::parse(email).is_ok_and(|e| e.as_str() == email)
            && !mock.emails.contains_key(email)
            && mock.wallet_with(email).is_none()
            && state.id == id
            && id_eth::owner_address(&state).is_some()
            && log.len() <= mark.len;
        if !fits {
            return bad();
        }
    }
    let wallet = Wallet { mark, address };
    if mock.accounts.contains_key(&id) || mock.wallets.insert(id, wallet).is_some() {
        return bad();
    }
    Ok(())
}

/// The `count` key log entries that follow, one record each, and the rest.
fn entries_after(mut bytes: &[u8], count: usize) -> Result<(Vec<Signed>, &[u8]), Error> {
    let mut log = Vec::new();
    for _ in 0..count {
        let Some((Record::Entry(entry), after)) = next(bytes)? else {
            return bad();
        };
        log.push(entry);
        bytes = after;
    }
    Ok((log, bytes))
}

impl MockService {
    /// Everything it holds, **the private managed keys included**, and the
    /// sign-ins under way, so that a code still works after
    /// [`MockService::restore`] until it runs out. Mail still in the outbox
    /// is not in it. A live code can be found from its salted digest in a
    /// million tries, so whoever reads the bytes can sign in; they hold the
    /// managed keys already, and this is for test accounts alone.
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
        for (id, mark) in &self.left {
            put(&Record::Left {
                id: id.clone(),
                len: mark.len,
                head: mark.head,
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
        for (challenge, p) in &self.pending {
            let stage = match &p.stage {
                Stage::Open => SavedStage::Open,
                Stage::Verified => SavedStage::Verified,
                Stage::Reserved(id, key) => {
                    let handle = key.handle();
                    let plain = self.store.plain(handle);
                    SavedStage::Reserved {
                        id: id.clone(),
                        label: handle.0.clone(),
                        key: plain.map_err(|e| Error::Signer(e.to_string()))?,
                    }
                }
            };
            put(&Record::Pending {
                challenge: *challenge,
                email: p.email.clone(),
                device: p.device.clone(),
                salt: p.salt,
                code: p.code,
                expires_at: p.expires_at,
                resend_at: p.resend_at,
                tries: p.tries,
                stage,
            })?;
        }
        for (id, wallet) in &self.wallets {
            let (email, log) = match &wallet.address {
                Some((email, log)) => (Some(email.clone()), &log[..]),
                None => (None, &[][..]),
            };
            put(&Record::Wallet {
                id: id.clone(),
                len: wallet.mark.len,
                head: wallet.mark.head,
                email,
                entries: log.len(),
            })?;
            for entry in log {
                put(&Record::Entry(entry.clone()))?;
            }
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
        if !(1..=VERSION).contains(&version) {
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
                    let log;
                    (log, rest) = entries_after(rest, entries)?;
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
                    mock.left.insert(id, Mark { len, head });
                }
                Record::Sent { email, times } => {
                    mock.sent.insert(email, times);
                }
                Record::Seen { request, until } => {
                    mock.seen.insert(request, until);
                }
                Record::Pending {
                    challenge,
                    email,
                    device,
                    salt,
                    code,
                    expires_at,
                    resend_at,
                    tries,
                    stage,
                } => {
                    let stage = match stage {
                        SavedStage::Open => Stage::Open,
                        SavedStage::Verified => Stage::Verified,
                        SavedStage::Reserved { id, label, key } => {
                            let handle = mock.store.insert(&label, key).or_else(|_| bad())?;
                            let key = StoredKey::open(mock.store.clone(), handle);
                            let key = key.or_else(|_| bad())?;
                            if key.public_key().alg != KeyAlg::P256 {
                                return bad();
                            }
                            Stage::Reserved(id, key)
                        }
                    };
                    let fits = (1..=CODE_TRIES).contains(&tries)
                        && expires_at <= at + CODE_SECS
                        && resend_at <= expires_at
                        && email == email.to_lowercase()
                        && Email::parse(&email).is_ok_and(|e| e.as_str() == email);
                    if !fits {
                        return bad();
                    }
                    let pending = Pending {
                        email,
                        device,
                        salt,
                        code,
                        expires_at,
                        resend_at,
                        tries,
                        stage,
                    };
                    if mock.pending.insert(challenge, pending).is_some() {
                        return bad();
                    }
                }
                Record::WalletEmail { email, entries } if version < 4 => {
                    let log;
                    (log, rest) = entries_after(rest, entries)?;
                    let state = replay(&log, CHECKS).or_else(|_| bad())?;
                    let mark = Mark::of(&log, &state);
                    restore_wallet(&mut mock, state.id, mark, Some((email, log)))?;
                }
                Record::Wallet {
                    id,
                    len,
                    head,
                    email,
                    entries,
                } if version >= 4 && (email.is_some() || entries == 0) => {
                    let log;
                    (log, rest) = entries_after(rest, entries)?;
                    let address = email.map(|email| (email, log));
                    restore_wallet(&mut mock, id, Mark { len, head }, address)?;
                }
                _ => return bad(),
            }
        }
        bad()
    }
}
