// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The key logs of wallet accounts, given out by the wallet's address.
//!
//! A wallet account's key log is on its computers. Someone who lost their
//! only one still has the wallet, whose signature lets a new computer in
//! ([`iam_account::Account::join_by_wallet`]), but that computer needs the
//! log first. Here the test program keeps it. A key log holds no secret,
//! and every entry of it is signed, so neither request is.

use crate::folder::Saved;
use iam_email_login::MAX_BYTES;
use id_core::log::{Entry, Log, Op};
use id_core::{from_cbor, to_cbor, Error, PrincipalId, Signed, Timestamp};
use id_eth::{owner_address, Address, EthBinding, SCHEME};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;

/// The chain a wallet's signature has to name for the test program to keep
/// the log it is in: no public chain has this number.
pub const TEST_CHAIN: u64 = 31_337;

/// What a wallet request starts with. No request to the email login does.
pub(crate) const TAG: &[u8] = b"wallet-log\0";

/// How far ahead of the clock an entry may be dated, in seconds.
const SKEW: u64 = 300;

/// Why a wallet account's key log was not kept or given out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalletLogError {
    /// The test program could not be reached, or has stopped.
    Unreachable,
    /// The answer or the request was not understood.
    Malformed,
    /// The log does not verify, or an entry is dated ahead of the clock.
    BadLog,
    /// No wallet owns the identity.
    NoWallet,
    /// A wallet let a computer in for another chain than [`TEST_CHAIN`].
    OtherChain,
    /// The wallet has an account already. Read its log and join that one.
    HasAccount,
    /// The wallet has an account but no say in it now: a recovery key
    /// changed it, or the wallet was taken out or replaced. It is not to
    /// make another account.
    NotOwnerNow,
    /// The log is over [`iam_email_login::MAX_BYTES`], about a hundred
    /// entries. The test account can only be started anew.
    TooLong,
    /// The log kept here is longer or another one. Read it again first.
    NotAContinuation,
}

impl fmt::Display for WalletLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WalletLogError::Unreachable => "the test program cannot be reached",
            WalletLogError::Malformed => "not understood",
            WalletLogError::BadLog => "the key log was refused",
            WalletLogError::NoWallet => "no wallet owns this identity",
            WalletLogError::OtherChain => "signed for another chain than the test one",
            WalletLogError::HasAccount => "the wallet has an account already",
            WalletLogError::NotOwnerNow => "the wallet no longer owns its account",
            WalletLogError::TooLong => "the key log is too long for the test program",
            WalletLogError::NotAContinuation => "the key log moved on; read it again first",
        })
    }
}

impl std::error::Error for WalletLogError {}

#[derive(Serialize, Deserialize)]
enum Ask {
    Keep(Vec<Signed>),
    Read(Address),
}

#[derive(Serialize, Deserialize)]
enum Told {
    Kept,
    Log(Option<Vec<Signed>>),
    Refused(WalletLogError),
}

impl Ask {
    fn encode(&self) -> Result<Vec<u8>, WalletLogError> {
        let ask = to_cbor(self).map_err(|_| WalletLogError::TooLong)?;
        let request = [TAG, &ask].concat();
        if request.len() > MAX_BYTES {
            return Err(WalletLogError::TooLong);
        }
        Ok(request)
    }
}

fn open(entries: Vec<Signed>) -> Result<Log, WalletLogError> {
    Log::open(entries, &[&EthBinding]).map_err(|_| WalletLogError::BadLog)
}

/// Asks through `carry`, which gives no answer when there is none.
fn ask(ask: &Ask, carry: impl FnOnce(&[u8]) -> Option<Vec<u8>>) -> Result<Told, WalletLogError> {
    let answer = carry(&ask.encode()?).ok_or(WalletLogError::Unreachable)?;
    match from_cbor(&answer).map_err(|_| WalletLogError::Malformed)? {
        Told::Refused(why) => Err(why),
        told => Ok(told),
    }
}

/// Leaves `log` with the test program.
pub(crate) fn keep(
    log: &Log,
    carry: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<(), WalletLogError> {
    match ask(&Ask::Keep(log.entries().to_vec()), carry)? {
        Told::Kept => Ok(()),
        _ => Err(WalletLogError::Malformed),
    }
}

/// The log of the account `wallet` owns, verified here.
pub(crate) fn fetch(
    wallet: &Address,
    carry: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<Option<Log>, WalletLogError> {
    match ask(&Ask::Read(*wallet), carry)? {
        Told::Log(entries) => entries.map(|e| read(e, wallet)).transpose(),
        _ => Err(WalletLogError::Malformed),
    }
}

/// Reads a log the test program gave out. It is verified here.
fn read(entries: Vec<Signed>, wallet: &Address) -> Result<Log, WalletLogError> {
    let log = open(entries)?;
    match owner_address(log.state()) {
        Some(owner) if owner == *wallet => Ok(log),
        _ => Err(WalletLogError::NoWallet),
    }
}

/// Whether every wallet signature that let a computer in is for the test
/// chain.
fn for_tests(entries: &[Signed]) -> bool {
    entries.iter().all(|signed| {
        let entry = from_cbor::<Entry>(signed.payload());
        entry.is_ok_and(|e| e.vouch.is_none_or(|v| v.chain_id == TEST_CHAIN))
    })
}

/// Every wallet a verified log ever bound, taken out since or not.
fn wallets_of(log: &Log) -> BTreeSet<Address> {
    let entries = log.entries().iter();
    let ops = entries.filter_map(|signed| from_cbor::<Entry>(signed.payload()).ok());
    let bound = ops.flat_map(|entry| entry.ops).filter_map(|op| match op {
        Op::Bind(b) if b.scheme == SCHEME => b.subject.try_into().ok(),
        _ => None,
    });
    bound.collect()
}

/// The logs, and the file they are kept in.
pub(crate) struct Wallets {
    logs: BTreeMap<PrincipalId, Log>,
    file: Saved,
}

impl Wallets {
    /// Reads the logs back. Each is verified.
    pub(crate) fn open(file: Saved) -> Result<Self, Error> {
        let mut logs = BTreeMap::new();
        let mut rest = file.bytes().unwrap_or_default();
        while !rest.is_empty() {
            let bad = Error::Malformed("wallet accounts");
            let (len, after) = rest.split_first_chunk::<4>().ok_or(bad.clone())?;
            let len = u32::from_be_bytes(*len) as usize;
            let (one, after) = after.split_at_checked(len).ok_or(bad.clone())?;
            let log = open(from_cbor(one)?).map_err(|_| bad)?;
            logs.insert(log.id().clone(), log);
            rest = after;
        }
        Ok(Wallets { logs, file })
    }

    fn save(&mut self) -> io::Result<()> {
        let mut out = Vec::new();
        for log in self.logs.values() {
            let one = to_cbor(&log.entries()).map_err(io::Error::other)?;
            let len = u32::try_from(one.len()).map_err(io::Error::other)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&one);
        }
        self.file.save(out)
    }

    /// The log of the account `wallet` is or once was bound to.
    fn of(&self, wallet: &Address) -> Option<&Log> {
        let had = |log: &&Log| wallets_of(log).contains(wallet);
        self.logs.values().find(had)
    }

    fn read(&self, wallet: &Address) -> Told {
        match self.of(wallet) {
            Some(log) if owner_address(log.state()) != Some(*wallet) => {
                Told::Refused(WalletLogError::NotOwnerNow)
            }
            log => Told::Log(log.map(|log| log.entries().to_vec())),
        }
    }

    /// Whether `log` may take the place of what is kept.
    fn fits(&self, log: &Log, now: Timestamp) -> Result<(), WalletLogError> {
        if !for_tests(log.entries()) {
            return Err(WalletLogError::OtherChain);
        }
        let mut latest = now.saturating_add(SKEW);
        let owner = owner_address(log.state());
        match self.logs.get(log.id()) {
            Some(held) => {
                let (old, new) = (held.entries(), log.entries());
                let id = |entry: &Signed| entry.id(id_core::log::DOMAIN);
                if new.len() < old.len() || old.iter().zip(new).any(|(a, b)| id(a) != id(b)) {
                    return Err(WalletLogError::NotAContinuation);
                }
                latest = latest.max(held.state().at);
            }
            None if owner.is_none() => return Err(WalletLogError::NoWallet),
            None => {}
        }
        if log.state().at > latest {
            return Err(WalletLogError::BadLog);
        }
        let elsewhere = |w| self.of(w).is_some_and(|other| other.id() != log.id());
        if wallets_of(log).iter().any(elsewhere) {
            return Err(WalletLogError::HasAccount);
        }
        Ok(())
    }

    fn keep(&mut self, entries: Vec<Signed>, now: Timestamp) -> io::Result<Told> {
        let fits = open(entries).and_then(|log| self.fits(&log, now).map(|()| log));
        match fits {
            Err(why) => Ok(Told::Refused(why)),
            Ok(log) => {
                self.logs.insert(log.id().clone(), log);
                self.save()?;
                Ok(Told::Kept)
            }
        }
    }

    /// Answers what follows [`TAG`].
    ///
    /// # Errors
    ///
    /// When a log could not be written down.
    pub(crate) fn answer(&mut self, ask: &[u8], now: Timestamp) -> io::Result<Vec<u8>> {
        let told = match from_cbor(ask) {
            Err(_) => Told::Refused(WalletLogError::Malformed),
            Ok(Ask::Keep(entries)) => self.keep(entries, now)?,
            Ok(Ask::Read(wallet)) => self.read(&wallet),
        };
        to_cbor(&told)
            .or_else(|_| to_cbor(&Told::Refused(WalletLogError::BadLog)))
            .map_err(io::Error::other)
    }
}
