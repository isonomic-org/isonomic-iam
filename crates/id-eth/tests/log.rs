// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The version 2 key log, replayed from an account's first record.

#[path = "support/computer.rs"]
mod computer;

use computer::Computer;
use id_eth::admission::{Admission, Commit, Contract, GenesisRecord, Key, Kind};
use id_eth::keys::{ChangeError, KeySets};
use id_eth::log::{
    first_key_digest, is_encryption_key, replay, Body, Counted, Entry, EntryError, Genesis,
    LogError, Proof, Replayed, Request, Signature,
};
use id_eth::EthKey;

const CHAIN: u64 = 4242;
const ADMISSIONS: Contract = Contract {
    chain_id: CHAIN,
    address: [9; 20],
};
/// The email login's key, and the one it hands on to.
const LOGIN: u8 = 50;
const NEXT_LOGIN: u8 = 51;
/// The person's recovery key, and the one it hands on to.
const RECOVERY: u8 = 90;
const NEXT_RECOVERY: u8 = 91;

/// The encryption key of the computer `seed`.
fn encryption(seed: u8) -> Vec<u8> {
    let point = Computer::new(seed.wrapping_add(150)).key().bytes;
    [&[0x02][..], &point].concat()
}

fn device(computer: u8, rotation: u8) -> Commit {
    Commit::Device {
        fingerprint: Computer::new(rotation).id(),
        device: Computer::new(computer).id(),
    }
}

fn public(seed: u8) -> Key {
    Key::Public(Computer::new(seed).key())
}

fn signature(seed: u8, digest: &[u8; 32]) -> Signature {
    let computer = Computer::new(seed);
    Signature {
        key: computer.key(),
        signature: computer.sign(digest),
    }
}

/// A log and where it starts.
struct Log {
    genesis: Genesis,
    account: Contract,
    at_wallet: bool,
    entries: Vec<Entry>,
}

impl Log {
    /// A person's account that the computer `1` opened, with its rotation
    /// key `101`, a recovery key and the email login.
    fn person() -> Self {
        let record = GenesisRecord {
            kind: Kind::Person,
            signer: public(1),
            next: vec![
                device(1, 101),
                Commit::Recovery(Computer::new(RECOVERY).id()),
                Commit::Login(Computer::new(LOGIN).id()),
            ],
            nonce: [5; 16],
        };
        let account = Contract {
            chain_id: CHAIN,
            address: [6; 20],
        };
        Self::opened(record, account, false)
    }

    /// An account at the wallet's own address, with the computer `1`.
    fn wallets(wallet: &EthKey) -> Self {
        let record = GenesisRecord {
            kind: Kind::Person,
            signer: public(1),
            next: vec![
                device(1, 101),
                Commit::Login(Key::Wallet(wallet.address()).id()),
            ],
            nonce: [3; 16],
        };
        let account = Contract {
            chain_id: CHAIN,
            address: wallet.address(),
        };
        Self::opened(record, account, true)
    }

    /// The log of `record`, whose first computer `1` names its encryption key.
    fn opened(record: GenesisRecord, account: Contract, at_wallet: bool) -> Self {
        let keys = KeySets::start(&record, account, at_wallet).expect("a good record");
        let key = encryption(1);
        let signed = signature(1, &first_key_digest(&keys.genesis(), &key));
        Log {
            genesis: Genesis {
                record,
                encryption: Some((key, signed.signature)),
            },
            account,
            at_wallet,
            entries: Vec::new(),
        }
    }

    fn replay(&self) -> Result<Replayed, LogError> {
        self.replay_with(&())
    }

    fn replay_with(&self, chain: &impl Counted) -> Result<Replayed, LogError> {
        let account = (self.account, self.at_wallet);
        replay(&self.genesis, account, &self.entries, chain)
    }

    fn keys(&self) -> KeySets {
        self.replay().expect("a good log").state.keys
    }

    /// The next body: the keys now, less the computers `leave`, and with
    /// the computer `joins` and its rotation key.
    fn next(&self, leave: &[u8], joins: Option<(u8, u8)>) -> Body {
        let keys = self.keys();
        let gone: Vec<_> = leave.iter().map(|&s| Computer::new(s).id()).collect();
        let mut signers = keys.signers().to_vec();
        let mut next = keys.next().to_vec();
        signers.retain(|key| !gone.contains(&key.id()));
        next.retain(|c| !matches!(c, Commit::Device { device, .. } if gone.contains(device)));
        let mut added = Vec::new();
        if let Some((computer, rotation)) = joins {
            signers.push(public(computer));
            next.push(device(computer, rotation));
            added.push((Computer::new(computer).id(), encryption(computer)));
        }
        let (position, prev) = keys.head();
        Body {
            position: position + 1,
            prev,
            at: 1_000 * (position + 1),
            signers,
            next,
            encryption: added,
            new_implementation: None,
        }
    }

    /// The statement of `body`, signed by the key `seed`.
    fn rotation(&self, body: Body, seed: u8) -> Entry {
        let digest = body.change(&self.account).digest(&self.account);
        Entry {
            body,
            proof: Proof::Rotation(signature(seed, &digest)),
        }
    }

    /// The email login asks for `body`, with the approval of `approver`.
    fn request(&self, body: Body, counter: u64, approver: Option<u8>) -> Entry {
        let added = body.encryption.first().map(|(id, _)| *id);
        let mut request = Request {
            counter,
            deadline: 1 << 40,
            at_once: approver.is_some(),
            removed: Vec::new(),
            added,
            login: public(LOGIN),
            signature: Vec::new(),
            approval: None,
        };
        let digest = request
            .asks(&body.change(&self.account))
            .digest(&self.account);
        request.signature = Computer::new(LOGIN).sign(&digest);
        request.approval = approver.map(|seed| signature(seed, &digest));
        Entry {
            body,
            proof: Proof::Request(request),
        }
    }

    fn push(&mut self, entry: Entry) -> &mut Self {
        self.entries.push(entry);
        self
    }
}

/// The login hands on to its next key and brings in the computer `seed`.
fn login_brings(log: &Log, seed: u8) -> Body {
    let mut body = log.next(&[], Some((seed, seed + 100)));
    for commit in &mut body.next {
        if let Commit::Login(fingerprint) = commit {
            *fingerprint = Computer::new(NEXT_LOGIN).id();
        }
    }
    body
}

/// The person's log with three entries: the first computer's rotation key
/// brings in the computer `2`, the login brings in `3` with the approval of
/// `1`, and `2`'s rotation key takes it out again.
fn three() -> Log {
    let mut log = Log::person();
    let mut body = log.next(&[], Some((2, 102)));
    for commit in &mut body.next {
        if *commit == device(1, 101) {
            *commit = device(1, 111);
        }
    }
    let entry = log.rotation(body, 101);
    log.push(entry);
    let entry = log.request(login_brings(&log, 3), 0, Some(1));
    log.push(entry);
    let entry = log.rotation(log.next(&[2], None), 102);
    log.push(entry);
    log
}

fn refused(log: &Log) -> LogError {
    log.replay().expect_err("refused")
}

/// The last entry of `log`, changed by `edit` and signed again as before.
fn edited(mut log: Log, edit: impl FnOnce(&mut Body)) -> Log {
    let entry = log.entries.pop().expect("an entry");
    let mut body = entry.body;
    edit(&mut body);
    let entry = match entry.proof {
        Proof::Rotation(by) => {
            let seed = [101, 102, 111, RECOVERY]
                .into_iter()
                .find(|&s| Computer::new(s).key() == by.key)
                .expect("a known key");
            log.rotation(body, seed)
        }
        Proof::Request(asked) => log.request(body, asked.counter, Some(1)),
        Proof::Admission { .. } => panic!("not edited here"),
    };
    log.push(entry);
    log
}

#[test]
fn a_log_replays_to_the_keys_its_entries_name() {
    let log = three();
    let replayed = log.replay().expect("a good log");
    let last = &log.entries[2].body;
    let keys = &replayed.state.keys;
    assert_eq!(keys.head(), (3, last.head(&log.account)));
    assert_eq!(keys.signers(), last.signers);
    assert_eq!(keys.next(), last.next);
    assert_eq!(replayed.at, last.at);
    assert!(replayed.waits.is_empty());
    assert_eq!(replayed.settled, replayed.state);
    // The computer that left takes its encryption key with it.
    let named_keys = &replayed.state.encryption;
    let named: Vec<_> = named_keys.keys().copied().collect();
    let mut kept = [Computer::new(1).id(), Computer::new(3).id()];
    kept.sort_unstable();
    assert_eq!(named, kept);
    assert_eq!(named_keys[&Computer::new(3).id()], encryption(3));
}

#[test]
fn each_entry_follows_the_one_before() {
    let at = |n| LogError::Entry(n, EntryError::NotNext);
    assert_eq!(refused(&edited(three(), |b| b.position = 5)), at(5));
    assert_eq!(refused(&edited(three(), |b| b.position = 0)), at(0));
    // Only a recovery key sets the log back.
    let back = refused(&edited(three(), |b| {
        b.position = 2;
        b.prev = three().entries[0].body.head(&three().account);
    }));
    let not_next = LogError::Entry(2, EntryError::Change(ChangeError::NotNext));
    assert_eq!(back, not_next);
    let wrong = LogError::Entry(3, EntryError::WrongPrev);
    assert_eq!(refused(&edited(three(), |b| b.prev = [7; 32])), wrong);
    let backwards = LogError::Entry(3, EntryError::Backwards);
    assert_eq!(refused(&edited(three(), |b| b.at = 1_999)), backwards);
    // The same date is not backwards.
    assert!(edited(three(), |b| b.at = 2_000).replay().is_ok());
}

#[test]
fn a_signature_covers_the_whole_entry() {
    let mut log = three();
    log.entries[2].body.at += 1;
    let not_signed = LogError::Entry(3, EntryError::Change(ChangeError::NotSigned));
    assert_eq!(refused(&log), not_signed);
    let mut log = three();
    log.entries[1].body.encryption[0].1 = encryption(4);
    let not_signed = LogError::Entry(2, EntryError::Change(ChangeError::NotSigned));
    assert_eq!(refused(&log), not_signed);
    // The account's own rules hold: a computer's rotation key does not
    // take out another computer.
    let mut log = three();
    log.entries.pop();
    let entry = log.rotation(log.next(&[3], None), 111);
    log.push(entry);
    let other = refused(&log);
    assert!(
        matches!(other, LogError::Entry(3, EntryError::Change(_))),
        "{other}"
    );
}

#[test]
fn every_key_that_joins_names_a_good_encryption_key() {
    let bad = LogError::Entry(3, EntryError::Encryption);
    let joins = |edit: fn(&mut Body)| {
        let mut log = three();
        log.entries.pop();
        let mut body = login_brings(&log, 4);
        // The login's next key is the one entry 2 handed on to.
        for commit in &mut body.next {
            if let Commit::Login(fingerprint) = commit {
                *fingerprint = Computer::new(NEXT_LOGIN + 1).id();
            }
        }
        edit(&mut body);
        let mut entry = log.request(body, 1, Some(1));
        if let Proof::Request(asked) = &mut entry.proof {
            asked.login = public(NEXT_LOGIN);
            let digest = asked
                .asks(&entry.body.change(&log.account))
                .digest(&log.account);
            asked.signature = Computer::new(NEXT_LOGIN).sign(&digest);
            asked.approval = Some(signature(1, &digest));
        }
        log.push(entry);
        log.replay()
    };
    assert!(joins(|_| {}).is_ok());
    assert_eq!(joins(|b| b.encryption.clear()), Err(bad));
    assert_eq!(joins(|b| b.encryption[0].1.truncate(65)), Err(bad));
    assert_eq!(joins(|b| b.encryption[0].1[0] = 0x04), Err(bad));
    assert_eq!(joins(|b| b.encryption[0].1[65] ^= 1), Err(bad));
    // One for a key that is not new, or twice for the same key.
    assert_eq!(
        joins(|b| b.encryption.push((Computer::new(1).id(), encryption(1)))),
        Err(bad)
    );
    assert_eq!(
        joins(|b| b.encryption.push(b.encryption[0].clone())),
        Err(bad)
    );
}

#[test]
fn the_first_computer_signs_its_encryption_key() {
    let bad = Err(LogError::Genesis(None));
    let mut log = three();
    log.genesis.encryption = None;
    assert_eq!(log.replay().map(|_| ()), bad);
    let mut log = three();
    if let Some((key, _)) = &mut log.genesis.encryption {
        *key = encryption(2);
    }
    assert_eq!(log.replay().map(|_| ()), bad);
    let mut log = three();
    if let Some((_, signature)) = &mut log.genesis.encryption {
        *signature = signature.clone().into_iter().rev().collect();
    }
    assert_eq!(log.replay().map(|_| ()), bad);
    assert!(!is_encryption_key(&[0x02; 66]));
    assert!(is_encryption_key(&encryption(1)));
}

/// What the chain counted, for the entry at one position.
struct Chain {
    position: u64,
    admissions: Option<u64>,
    requests: Option<u64>,
}

impl Counted for Chain {
    fn admissions_from(&self, position: u64) -> Option<u64> {
        self.admissions.filter(|_| position == self.position)
    }

    fn requests_from(&self, position: u64) -> Option<u64> {
        self.requests.filter(|_| position == self.position)
    }
}

#[test]
fn a_request_without_an_approval_waits() {
    let mut log = Log::person();
    let entry = log.request(login_brings(&log, 2), 0, None);
    log.push(entry);
    let replayed = log.replay().expect("a good log");
    assert_eq!(replayed.waits, [1]);
    // Until the chain carried it out, the new computer is not trusted.
    let two = Computer::new(2).id();
    assert!(replayed.state.encryption.contains_key(&two));
    assert!(!replayed.settled.encryption.contains_key(&two));
    assert_eq!(replayed.settled.keys.head().0, 0);
    // Nor are the entries after it.
    let mut body = log.next(&[], None);
    for commit in &mut body.next {
        if *commit == device(1, 101) {
            *commit = device(1, 111);
        }
    }
    let entry = log.rotation(body, 101);
    log.push(entry);
    let after = log.replay().expect("a good log");
    assert_eq!(
        (after.waits, after.settled),
        (replayed.waits, replayed.settled)
    );
}

#[test]
fn a_request_number_is_skipped_only_where_the_chain_used_it() {
    let mut skipped = Log::person();
    let entry = skipped.request(login_brings(&skipped, 2), 3, None);
    skipped.push(entry);
    assert_eq!(skipped.replay().map(|r| r.waits), Ok(vec![1]));
    let chain = |requests| Chain {
        position: 1,
        admissions: None,
        requests: Some(requests),
    };
    assert!(skipped.replay_with(&chain(3)).is_ok());
    let counter = LogError::Entry(1, EntryError::Change(ChangeError::RequestCounter));
    assert_eq!(skipped.replay_with(&chain(2)).map(|_| ()), Err(counter));
    assert_eq!(skipped.replay_with(&chain(4)).map(|_| ()), Err(counter));
}

/// A recovery key sets the three-entry log back to position 2, so that
/// the computer `3` never joined, and the log goes on from there.
#[test]
fn a_recovery_key_sets_the_log_back() {
    let mut log = three();
    let first = log.entries[0].body.clone();
    let head = first.head(&log.account);
    let next = vec![
        device(1, 111),
        Commit::Recovery(Computer::new(NEXT_RECOVERY).id()),
        // The login's key was used up in the entry this replaces, and
        // stays so.
        Commit::Login(Computer::new(NEXT_LOGIN).id()),
    ];
    let body = Body {
        position: 2,
        prev: head,
        at: 4_000,
        signers: vec![public(1)],
        next,
        encryption: Vec::new(),
        new_implementation: None,
    };
    let entry = log.rotation(body, RECOVERY);
    log.push(entry);
    let replayed = log.replay().expect("a good log");
    assert_eq!(replayed.state.keys.head().0, 2);
    let named: Vec<_> = replayed.state.encryption.keys().copied().collect();
    assert_eq!(named, [Computer::new(1).id()]);
    // What follows follows the recovery, not the entries it replaced.
    let mut on = log.next(&[], None);
    on.at = 5_000;
    on.next[0] = device(1, 121);
    let entry = log.rotation(on.clone(), 111);
    log.push(entry);
    assert_eq!(log.replay().map(|r| r.state.keys.head().0), Ok(3));
    log.entries.pop();
    on.prev = three().entries[1].body.head(&log.account);
    let entry = log.rotation(on, 111);
    log.push(entry);
    assert_eq!(refused(&log), LogError::Entry(3, EntryError::WrongPrev));
}

#[test]
fn a_computer_the_wallet_admits_brings_the_encryption_key_it_signed() {
    let wallet = EthKey::from_seed(&[7; 32]);
    let start = Log::wallets(&wallet);
    let admit = |key: Vec<u8>, chain: &Chain| {
        let mut log = Log::wallets(&wallet);
        let body = log.next(&[], Some((2, 102)));
        let admission = Admission {
            account: wallet.address(),
            wallet: wallet.address(),
            genesis: start.keys().genesis(),
            device_key: Computer::new(2).key(),
            encryption_key: key,
            sequence: 0,
            deadline: 1 << 40,
        };
        let digest = body.change(&log.account).digest(&log.account);
        let entry = Entry {
            proof: Proof::Admission {
                wallet_signature: wallet.sign_admission(&admission, &ADMISSIONS),
                admission,
                admissions: ADMISSIONS,
                computer: signature(2, &digest),
                approval: None,
            },
            body,
        };
        log.push(entry);
        log.replay_with(chain)
    };
    let offline = Chain {
        position: 1,
        admissions: None,
        requests: None,
    };
    let replayed = admit(encryption(2), &offline).expect("a good log");
    assert_eq!(replayed.waits, [1]);
    let two = Computer::new(2).id();
    assert_eq!(replayed.state.encryption[&two], encryption(2));
    let other = Err(LogError::Entry(1, EntryError::Encryption));
    assert_eq!(admit(encryption(3), &offline), other);
    // An admission that the chain says a removal ended.
    let ended = Chain {
        admissions: Some(1),
        ..offline
    };
    let spent = Err(LogError::Entry(
        1,
        EntryError::Change(ChangeError::AdmissionSpent),
    ));
    assert_eq!(admit(encryption(2), &ended), spent);
}

const VECTORS: &str = include_str!("vectors/log.txt");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The digests of the three-entry log, pinned so that the format does not
/// move. `ISONOMIC_WRITE_LOG_VECTORS=1` writes the file again.
#[test]
fn the_vectors_hold() {
    let log = three();
    let replayed = log.replay().expect("a good log");
    let genesis = replayed.state.keys.genesis();
    let key = encryption(1);
    let mut lines = vec![
        "# The version 2 key log: the first computer's key, then each entry's head.".to_owned(),
        format!(
            "first-key {} {} {}",
            hex(&genesis),
            hex(&key),
            hex(&first_key_digest(&genesis, &key))
        ),
    ];
    for entry in &log.entries {
        let body = &entry.body;
        lines.push(format!(
            "entry {} {} {}",
            body.position,
            hex(&body.prev),
            hex(&body.head(&log.account))
        ));
    }
    let text = lines.join("\n") + "\n";
    if std::env::var_os("ISONOMIC_WRITE_LOG_VECTORS").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/log.txt");
        std::fs::write(path, &text).expect("written");
    } else {
        assert_eq!(VECTORS, text);
    }
}
