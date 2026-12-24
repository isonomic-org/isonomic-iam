// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A wallet's own account, read back from what a real contract gave, and
//! what a node could make of it.

use id_core::{KeyAlg, PublicKey};
use id_eth::admission::{Admission, Commit, Contract, GenesisRecord, Key, Kind};
use id_eth::wallet::{
    admit_call, key_change_topic, log_topics, next_sequence_call, Answers, Log, WalletAccount,
    WalletError,
};
use id_eth::{keccak256, EthKey};
use p256::ecdsa::SigningKey;

const EXAMPLES: &str = include_str!("vectors/wallet-accounts.txt");

fn bytes(hex: &str) -> Vec<u8> {
    let pairs = hex.as_bytes().chunks(2);
    let byte = |pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok();
    pairs.map(byte).collect::<Option<_>>().expect("hex")
}

fn fixed<const N: usize>(hex: &str) -> [u8; N] {
    bytes(hex).try_into().expect("length")
}

/// The words of each line that starts with `name`.
fn lines(name: &str) -> impl Iterator<Item = Vec<&'static str>> + '_ {
    let words = |l: &'static str| l.split(' ').collect::<Vec<_>>();
    let named = move |w: &Vec<&str>| w[0] == name;
    EXAMPLES.lines().map(words).filter(named)
}

fn public_key(hex: &str) -> PublicKey {
    let key = bytes(hex);
    let alg = [KeyAlg::Ed25519, KeyAlg::P256][usize::from(key[0]) - 1];
    PublicKey::new(alg, key[1..].to_vec()).expect("a key")
}

fn key(seed: u8) -> PublicKey {
    let key = SigningKey::from_slice(&[seed; 32]).expect("a key");
    let point = key.verifying_key().to_encoded_point(false);
    PublicKey::new(KeyAlg::P256, point.as_bytes().to_vec()).expect("a P-256 key")
}

const CONTRACT: Contract = Contract {
    chain_id: 901,
    address: [9; 20],
};

fn wallet() -> EthKey {
    EthKey::from_seed(&[7; 32])
}

/// What a node gives for a wallet that never was more.
fn answers<'a>(next_sequence: &'a [u8], logs: &'a [Log]) -> Answers<'a> {
    Answers {
        key_changes: &[],
        next_sequence,
        logs,
    }
}

fn word(n: usize) -> [u8; 32] {
    let mut out = [0; 32];
    out[24..].copy_from_slice(&(n as u64).to_be_bytes());
    out
}

/// The log of an admission, as the contract writes it.
fn log(admission: &Admission, signature: &[u8]) -> Log {
    let id = Key::Public(admission.device_key.clone()).id();
    let [event, account] = log_topics(&admission.account);
    let [_, wallet] = log_topics(&admission.wallet);
    let long = |bytes: &[u8]| {
        let mut out = [&word(bytes.len())[..], bytes].concat();
        out.resize(out.len().next_multiple_of(32), 0);
        out
    };
    let scheme = if admission.device_key.alg == KeyAlg::P256 {
        2
    } else {
        1
    };
    let key = long(&[&[scheme], &admission.device_key.bytes[..]].concat());
    let seal = long(&admission.encryption_key);
    let number = |n: u64| word(usize::try_from(n).expect("small"));
    let head = [
        number(admission.sequence),
        admission.genesis,
        word(192),
        word(192 + key.len()),
        number(admission.deadline),
        word(192 + key.len() + seal.len()),
    ];
    Log {
        topics: vec![event, account, wallet, id],
        data: [head.concat(), key, seal, long(signature)].concat(),
    }
}

fn signed(admission: &Admission) -> Log {
    log(admission, &wallet().sign_admission(admission, &CONTRACT))
}

fn read(next: usize, logs: &[Log]) -> Result<WalletAccount, WalletError> {
    let next = word(next);
    let answers = answers(&next, logs);
    WalletAccount::read(wallet().address(), &CONTRACT, &answers)
}

fn record() -> GenesisRecord {
    let device = Commit::Device {
        fingerprint: Key::Public(key(101)).id(),
        device: Key::Public(key(1)).id(),
    };
    let login = Commit::Login(Key::Wallet(wallet().address()).id());
    GenesisRecord {
        kind: Kind::Person,
        signer: Key::Public(key(1)),
        next: vec![device, login],
        nonce: [3; 16],
    }
}

/// The admissions of the computers 1 and 2.
fn two() -> (Admission, Admission) {
    let none = read(0, &[]).expect("no account");
    let first = none.start(&record(), vec![1], 5).expect("a start");
    let one = read(1, &[signed(&first)]).expect("an account");
    let second = one.admit(key(2), vec![2], 5).expect("another computer");
    (first, second.expect("an account"))
}

#[test]
fn what_a_real_contract_gave_reads_as_the_account() {
    let contract = lines("contract").next().expect("a contract");
    let contract = Contract {
        chain_id: contract[1].parse().expect("a number"),
        address: fixed(contract[2]),
    };
    let wallet = fixed(lines("wallet").next().expect("a wallet")[1]);
    let logs: Vec<Log> = lines("log")
        .map(|l| Log {
            topics: l[1..5].iter().map(|t| fixed(t)).collect(),
            data: bytes(l[5]),
        })
        .collect();
    let account =
        WalletAccount::read(wallet, &contract, &answers(&word(2), &logs)).expect("an account");
    assert_eq!(account.computers().len(), 2);
    for (computer, log) in account.computers().iter().zip(&logs) {
        let id = Key::Public(computer.device_key.clone()).id();
        assert_eq!(log.topics[3], id);
        assert_eq!(account.computer(&computer.device_key), Some(computer));
    }
    // The logs these tests make have the contract's own form.
    let data = &logs[1].data;
    let admission = Admission {
        account: wallet,
        wallet,
        genesis: account.genesis().expect("a genesis"),
        device_key: account.computers()[1].device_key.clone(),
        encryption_key: account.computers()[1].encryption_key.clone(),
        sequence: 1,
        deadline: u64::from_be_bytes(data[152..160].try_into().expect("8 bytes")),
    };
    let signature = &data[data.len() - 96..][..65];
    assert_eq!(log(&admission, signature), logs[1]);
}

#[test]
fn the_calls_are_the_contracts() {
    let calls: Vec<_> = lines("call").collect();
    assert_eq!(calls.len(), 4);
    for call in calls {
        let admission = Admission {
            account: fixed(call[1]),
            wallet: fixed(call[2]),
            genesis: fixed(call[3]),
            device_key: public_key(call[4]),
            encryption_key: bytes(call[5]),
            sequence: call[6].parse().expect("a number"),
            deadline: call[7].parse().expect("a number"),
        };
        assert_eq!(admit_call(&admission, &bytes(call[8])), bytes(call[9]));
    }
    let ask = next_sequence_call(&[5; 20]);
    assert_eq!(ask[..4], keccak256(&[b"nextSequence(address)"])[..4]);
    assert_eq!((ask.len(), &ask[16..]), (36, &[5; 20][..]));
}

#[test]
fn an_account_starts_once_and_from_a_good_record() {
    let none = read(0, &[]).expect("no account");
    assert_eq!((none.genesis(), none.computers().len()), (None, 0));
    assert_eq!(none.admit(key(1), vec![1], 5), Ok(None));
    let bad = Err(WalletError::BadRecord);
    // Without the wallet as its login, with another one, by the wallet's own
    // key, and one the contract refuses.
    let mut record_without = record();
    record_without.next.pop();
    assert_eq!(none.start(&record_without, vec![1], 5), bad);
    let mut other = record();
    other.next[1] = Commit::Login([8; 32]);
    assert_eq!(none.start(&other, vec![1], 5), bad);
    let mut own = record();
    own.signer = Key::Wallet([4; 20]);
    own.next.remove(0);
    assert_eq!(none.start(&own, vec![1], 5), bad);
    let mut empty = record();
    empty.next.push(Commit::Recovery([0; 32]));
    assert_eq!(none.start(&empty, vec![1], 5), bad);

    // Keys the contract would refuse are not put before the wallet.
    let keys = Err(WalletError::BadKeys);
    assert_eq!(none.start(&record(), vec![], 5), keys);
    assert_eq!(none.start(&record(), vec![1; 2049], 5), keys);

    let (first, _) = two();
    let one = read(1, &[signed(&first)]).expect("an account");
    assert_eq!(one.genesis(), record().genesis(Some(&first.wallet)).ok());
    let off = PublicKey::new(KeyAlg::P256, vec![4; 65]).expect("the length");
    assert_eq!(one.admit(off, vec![1], 5), Err(WalletError::BadKeys));
    let again = one.start(&record(), vec![1], 5);
    assert_eq!(again, Err(WalletError::HasAccount));
}

#[test]
fn a_node_cannot_show_a_computer_the_wallet_never_signed_for() {
    let (first, second) = two();
    let logs = [signed(&first), signed(&second)];
    let account = read(2, &logs).expect("an account");
    let keys: Vec<_> = account.computers().iter().map(|c| &c.device_key).collect();
    assert_eq!(keys, [&key(1), &key(2)]);

    let gap = Err(WalletError::Incomplete);
    assert_eq!(read(2, &logs[..1]), gap);
    assert_eq!(read(1, &logs), gap);
    assert_eq!(read(1, &logs[1..]), gap);
    assert_eq!(read(2, &[logs[1].clone(), logs[0].clone()]), gap);
    assert_eq!(read(2, &[logs[0].clone(), logs[0].clone()]), gap);

    // Another computer, key or number under the wallet's signature is left
    // out, and does not keep the account from being read.
    let signature = wallet().sign_admission(&second, &CONTRACT);
    let one = read(1, &logs[..1]).expect("an account");
    let left_out = |admission: &Admission, signature: &[u8]| {
        let logs = [logs[0].clone(), log(admission, signature)];
        let account = read(2, &logs).expect("an account");
        assert_eq!(account.computers(), one.computers());
        let there = &account.unverified()[0];
        assert_eq!(there.device_key, admission.device_key);
        // The contract has its encryption key all the same.
        let other = account.admit(there.device_key.clone(), vec![8], 5);
        assert_eq!(other, Err(WalletError::OtherEncryptionKey));
        let third = account.admit(key(4), vec![4], 5).expect("a computer");
        assert_eq!(third.map(|a| a.sequence), Some(2));
        // Once the wallet's key signs for it, it is in.
        let mut again = admission.clone();
        again.sequence = 2;
        let logs = [&logs[..], &[signed(&again)]].concat();
        let account = read(3, &logs).expect("an account");
        assert_eq!(
            (account.computers().len(), account.unverified()),
            (2, &[][..])
        );
        // Alone it lets nobody in, and the wallet can still go on.
        let mut first = admission.clone();
        first.sequence = 0;
        let alone = read(1, &[log(&first, signature)]).expect("an account");
        assert_eq!((alone.computers(), alone.unverified().len()), (&[][..], 1));
        let next = alone.admit(key(4), vec![4], 5).expect("a computer");
        let next = next.map(|a| (a.genesis, a.sequence));
        assert_eq!(next, Some((first.genesis, 1)));
    };
    let mut other = second.clone();
    other.device_key = key(3);
    left_out(&other, &signature);
    let mut other = second.clone();
    other.encryption_key = vec![3];
    left_out(&other, &signature);
    let mut other = second.clone();
    other.deadline += 1;
    left_out(&other, &signature);
    let stranger = EthKey::from_seed(&[8; 32]).sign_admission(&second, &CONTRACT);
    left_out(&second, &stranger);
    left_out(&second, &[&[0; 32], &signature[..]].concat());
    // The same signature in the forms a wallet's own code could take.
    let mut other_s = signature.clone();
    let s = k256::NonZeroScalar::try_from(&signature[32..64]).expect("a scalar");
    other_s[32..64].copy_from_slice(&(-*s).to_bytes());
    other_s[64] = 27 + 28 - signature[64];
    let mut short = signature[..64].to_vec();
    short[32] |= (signature[64] - 27) << 7;
    let mut from_zero = signature.clone();
    from_zero[64] -= 27;
    let mut from_zero_other_s = other_s.clone();
    from_zero_other_s[64] -= 27;
    for form in [&other_s, &short, &from_zero, &from_zero_other_s] {
        let logs = [logs[0].clone(), log(&second, form)];
        assert_eq!(read(2, &logs), Ok(account.clone()));
        let mut wrong = form.clone();
        wrong[5] ^= 1;
        left_out(&second, &wrong);
    }
    // Signed for another chain.
    let elsewhere = Contract {
        chain_id: 1,
        ..CONTRACT
    };
    let next = word(2);
    let there = WalletAccount::read(wallet().address(), &elsewhere, &answers(&next, &logs));
    assert_eq!(there.map(|a| a.computers().len()), Ok(0));
}

#[test]
fn an_account_that_holds_its_own_computers_is_not_read_from_the_list() {
    let (first, _) = two();
    let logs = [signed(&first)];
    let with = |key_changes: &[Log], next_sequence: &[u8]| {
        let answers = Answers {
            key_changes,
            next_sequence,
            logs: &logs,
        };
        WalletAccount::read(wallet().address(), &CONTRACT, &answers).err()
    };
    let topic = lines("keys-changed").next().expect("a topic")[1];
    assert_eq!(key_change_topic(), fixed(topic));
    let set_up = Log {
        topics: vec![key_change_topic(), word(0), first.genesis],
        data: word(0).to_vec(),
    };
    assert_eq!(with(&[set_up], &word(1)), Some(WalletError::KeepsOwnKeys));
    assert_eq!(with(&[], &word(1)), None);
    // No count, or none that a contract can give.
    assert_eq!(with(&[], &[]), Some(WalletError::Incomplete));
    assert_eq!(with(&[], &[1; 32]), Some(WalletError::Incomplete));
}

#[test]
fn an_account_keeps_its_genesis_and_its_encryption_keys() {
    let (first, second) = two();
    let mut other = second.clone();
    other.genesis = [4; 32];
    let logs = [signed(&first), signed(&other)];
    assert_eq!(read(2, &logs), Err(WalletError::OtherGenesis));

    // The same computer again is there once, and only with the same key.
    let mut again = first.clone();
    again.sequence = 1;
    let account = read(2, &[signed(&first), signed(&again)]).expect("an account");
    assert_eq!(account.computers().len(), 1);
    let third = account.admit(key(3), vec![3], 5).expect("a computer");
    assert_eq!(third.map(|a| a.sequence), Some(2));
    again.encryption_key = vec![9];
    let changed = Err(WalletError::OtherEncryptionKey);
    assert_eq!(read(2, &[signed(&first), signed(&again)]), changed);
    let refused = account.admit(key(1), vec![9], 5);
    assert_eq!(refused, Err(WalletError::OtherEncryptionKey));
    assert!(account.admit(key(1), vec![1], 5).is_ok());
}

#[test]
fn a_log_that_is_not_an_admission_to_the_account_is_refused() {
    let (first, _) = two();
    let good = signed(&first);
    let refused = |edit: &dyn Fn(&mut Log)| {
        let mut log = good.clone();
        edit(&mut log);
        read(1, &[log]).err()
    };
    let lets_in = |edit: &dyn Fn(&mut Log)| {
        let mut log = good.clone();
        edit(&mut log);
        read(1, &[log]).is_ok_and(|a| !a.computers().is_empty())
    };
    let bad = Some(WalletError::BadLog);
    assert!(lets_in(&|_| ()));
    for topic in 0..4 {
        assert_eq!(refused(&|l| l.topics[topic][31] ^= 1), bad, "{topic}");
    }
    assert_eq!(refused(&|l| l.topics.truncate(3)), bad);
    assert_eq!(refused(&|l| l.data.clear()), bad);
    // Offsets, lengths and numbers no log can have.
    for word in [0, 2, 3, 4, 5, 6] {
        assert_eq!(refused(&|l| l.data[word * 32..][..32].fill(0xff)), bad);
        let high = |l: &mut Log| l.data[word * 32 + 24..][..8].fill(0xff);
        assert!(!lets_in(&high), "{word}");
    }
    // Cut short anywhere, it reads as nothing or the signature is not whole.
    for len in 0..good.data.len() - 31 {
        assert!(!lets_in(&|l| l.data.truncate(len)), "{len}");
    }
}
