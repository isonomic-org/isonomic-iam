// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Who may change which keys of an account, in version 2, against what the
//! account contract did with the contracts' own examples.

#[path = "support/computer.rs"]
mod computer;
mod support;

use computer::Computer;
use id_eth::admission::{Admission, Commit, Contract, GenesisRecord, Key, Kind};
use id_eth::change::{KeyChange, LoginChange};
use id_eth::keys::{factory_address, ChangeError, KeySets, KeySignature, Timing};
use id_eth::EthKey;
use support::{commit, examples, fixed, p256, Example, Signed, KEY_CHANGES, LOGIN_CHANGES};

const ACCOUNTS: &str = include_str!("vectors/accounts.txt");

/// The first record of each account, with its genesis and its address.
fn records(text: &str) -> Vec<(GenesisRecord, [u8; 32], [u8; 20])> {
    let mut all: Vec<(GenesisRecord, _, _)> = Vec::new();
    for line in text.lines() {
        let l: Vec<&str> = line.split(' ').collect();
        match (l[0], all.last_mut()) {
            ("record", _) => all.push((
                GenesisRecord {
                    kind: Kind::Person,
                    signer: Key::Public(p256(l[4])),
                    next: Vec::new(),
                    nonce: fixed(l[5]),
                },
                fixed(l[6]),
                fixed(l[7]),
            )),
            ("commit", Some((record, _, _))) => record.next.push(commit(&l)),
            _ => {}
        }
    }
    all
}

/// The account of the example record `n`, as it starts.
fn account(n: usize, chain_id: u64) -> KeySets {
    let (record, genesis, address) = records(ACCOUNTS).swap_remove(n);
    let keys = KeySets::start(&record, Contract { chain_id, address }, false);
    let keys = keys.expect("a good record");
    assert_eq!(keys.genesis(), genesis);
    assert_eq!(keys.head(), (0, genesis));
    keys
}

fn change(example: &Example) -> &KeyChange {
    match &example.signed {
        Signed::Change(change) => change,
        Signed::Login(request) => &request.change,
        Signed::Objection(o) => panic!("the no to request {} changes no key", o.counter),
        Signed::Hold(h) => panic!("the hold of request {} changes no key", h.counter),
    }
}

/// Signature `n` of an example, by a P-256 key.
fn signature(example: &Example, n: usize) -> KeySignature<'_> {
    match &example.signatures[n] {
        (Key::Public(key), signature, _) => KeySignature { key, signature },
        (Key::Wallet(_), ..) => panic!("a wallet's"),
    }
}

/// Moves `keys` on, as when the chain carried the change out.
fn carry_out(
    keys: &mut KeySets,
    result: Result<(Timing, KeySets), ChangeError>,
) -> Result<Timing, ChangeError> {
    result.map(|(timing, after)| {
        *keys = after;
        timing
    })
}

fn assert_holds(keys: &KeySets, change: &KeyChange) {
    assert_eq!(keys.head(), (change.position, change.head));
    assert_eq!(keys.signers(), change.signers_after);
    assert_eq!(keys.next(), change.next_after);
}

#[test]
fn a_factorys_account_is_at_the_address_of_its_genesis() {
    let (_, genesis, address) = records(ACCOUNTS).swap_remove(0);
    let line = ACCOUNTS.lines().find_map(|l| l.strip_prefix("factory "));
    let (factory, code) = line.and_then(|l| l.split_once(' ')).expect("a factory");
    let at = factory_address(&fixed(factory), &genesis, &fixed(code));
    assert_eq!(at, address);
}

#[test]
fn a_rotation_key_changes_what_the_contract_lets_it() {
    let all = examples(KEY_CHANGES);
    let outcomes: Vec<_> = ACCOUNTS
        .lines()
        .filter_map(|l| l.strip_prefix("outcome "))
        .collect();
    assert_eq!(outcomes.len(), all.len());
    let mut keys = account(0, all[0].account.chain_id);
    for (example, outcome) in all.iter().zip(outcomes).take(11) {
        assert_eq!(example.signed.digest(&example.account), example.digest);
        let result = keys.rotate(change(example), signature(example, 0));
        let expected = match outcome {
            "applied" => Ok(()),
            "RotationKeyUsed" => Err(ChangeError::SignerUsed),
            "KeyChangeNotSigned" => Err(ChangeError::NotSigned),
            "PositionNotNext" => Err(ChangeError::NotNext),
            "RecoveryKeyRequired" => Err(ChangeError::RecoveryOnly),
            "KeyUsed" => Err(ChangeError::KeyUsed),
            other => panic!("{other}"),
        };
        assert_eq!(
            result.as_ref().map(|_| ()).map_err(|e| *e),
            expected,
            "{outcome}"
        );
        if let Ok(after) = result {
            assert_holds(&after, change(example));
            keys = after;
        }
    }
}

/// The two requests of the first account that a computer approved, and the
/// wallet's, which waits.
#[test]
fn a_login_changes_what_the_contract_lets_it() {
    let all = examples(LOGIN_CHANGES);
    let requests: Vec<(&Example, &LoginChange)> = all
        .iter()
        .filter_map(|e| match &e.signed {
            Signed::Login(request) => Some((e, request)),
            _ => None,
        })
        .collect();
    let login = |e: &Example| (e.signatures[0].0.clone(), e.signatures[0].1.clone());
    let chain = all[0].account.chain_id;

    let (waits, request) = requests[0];
    let (key, sig) = login(waits);
    let mut keys = account(2, chain);
    let (timing, after) = keys.request(request, (&key, &sig), None).expect("asked");
    assert_eq!(timing, Timing::AfterWait);
    assert_holds(&after, &request.change);

    // A computer objected, so the next request is about the same keys. Its
    // number is used all the same.
    keys.requests_from(1);
    for (example, request) in &requests[1..3] {
        let (key, sig) = login(example);
        let by = (&key, sig.as_slice());
        let refused = Err(ChangeError::NotApproved);
        assert_eq!(keys.request(request, by, None).map(|_| ()), refused);
        // The login's own signature is no computer's.
        assert_eq!(
            keys.request(request, by, Some(signature(example, 0)))
                .map(|_| ()),
            refused
        );
        let approval = Some(signature(example, 1));
        let result = keys.request(request, by, approval);
        assert_eq!(carry_out(&mut keys, result), Ok(Timing::AtOnce));
        assert_holds(&keys, &request.change);
        // A request is used once, also where a recovery sets the log back.
        assert_eq!(
            keys.request(request, by, approval).map(|_| ()),
            Err(ChangeError::RequestCounter)
        );
    }

    let (wallets, request) = requests[3];
    let (key, sig) = login(wallets);
    let mut keys = account(3, chain);
    let result = keys.request(request, (&key, &sig), None);
    assert_eq!(carry_out(&mut keys, result), Ok(Timing::AfterWait));
    assert_holds(&keys, &request.change);
    assert!(keys.next().contains(&Commit::Login(key.id())));
}

const ADMISSIONS: Contract = Contract {
    chain_id: 4242,
    address: [9; 20],
};

/// An account at its wallet's own address, with the computer `1`.
fn wallets_account() -> (KeySets, EthKey) {
    let wallet = EthKey::from_seed(&[7; 32]);
    let first = Computer::new(1);
    let record = GenesisRecord {
        kind: Kind::Person,
        signer: Key::Public(first.key()),
        next: vec![
            Commit::Device {
                fingerprint: Computer::new(101).id(),
                device: first.id(),
            },
            Commit::Login(Key::Wallet(wallet.address()).id()),
        ],
        nonce: [3; 16],
    };
    let at = Contract {
        chain_id: 4242,
        address: wallet.address(),
    };
    let keys = KeySets::start(&record, at, true).expect("a good record");
    (keys, wallet)
}

/// The next change of `keys`, by which the computers `leave` go and the
/// computer `joins` comes, with a rotation key of its own.
fn next_change(keys: &KeySets, leave: &[[u8; 32]], joins: Option<u8>) -> KeyChange {
    let (mut signers, mut next) = (keys.signers().to_vec(), keys.next().to_vec());
    signers.retain(|key| !leave.contains(&key.id()));
    next.retain(|c| !matches!(c, Commit::Device { device, .. } if leave.contains(device)));
    if let Some(seed) = joins {
        signers.push(Key::Public(Computer::new(seed).key()));
        next.push(Commit::Device {
            fingerprint: Computer::new(100 + seed).id(),
            device: Computer::new(seed).id(),
        });
    }
    KeyChange {
        position: keys.head().0 + 1,
        head: [1; 32],
        signers_after: signers,
        next_after: next,
        new_implementation: None,
    }
}

fn admission(keys: &KeySets, wallet: &EthKey, computer: u8, sequence: u64) -> Admission {
    Admission {
        account: wallet.address(),
        wallet: wallet.address(),
        genesis: keys.genesis(),
        device_key: Computer::new(computer).key(),
        encryption_key: vec![1],
        sequence,
        deadline: 1,
    }
}

/// The computer `computer` makes `change` on the word of `admission`, with
/// the approval of the computer `approver`.
fn join(
    keys: &mut KeySets,
    change: &KeyChange,
    computer: u8,
    (admission, wallet, contract): (&Admission, &EthKey, &Contract),
    approver: Option<u8>,
) -> Result<Timing, ChangeError> {
    let digest = change.digest(keys.account());
    let sign = |seed| (Computer::new(seed).key(), Computer::new(seed).sign(&digest));
    let (key, signature) = sign(computer);
    let by = KeySignature {
        key: &key,
        signature: &signature,
    };
    let approver = approver.map(sign);
    let approval = approver
        .as_ref()
        .map(|(key, signature)| KeySignature { key, signature });
    let word = wallet.sign_admission(admission, contract);
    let result = keys.join(change, by, (admission, &word), contract, approval);
    carry_out(keys, result)
}

#[test]
fn a_computer_the_wallet_admits_adds_itself_and_nothing_else() {
    let (start, wallet) = wallets_account();
    let good = admission(&start, &wallet, 2, 4);
    let word = (&good, &wallet, &ADMISSIONS);
    let change = next_change(&start, &[], Some(2));

    let mut keys = start.clone();
    assert_eq!(
        join(&mut keys, &change, 2, word, None),
        Ok(Timing::AfterWait)
    );
    assert_holds(&keys, &change);
    // Its admission, and every earlier one, is used up.
    let third = next_change(&keys, &[], Some(3));
    for (sequence, expected) in [
        (3, Err(ChangeError::AdmissionSpent)),
        (4, Err(ChangeError::AdmissionSpent)),
        (5, Ok(Timing::AtOnce)),
    ] {
        let next = admission(&keys, &wallet, 3, sequence);
        let word = (&next, &wallet, &ADMISSIONS);
        assert_eq!(join(&mut keys, &third, 3, word, Some(1)), expected);
    }

    // One the chain says a removal ended.
    let mut ended = start.clone();
    ended.admissions_from(5);
    ended.admissions_from(2);
    let spent = Err(ChangeError::AdmissionSpent);
    assert_eq!(join(&mut ended, &change, 2, word, None), spent);

    let refused = |change: &KeyChange, by, approver| {
        join(&mut start.clone(), change, by, word, approver).expect_err("refused")
    };
    // By a computer that is not there, or is only joining.
    assert_eq!(refused(&change, 2, Some(3)), ChangeError::NotApproved);
    assert_eq!(refused(&change, 2, Some(2)), ChangeError::NotApproved);
    assert_eq!(refused(&change, 3, None), ChangeError::NotAdmitted);
    let first = Computer::new(1).id();
    let limit = ChangeError::LoginLimit;
    assert_eq!(
        refused(&next_change(&start, &[first], Some(2)), 2, None),
        limit
    );
    assert_eq!(refused(&next_change(&start, &[], Some(3)), 2, None), limit);
    assert_eq!(
        refused(&next_change(&start, &[first], None), 2, None),
        limit
    );
}

#[test]
fn a_wallets_admission_is_for_one_account_and_computer() {
    let (start, wallet) = wallets_account();
    let good = admission(&start, &wallet, 2, 0);
    let change = next_change(&start, &[], Some(2));
    let refused = |edit: &dyn Fn(&mut Admission), contract: &Contract| {
        let mut other = good.clone();
        edit(&mut other);
        let word = (&other, &wallet, contract);
        join(&mut start.clone(), &change, 2, word, None).err()
    };
    let not_admitted = Some(ChangeError::NotAdmitted);
    assert_eq!(refused(&|_| (), &ADMISSIONS), None);
    assert_eq!(refused(&|a| a.genesis[0] ^= 1, &ADMISSIONS), not_admitted);
    assert_eq!(refused(&|a| a.account[0] ^= 1, &ADMISSIONS), not_admitted);
    let third = Computer::new(3).key();
    assert_eq!(
        refused(&|a| a.device_key = third.clone(), &ADMISSIONS),
        not_admitted
    );
    let not_login = Some(ChangeError::NotLogin);
    assert_eq!(refused(&|a| a.wallet[0] ^= 1, &ADMISSIONS), not_login);
    let elsewhere = Contract {
        chain_id: 1,
        ..ADMISSIONS
    };
    assert_eq!(refused(&|_| (), &elsewhere), not_admitted);
    // Signed by another wallet.
    let word = (&good, &EthKey::from_seed(&[8; 32]), &ADMISSIONS);
    let result = join(&mut start.clone(), &change, 2, word, None);
    assert_eq!(result.err(), not_admitted);
}

/// A computer that signed itself out comes back with new keys only, and
/// nothing waits when no computer is left.
#[test]
fn out_of_the_only_computer_and_back_by_the_wallet() {
    let (mut keys, wallet) = wallets_account();
    let first = Computer::new(1).id();
    let out = next_change(&keys, &[first], None);
    let rotation = Computer::new(101);
    let signature = rotation.sign(&out.digest(keys.account()));
    let key = rotation.key();
    let by = KeySignature {
        key: &key,
        signature: &signature,
    };
    keys = keys.rotate(&out, by).expect("signed out");
    assert!(keys.signers().is_empty());

    let mut again = next_change(&keys, &[], Some(1));
    let word = admission(&keys, &wallet, 1, 0);
    let word = (&word, &wallet, &ADMISSIONS);
    again.next_after[1] = Commit::Device {
        fingerprint: [5; 32],
        device: first,
    };
    let left = Err(ChangeError::KeyLeft);
    assert_eq!(join(&mut keys, &again, 1, word, None), left);

    let new = next_change(&keys, &[], Some(2));
    let word = admission(&keys, &wallet, 2, 0);
    let word = (&word, &wallet, &ADMISSIONS);
    assert_eq!(join(&mut keys, &new, 2, word, None), Ok(Timing::AtOnce));
}

/// A wallet asks to remove a computer, and to add one it signs an admission.
#[test]
fn the_wallet_an_account_is_at_only_removes_by_request() {
    let (start, wallet) = wallets_account();
    let me = Key::Wallet(wallet.address());
    let first = Computer::new(1).id();
    let ask = |removed: &[[u8; 32]], joins: Option<u8>| {
        let mut keys = start.clone();
        let request = LoginChange {
            counter: 0,
            deadline: 1,
            at_once: false,
            removed: removed.to_vec(),
            added: joins.map(|seed| Computer::new(seed).id()),
            change: next_change(&keys, removed, joins),
        };
        let signature = wallet.sign_login_change(&request, keys.account());
        let result = keys.request(&request, (&me, &signature), None);
        let timing = carry_out(&mut keys, result);
        (timing, keys)
    };
    let limit = Err(ChangeError::LoginLimit);
    assert_eq!(ask(&[], Some(2)).0, limit);
    assert_eq!(ask(&[], None).0, limit);
    assert_eq!(ask(&[first], Some(2)).0, Ok(Timing::AfterWait));
    // A wallet's own account may be left without a computer.
    let (timing, keys) = ask(&[first], None);
    assert_eq!(timing, Ok(Timing::AfterWait));
    assert!(keys.signers().is_empty());
}

/// A recovery the contract refuses uses nothing up: the same key signs the
/// change again, at a position it takes.
#[test]
fn a_refused_recovery_is_signed_again_by_the_same_key() {
    let all = examples(KEY_CHANGES);
    let mut keys = account(0, all[0].account.chain_id);
    for example in &all[..7] {
        if let Ok(after) = keys.rotate(change(example), signature(example, 0)) {
            keys = after;
        }
    }
    let [zero, skips, back] = [&all[7], &all[8], &all[9]];
    let by = |e: &Example| e.signatures[0].0.clone();
    assert!(by(zero) == by(back) && by(skips) == by(back));
    let positions = [zero, skips, back].map(|e| change(e).position);
    assert_eq!((positions, keys.head().0), ([0, 4, 1], 2));
    for refused in [zero, skips] {
        let answer = keys.rotate(change(refused), signature(refused, 0));
        assert_eq!(answer.err(), Some(ChangeError::NotNext));
    }
    let after = keys
        .rotate(change(back), signature(back, 0))
        .expect("taken");
    assert_holds(&after, change(back));
}

#[test]
fn neither_admission_nor_login_can_authorize_an_upgrade() {
    let (start, wallet) = wallets_account();
    let mut keys = start.clone();
    let admission = admission(&keys, &wallet, 2, 0);
    let mut change = next_change(&keys, &[], Some(2));
    change.new_implementation = Some([17; 20]);
    let word = (&admission, &wallet, &ADMISSIONS);
    assert_eq!(
        join(&mut keys, &change, 2, word, Some(1)),
        Err(ChangeError::LoginLimit)
    );
    assert_eq!(keys, start);

    let removed = [Computer::new(1).id()];
    let mut request = LoginChange {
        counter: 0,
        deadline: 1,
        at_once: false,
        removed: removed.to_vec(),
        added: None,
        change: next_change(&keys, &removed, None),
    };
    request.change.new_implementation = Some([17; 20]);
    let signature = wallet.sign_login_change(&request, keys.account());
    let login = Key::Wallet(wallet.address());
    assert_eq!(
        keys.request(&request, (&login, &signature), None),
        Err(ChangeError::LoginLimit)
    );
    assert_eq!(keys, start);

    let mut outcomes = Vec::new();
    for implementation in [None, Some([0; 20])] {
        let mut admitted = start.clone();
        change.new_implementation = implementation;
        assert_eq!(
            join(&mut admitted, &change, 2, word, Some(1)),
            Ok(Timing::AtOnce)
        );
        request.change.new_implementation = implementation;
        let signature = wallet.sign_login_change(&request, keys.account());
        let removed = keys
            .request(&request, (&login, &signature), None)
            .expect("valid request");
        outcomes.push((admitted, removed));
    }
    assert_eq!(outcomes[0], outcomes[1]);
}
