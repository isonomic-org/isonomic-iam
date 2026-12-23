// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The owner wallet's signature letting a new computer into a wallet
//! account, and every way it is refused.

use iam_account::{
    Account, AccountError, AccountKind, Admission, AdmissionContract, Email, JoinWay, JoiningKeys,
    KeyHolder, WalletJoin, WalletRefusal,
};
use id_core::log::{BindingCheck, Commitment, Kind, Log, Op};
use id_core::{KeyAlg, PublicKey, Signer};
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];
const CONTRACT: AdmissionContract = AdmissionContract {
    chain_id: 8453,
    address: [0xad; 20],
};
const NOW: u64 = 1_000;
const DEADLINE: u64 = 1_600;

/// A new P-256 key. Labels are made unique, since a store takes each once.
fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let label = format!("{label}-{}", COUNT.fetch_add(1, Ordering::Relaxed));
    StoredKey::generate(store.clone(), KeyAlg::P256, &label).expect("key")
}

fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

/// A wallet account on one computer: its log binds `wallet`, `rot` signs
/// the next entry and `kit` is the recovery key.
struct World {
    store: Arc<dyn KeyStore>,
    log: Log,
    rot: StoredKey,
    kit: StoredKey,
    wallet: EthKey,
    account: Account,
}

fn world() -> World {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let add = Op::add(d1.public_key());
    let mut log =
        Log::create(Kind::Person, None, vec![add], vec![dev(&r1), rec], 100, &d1).expect("new");
    let wallet = EthKey::generate();
    let r2 = key(&store, "r2");
    let ops = vec![Op::Bind(wallet.bind_owner(log.id()))];
    log.append(ops, vec![dev(&r2), rec], 110, &r1, CHECKS)
        .expect("bind");
    let account = Account::local(log.id().clone())
        .connect_wallet(log.state())
        .expect("connect");
    World {
        store,
        log,
        rot: r2,
        kit,
        wallet,
        account,
    }
}

impl World {
    fn rec(&self) -> Commitment {
        Commitment::recovery(&self.kit.public_key())
    }

    /// What the wallet signs for `computer`, bringing rotation key `rot`.
    fn join(&self, computer: &PublicKey) -> WalletJoin {
        WalletJoin {
            account: self.wallet.address(),
            wallet: self.wallet.address(),
            genesis: self.log.id().genesis().expect("an id"),
            device_key: computer.clone(),
            encryption_key: enc(7),
            sequence: self.log.state().vouched.map_or(0, |n| n + 1),
            deadline: DEADLINE,
            contract: CONTRACT,
        }
    }

    fn check(&self, join: &WalletJoin, sig: &[u8]) -> Result<Admission, AccountError> {
        self.account
            .admit_by_wallet(&self.log, join, sig, &CONTRACT, NOW)
    }

    /// One entry signed by the current rotation key, with a fresh one next.
    fn append(&mut self, ops: Vec<Op>) {
        let fresh = key(&self.store, "next");
        let next = vec![dev(&fresh), self.rec()];
        let at = self.log.state().at + 1;
        self.log
            .append(ops, next, at, &self.rot, CHECKS)
            .expect("append");
        self.rot = fresh;
    }
}

fn refused(r: WalletRefusal) -> Result<Admission, AccountError> {
    Err(AccountError::WalletJoin(r))
}

/// A new computer's device key.
fn computer(w: &World) -> StoredKey {
    key(&w.store, "new")
}

/// An encryption key of the right shape.
fn enc(n: u8) -> Vec<u8> {
    [&[2, 4][..], &[n; 64]].concat()
}

#[test]
fn the_owner_wallet_alone_lets_a_new_computer_in() {
    let w = world();
    let d = computer(&w);
    let join = w.join(&d.public_key());
    let sig = w.wallet.sign_join(&join);
    let want = Admission {
        signer: KeyHolder::Wallet,
        notify_computers: true,
        send_email: false,
    };
    assert_eq!(w.check(&join, &sig), Ok(want));
    // Up to and including the deadline's own second.
    let at_deadline = w
        .account
        .admit_by_wallet(&w.log, &join, &sig, &CONTRACT, DEADLINE);
    assert_eq!(at_deadline, Ok(want));
    // A last byte of 0 or 1 is the same signature.
    let mut low_v = sig.clone();
    low_v[64] -= 27;
    assert_eq!(w.check(&join, &low_v), Ok(want));
    assert_eq!(w.account.admit(JoinWay::Wallet), Ok(want));
}

#[test]
fn every_field_changes_what_the_wallet_signs() {
    let w = world();
    let join = w.join(&computer(&w).public_key());
    let other = EthKey::generate().address();
    let changes: [&dyn Fn(&mut WalletJoin); 8] = [
        &|j| j.account = other,
        &|j| j.wallet = other,
        &|j| j.device_key = computer(&w).public_key(),
        &|j| j.encryption_key = enc(8),
        &|j| j.sequence += 1,
        &|j| j.deadline += 1,
        &|j| j.contract.chain_id += 1,
        &|j| j.contract.address = other,
    ];
    let mut seen = std::collections::BTreeSet::from([join.digest()]);
    for change in changes {
        let mut changed = join.clone();
        change(&mut changed);
        assert!(seen.insert(changed.digest()), "{changed:?}");
    }
}

#[test]
fn another_wallet_is_refused() {
    let w = world();
    let d = computer(&w);
    let thief = EthKey::generate();
    // A request that names another wallet, signed by it.
    let mut join = w.join(&d.public_key());
    join.wallet = thief.address();
    let sig = thief.sign_join(&join);
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::WrongWallet));
    // A request that names the account's wallet, signed by another.
    let join = w.join(&d.public_key());
    let sig = thief.sign_join(&join);
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::NotTheWallet));
}

#[test]
fn a_wallet_the_log_no_longer_binds_is_refused() {
    let mut w = world();
    let d = computer(&w);
    w.append(vec![Op::Unbind(id_eth::SCHEME.to_string())]);
    let join = w.join(&d.public_key());
    let sig = w.wallet.sign_join(&join);
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::WrongWallet));
}

#[test]
fn a_signature_for_another_account_is_refused() {
    let w = world();
    let v = world();
    let d = computer(&w);
    // Signed by this wallet, naming another account's address.
    let mut join = w.join(&d.public_key());
    join.account = v.wallet.address();
    let sig = w.wallet.sign_join(&join);
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::WrongAccount));
    // Another account's good signature, shown to this one.
    let join = v.join(&d.public_key());
    let sig = v.wallet.sign_join(&join);
    assert_eq!(
        v.check(&join, &sig).map(|a| a.signer),
        Ok(KeyHolder::Wallet)
    );
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::WrongAccount));
    // And the right request against another identity's log.
    let join = w.join(&d.public_key());
    let sig = w.wallet.sign_join(&join);
    let other_log = w
        .account
        .admit_by_wallet(&v.log, &join, &sig, &CONTRACT, NOW);
    assert_eq!(other_log, Err(AccountError::OtherIdentity));
}

#[test]
fn a_word_for_another_identity_of_the_same_wallet_is_refused() {
    let w = world();
    let d = computer(&w);
    let other = world();
    let mut join = w.join(&d.public_key());
    join.genesis = other.log.id().genesis().expect("an id");
    let sig = w.wallet.sign_join(&join);
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::WrongGenesis));
    // Naming the right one afterwards is not what the wallet signed.
    join.genesis = w.log.id().genesis().expect("an id");
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::NotTheWallet));
}

#[test]
fn a_swapped_device_or_encryption_key_is_refused() {
    let w = world();
    let join = w.join(&computer(&w).public_key());
    let sig = w.wallet.sign_join(&join);
    let mut swapped = join.clone();
    swapped.device_key = computer(&w).public_key();
    let not_the_wallet = refused(WalletRefusal::NotTheWallet);
    assert_eq!(w.check(&swapped, &sig), not_the_wallet);
    let mut swapped = join;
    swapped.encryption_key = enc(8);
    assert_eq!(w.check(&swapped, &sig), not_the_wallet);
}

#[test]
fn an_encryption_key_of_no_known_kind_is_refused() {
    let w = world();
    let d = computer(&w).public_key();
    let device_key_again = [&[2][..], &d.bytes].concat();
    let mut compressed = enc(7);
    compressed[1] = 2;
    for bad in [
        vec![],
        enc(7)[1..].to_vec(),
        enc(7)[..65].to_vec(),
        [enc(7), vec![7]].concat(),
        [&[1][..], &enc(7)[1..]].concat(),
        compressed,
        device_key_again,
    ] {
        let mut join = w.join(&d);
        join.encryption_key = bad;
        let sig = w.wallet.sign_join(&join);
        assert_eq!(
            w.check(&join, &sig),
            refused(WalletRefusal::BadEncryptionKey)
        );
    }
}

#[test]
fn a_number_not_above_the_last_is_refused() {
    let mut w = world();
    let first = computer(&w);
    let mut join = w.join(&first.public_key());
    join.sequence = 4;
    let sig = w.wallet.sign_join(&join);
    // Another entry does not spend it, and numbers may be skipped.
    w.append(vec![]);
    let rot = key(&w.store, "new-rot");
    let keys = JoiningKeys {
        device: &first,
        rotation: rot.public_key().fingerprint(),
    };
    let account = w.account.clone();
    account
        .join_by_wallet(&mut w.log, &join, &sig, &CONTRACT, NOW, &keys)
        .expect("joined");
    // Its own signature again, an older one never used, and the next.
    let spent = refused(WalletRefusal::WrongSequence);
    assert_eq!(w.check(&join, &sig), spent);
    let mut next = w.join(&computer(&w).public_key());
    for (sequence, fits) in [(0, false), (4, false), (5, true), (9, true)] {
        next.sequence = sequence;
        let got = w.check(&next, &w.wallet.sign_join(&next));
        assert_eq!(got.is_ok(), fits, "{sequence}");
        assert!(fits || got == spent, "{sequence}");
    }
}

#[test]
fn a_passed_deadline_is_refused() {
    let w = world();
    let d = computer(&w);
    let join = w.join(&d.public_key());
    let sig = w.wallet.sign_join(&join);
    let late = w
        .account
        .admit_by_wallet(&w.log, &join, &sig, &CONTRACT, DEADLINE + 1);
    assert_eq!(late, refused(WalletRefusal::Expired));
}

#[test]
fn a_signature_for_another_chain_or_contract_is_refused() {
    let w = world();
    let d = computer(&w);
    let join = w.join(&d.public_key());
    let sig = w.wallet.sign_join(&join);
    let at =
        |join: &WalletJoin, contract| w.account.admit_by_wallet(&w.log, join, &sig, contract, NOW);
    let chain = AdmissionContract {
        chain_id: 1,
        ..CONTRACT
    };
    let address = AdmissionContract {
        address: [1; 20],
        ..CONTRACT
    };
    assert_eq!(at(&join, &chain), refused(WalletRefusal::WrongChain));
    assert_eq!(at(&join, &address), refused(WalletRefusal::WrongContract));
    // Naming the other one does not help: the wallet signed for this one.
    for contract in [&chain, &address] {
        let mut renamed = join.clone();
        renamed.contract = *contract;
        let moved = at(&renamed, contract);
        assert_eq!(moved, refused(WalletRefusal::NotTheWallet));
    }
}

/// The order of the secp256k1 group, big-endian.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// The same signature with `s` replaced by `n - s` and the other last
/// byte: what anyone can make from a signature without the key.
fn flip_s(sig: &[u8]) -> Vec<u8> {
    let mut out = sig.to_vec();
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(ORDER[i]) - i16::from(sig[32 + i]) - borrow;
        borrow = i16::from(d < 0);
        out[32 + i] = u8::try_from(d.rem_euclid(256)).expect("a byte");
    }
    out[64] = if sig[64] == 27 { 28 } else { 27 };
    out
}

#[test]
fn a_malleable_or_malformed_signature_is_refused() {
    let w = world();
    let d = computer(&w);
    let join = w.join(&d.public_key());
    let sig = w.wallet.sign_join(&join);
    assert_eq!(
        w.check(&join, &flip_s(&sig)),
        refused(WalletRefusal::MalleableSignature)
    );
    let malformed = refused(WalletRefusal::MalformedSignature);
    assert_eq!(w.check(&join, &[]), malformed);
    assert_eq!(w.check(&join, &sig[..64]), malformed);
    let mut bad_v = sig.clone();
    bad_v[64] = 29;
    assert_eq!(w.check(&join, &bad_v), malformed);
    let mut zero_r = sig.clone();
    zero_r[..32].fill(0);
    assert_eq!(w.check(&join, &zero_r), malformed);
    let mut big_s = sig.clone();
    big_s[32..64].fill(0xff);
    assert_eq!(w.check(&join, &big_s), malformed);
    assert_eq!(w.check(&join, &[0u8; 65]), malformed);
}

#[test]
fn a_contract_wallet_signature_is_refused_by_name() {
    let w = world();
    let d = computer(&w);
    let join = w.join(&d.public_key());
    let contract = refused(WalletRefusal::ContractWallet);
    // A contract wallet's own format, longer than a key's signature.
    assert_eq!(w.check(&join, &[7u8; 200]), contract);
    let mut longer = w.wallet.sign_join(&join);
    longer.push(0);
    assert_eq!(w.check(&join, &longer), contract);
    // A signature wrapped for a contract wallet not deployed yet.
    let mut wrapped = vec![1u8; 96];
    for pair in [[0x64u8, 0x92]; 16] {
        wrapped.extend_from_slice(&pair);
    }
    assert_eq!(w.check(&join, &wrapped), contract);
    assert_eq!(
        AccountError::WalletJoin(WalletRefusal::ContractWallet).code(),
        "wallet_join_contract_wallet"
    );
}

#[test]
fn an_email_account_never_takes_a_wallet_signature() {
    let mut w = world();
    let d = computer(&w);
    let join = w.join(&d.public_key());
    let sig = w.wallet.sign_join(&join);
    let by_email = Account::local(w.log.id().clone())
        .sign_in_with_email(Email::parse("ana@example.com").expect("email"))
        .expect("email");
    // An owner wallet cannot be linked. With the same wallet linked as one
    // more key, and strict sign-in either way, it lets nobody in.
    let owner = by_email.link_wallet(w.log.state());
    assert_eq!(owner, Err(AccountError::OwnerWallet));
    w.append(vec![Op::Bind(w.wallet.bind(w.log.id()))]);
    let linked = by_email.link_wallet(w.log.state()).expect("link");
    for strict in [false, true] {
        for account in [&by_email, &linked] {
            let account = account.with_strict_sign_in(strict).expect("strict");
            let wrong = Err(AccountError::WrongKind(AccountKind::Email));
            assert_eq!(account.admit(JoinWay::Wallet), wrong);
            let got = account.admit_by_wallet(&w.log, &join, &sig, &CONTRACT, NOW);
            assert_eq!(got, wrong);
        }
    }
    let local = Account::local(w.log.id().clone());
    let got = local.admit_by_wallet(&w.log, &join, &sig, &CONTRACT, NOW);
    assert_eq!(got, Err(AccountError::NotSignedIn));
}

#[test]
fn a_removed_computer_does_not_come_back_on_the_wallet_alone() {
    let mut w = world();
    let d = computer(&w);
    w.append(vec![Op::add(d.public_key())]);
    // While it is in, it needs no letting in.
    let join = w.join(&d.public_key());
    let sig = w.wallet.sign_join(&join);
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::AlreadyIn));
    // Once removed, the wallet cannot bring the same key back.
    w.append(vec![Op::RemoveKey(d.public_key())]);
    let join = w.join(&d.public_key());
    let sig = w.wallet.sign_join(&join);
    assert_eq!(
        w.check(&join, &sig),
        refused(WalletRefusal::RemovedComputer)
    );
    // A fresh key for the same computer comes in.
    let fresh = computer(&w);
    let join = w.join(&fresh.public_key());
    let sig = w.wallet.sign_join(&join);
    assert!(w.check(&join, &sig).is_ok());
}

#[test]
fn a_device_key_of_the_wrong_length_is_refused() {
    let w = world();
    let d = computer(&w);
    let mut join = w.join(&d.public_key());
    join.device_key = PublicKey {
        alg: KeyAlg::Ed25519,
        bytes: d.public_key().bytes,
    };
    let sig = w.wallet.sign_join(&join);
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::BadDeviceKey));
}

#[test]
fn the_recovery_kit_still_outranks_the_wallet() {
    let kit = KeyHolder::RecoveryKit;
    assert!(kit.outranks(KeyHolder::Wallet));
    assert!(!KeyHolder::Wallet.outranks(kit));
    assert!(!KeyHolder::Wallet.can_replace_recovery());
    for other in [KeyHolder::Computer, KeyHolder::EmailLogin] {
        assert!(!KeyHolder::Wallet.outranks(other), "{other:?}");
        assert!(!other.outranks(KeyHolder::Wallet), "{other:?}");
    }
    // The kit and an approval keep working for a wallet account.
    let w = world();
    let kit_way = w.account.admit(JoinWay::RecoveryKit).expect("kit");
    assert_eq!(kit_way.signer, KeyHolder::RecoveryKit);
    let approval = w.account.admit(JoinWay::Approval).expect("approval");
    assert_eq!(approval.signer, KeyHolder::Computer);
    assert!(w.account.admit(JoinWay::EmailCode).is_err());
}

/// Every reason, with its words and its code.
const REFUSALS: [(WalletRefusal, &str, &str); 16] = [
    (
        WalletRefusal::WrongAccount,
        "the wallet signed for another account",
        "wallet_join_wrong_account",
    ),
    (
        WalletRefusal::WrongGenesis,
        "the wallet signed for another identity",
        "wallet_join_wrong_genesis",
    ),
    (
        WalletRefusal::WrongWallet,
        "not the account's wallet",
        "wallet_join_wrong_wallet",
    ),
    (
        WalletRefusal::WrongChain,
        "the wallet signed for another chain",
        "wallet_join_wrong_chain",
    ),
    (
        WalletRefusal::WrongContract,
        "the wallet signed for another contract",
        "wallet_join_wrong_contract",
    ),
    (
        WalletRefusal::Expired,
        "the wallet's signature has expired",
        "wallet_join_expired",
    ),
    (
        WalletRefusal::WrongSequence,
        "the wallet's signature is spent or its number is out of range",
        "wallet_join_wrong_sequence",
    ),
    (
        WalletRefusal::AlreadyIn,
        "the computer is in the account already",
        "wallet_join_already_in",
    ),
    (
        WalletRefusal::RemovedComputer,
        "the computer's key was taken out; new keys, the recovery kit or an approval are needed",
        "wallet_join_removed_computer",
    ),
    (
        WalletRefusal::BadDeviceKey,
        "the computer's key is malformed",
        "wallet_join_bad_device_key",
    ),
    (
        WalletRefusal::BadEncryptionKey,
        "the computer's encryption key is malformed",
        "wallet_join_bad_encryption_key",
    ),
    (
        WalletRefusal::OtherComputer,
        "the wallet let in another computer",
        "wallet_join_other_computer",
    ),
    (
        WalletRefusal::ContractWallet,
        "a contract wallet cannot be checked offline",
        "wallet_join_contract_wallet",
    ),
    (
        WalletRefusal::MalformedSignature,
        "the wallet's signature is malformed",
        "wallet_join_malformed_signature",
    ),
    (
        WalletRefusal::MalleableSignature,
        "the wallet's signature is not in its one form",
        "wallet_join_malleable_signature",
    ),
    (
        WalletRefusal::NotTheWallet,
        "the signature is not the wallet's",
        "wallet_join_not_the_wallet",
    ),
];

#[test]
fn every_refusal_has_its_own_words_and_code() {
    let mut codes = std::collections::BTreeSet::new();
    for (r, words, code) in REFUSALS {
        let e = AccountError::WalletJoin(r);
        assert_eq!(e.to_string(), words, "{r:?}");
        assert_eq!(e.code(), code, "{r:?}");
        assert!(code.starts_with("wallet_join_"), "{code}");
        assert!(codes.insert(code), "{code} is shared");
        assert!(!words.ends_with('.') && !words.starts_with(char::is_uppercase));
    }
}
