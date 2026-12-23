// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The owner wallet's signature letting a new computer into a wallet
//! account, and every way it is refused.

use iam_account::{
    Account, AccountError, AccountKind, Admission, Email, JoinWay, KeyHolder, WalletJoin,
    WalletRefusal, WALLET_JOIN_HEADER,
};
use id_core::log::{BindingCheck, Commitment, Kind, Log, Op};
use id_core::{KeyAlg, PublicKey, Signer};
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];
const CHAIN: u64 = 8453;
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
    fn join(&self, computer: &PublicKey, rot: &StoredKey) -> WalletJoin {
        WalletJoin {
            account: self.wallet.address(),
            wallet: self.wallet.address(),
            identity: self.log.id().clone(),
            device_key: computer.clone(),
            rotation_key: rot.public_key().fingerprint(),
            encryption_key: vec![7; 32],
            seq: self.log.state().seq + 1,
            deadline: DEADLINE,
            chain_id: CHAIN,
        }
    }

    fn check(&self, join: &WalletJoin, sig: &[u8]) -> Result<Admission, AccountError> {
        self.account
            .admit_by_wallet(&self.log, join, sig, CHAIN, NOW)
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

/// A new computer: its device key and the rotation key it brings.
fn computer(w: &World) -> (StoredKey, StoredKey) {
    (key(&w.store, "new"), key(&w.store, "new-rot"))
}

#[test]
fn the_owner_wallet_alone_lets_a_new_computer_in() {
    let w = world();
    let (d, r) = computer(&w);
    let join = w.join(&d.public_key(), &r);
    let sig = w.wallet.sign_message(&join.message());
    let want = Admission {
        signer: KeyHolder::Wallet,
        notify_computers: true,
        send_email: false,
    };
    assert_eq!(w.check(&join, &sig), Ok(want));
    // Up to and including the deadline's own second.
    let at_deadline = w
        .account
        .admit_by_wallet(&w.log, &join, &sig, CHAIN, DEADLINE);
    assert_eq!(at_deadline, Ok(want));
    // A last byte of 0 or 1 is the same signature.
    let mut low_v = sig.clone();
    low_v[64] -= 27;
    assert_eq!(w.check(&join, &low_v), Ok(want));
    assert_eq!(w.account.admit(JoinWay::Wallet), Ok(want));
}

#[test]
fn the_message_says_every_field_on_its_own_line() {
    let w = world();
    let (d, r) = computer(&w);
    let join = w.join(&d.public_key(), &r);
    let text = String::from_utf8(join.message()).expect("text");
    assert!(text.starts_with(WALLET_JOIN_HEADER));
    assert!(WALLET_JOIN_HEADER.contains("draft"), "marked as not final");
    let address = format!("0x{}", id_core::hex(&w.wallet.address()));
    for line in [
        format!("Account: {address}"),
        format!("Wallet: {address}"),
        format!("Identity: {}", w.log.id()),
        format!("Computer key: p256 {}", id_core::hex(&d.public_key().bytes)),
        format!("Rotation key: {}", r.public_key().fingerprint()),
        format!("Encryption key: {}", "07".repeat(32)),
        format!("Position: {}", w.log.state().seq + 1),
        format!("Valid until: {DEADLINE}"),
        format!("Chain: {CHAIN}"),
    ] {
        assert!(text.lines().any(|l| l == line), "{line:?} in {text:?}");
    }
    // Every field changes the bytes signed.
    let other = EthKey::generate().address();
    let variants = [
        WalletJoin {
            account: other,
            ..join.clone()
        },
        WalletJoin {
            wallet: other,
            ..join.clone()
        },
        WalletJoin {
            device_key: r.public_key(),
            ..join.clone()
        },
        WalletJoin {
            rotation_key: d.public_key().fingerprint(),
            ..join.clone()
        },
        WalletJoin {
            encryption_key: vec![8; 32],
            ..join.clone()
        },
        WalletJoin {
            encryption_key: vec![],
            ..join.clone()
        },
        WalletJoin {
            seq: join.seq + 1,
            ..join.clone()
        },
        WalletJoin {
            deadline: join.deadline + 1,
            ..join.clone()
        },
        WalletJoin {
            chain_id: join.chain_id + 1,
            ..join.clone()
        },
    ];
    for v in variants {
        assert_ne!(v.message(), join.message(), "{v:?}");
    }
}

#[test]
fn another_wallet_is_refused() {
    let w = world();
    let (d, r) = computer(&w);
    let thief = EthKey::generate();
    // A request that names another wallet, signed by it.
    let mut join = w.join(&d.public_key(), &r);
    join.wallet = thief.address();
    let sig = thief.sign_message(&join.message());
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::WrongWallet));
    // A request that names the account's wallet, signed by another.
    let join = w.join(&d.public_key(), &r);
    let sig = thief.sign_message(&join.message());
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::NotTheWallet));
}

#[test]
fn a_wallet_the_log_no_longer_binds_is_refused() {
    let mut w = world();
    let (d, r) = computer(&w);
    w.append(vec![Op::Unbind(id_eth::SCHEME.to_string())]);
    let join = w.join(&d.public_key(), &r);
    let sig = w.wallet.sign_message(&join.message());
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::WrongWallet));
}

#[test]
fn a_signature_for_another_account_is_refused() {
    let w = world();
    let v = world();
    let (d, r) = computer(&w);
    // Signed by this wallet, naming another account's address.
    let mut join = w.join(&d.public_key(), &r);
    join.account = v.wallet.address();
    let sig = w.wallet.sign_message(&join.message());
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::WrongAccount));
    // Naming another identity.
    let mut join = w.join(&d.public_key(), &r);
    join.identity = v.log.id().clone();
    let sig = w.wallet.sign_message(&join.message());
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::WrongAccount));
    // Another account's good signature, shown to this one.
    let join = v.join(&d.public_key(), &r);
    let sig = v.wallet.sign_message(&join.message());
    assert_eq!(
        v.check(&join, &sig).map(|a| a.signer),
        Ok(KeyHolder::Wallet)
    );
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::WrongAccount));
    // And the right request against another identity's log.
    let join = w.join(&d.public_key(), &r);
    let sig = w.wallet.sign_message(&join.message());
    let other_log = w.account.admit_by_wallet(&v.log, &join, &sig, CHAIN, NOW);
    assert_eq!(other_log, Err(AccountError::OtherIdentity));
}

#[test]
fn a_swapped_device_or_rotation_key_is_refused() {
    let w = world();
    let (d, r) = computer(&w);
    let (thief, thief_rot) = computer(&w);
    let join = w.join(&d.public_key(), &r);
    let sig = w.wallet.sign_message(&join.message());
    let mut swapped = join.clone();
    swapped.device_key = thief.public_key();
    assert_eq!(
        w.check(&swapped, &sig),
        refused(WalletRefusal::NotTheWallet)
    );
    let mut swapped = join;
    swapped.rotation_key = thief_rot.public_key().fingerprint();
    assert_eq!(
        w.check(&swapped, &sig),
        refused(WalletRefusal::NotTheWallet)
    );
}

#[test]
fn a_spent_or_out_of_turn_position_is_refused() {
    let mut w = world();
    let (d, r) = computer(&w);
    let join = w.join(&d.public_key(), &r);
    let sig = w.wallet.sign_message(&join.message());
    assert!(w.check(&join, &sig).is_ok());
    // Any entry that takes the position spends the signature.
    let (other, _) = computer(&w);
    w.append(vec![Op::add(other.public_key())]);
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::WrongSequence));
    // A position further on is out of turn.
    let mut ahead = w.join(&d.public_key(), &r);
    ahead.seq += 1;
    let sig = w.wallet.sign_message(&ahead.message());
    assert_eq!(w.check(&ahead, &sig), refused(WalletRefusal::WrongSequence));
    let mut behind = w.join(&d.public_key(), &r);
    behind.seq = 0;
    let sig = w.wallet.sign_message(&behind.message());
    assert_eq!(
        w.check(&behind, &sig),
        refused(WalletRefusal::WrongSequence)
    );
}

#[test]
fn a_passed_deadline_is_refused() {
    let w = world();
    let (d, r) = computer(&w);
    let join = w.join(&d.public_key(), &r);
    let sig = w.wallet.sign_message(&join.message());
    let late = w
        .account
        .admit_by_wallet(&w.log, &join, &sig, CHAIN, DEADLINE + 1);
    assert_eq!(late, refused(WalletRefusal::Expired));
}

#[test]
fn a_signature_for_another_chain_is_refused() {
    let w = world();
    let (d, r) = computer(&w);
    let join = w.join(&d.public_key(), &r);
    let sig = w.wallet.sign_message(&join.message());
    let elsewhere = w.account.admit_by_wallet(&w.log, &join, &sig, 1, NOW);
    assert_eq!(elsewhere, refused(WalletRefusal::WrongChain));
    // Naming the other chain does not help: the wallet signed this one.
    let mut renamed = join;
    renamed.chain_id = 1;
    let moved = w.account.admit_by_wallet(&w.log, &renamed, &sig, 1, NOW);
    assert_eq!(moved, refused(WalletRefusal::NotTheWallet));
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
    let (d, r) = computer(&w);
    let join = w.join(&d.public_key(), &r);
    let sig = w.wallet.sign_message(&join.message());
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
    let (d, r) = computer(&w);
    let join = w.join(&d.public_key(), &r);
    let contract = refused(WalletRefusal::ContractWallet);
    // A contract wallet's own format, longer than a key's signature.
    assert_eq!(w.check(&join, &[7u8; 200]), contract);
    let mut longer = w.wallet.sign_message(&join.message());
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
    let (d, r) = computer(&w);
    let join = w.join(&d.public_key(), &r);
    let sig = w.wallet.sign_message(&join.message());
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
            let got = account.admit_by_wallet(&w.log, &join, &sig, CHAIN, NOW);
            assert_eq!(got, wrong);
        }
    }
    let local = Account::local(w.log.id().clone());
    let got = local.admit_by_wallet(&w.log, &join, &sig, CHAIN, NOW);
    assert_eq!(got, Err(AccountError::NotSignedIn));
}

#[test]
fn a_removed_computer_does_not_come_back_on_the_wallet_alone() {
    let mut w = world();
    let (d, r) = computer(&w);
    w.append(vec![Op::add(d.public_key())]);
    // While it is in, it needs no letting in.
    let join = w.join(&d.public_key(), &r);
    let sig = w.wallet.sign_message(&join.message());
    assert_eq!(w.check(&join, &sig), refused(WalletRefusal::AlreadyIn));
    // Once removed, the wallet cannot bring the same key back.
    w.append(vec![Op::RemoveKey(d.public_key())]);
    let join = w.join(&d.public_key(), &r);
    let sig = w.wallet.sign_message(&join.message());
    assert_eq!(
        w.check(&join, &sig),
        refused(WalletRefusal::RemovedComputer)
    );
    // A fresh key for the same computer comes in.
    let (fresh, fresh_rot) = computer(&w);
    let join = w.join(&fresh.public_key(), &fresh_rot);
    let sig = w.wallet.sign_message(&join.message());
    assert!(w.check(&join, &sig).is_ok());
}

#[test]
fn a_device_key_of_the_wrong_length_is_refused() {
    let w = world();
    let (d, r) = computer(&w);
    let mut join = w.join(&d.public_key(), &r);
    join.device_key = PublicKey {
        alg: KeyAlg::Ed25519,
        bytes: d.public_key().bytes,
    };
    let sig = w.wallet.sign_message(&join.message());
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
const REFUSALS: [(WalletRefusal, &str, &str); 13] = [
    (
        WalletRefusal::WrongAccount,
        "the wallet signed for another account",
        "wallet_join_wrong_account",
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
        WalletRefusal::Expired,
        "the wallet's signature has expired",
        "wallet_join_expired",
    ),
    (
        WalletRefusal::WrongSequence,
        "the wallet's signature is spent or out of turn",
        "wallet_join_wrong_sequence",
    ),
    (
        WalletRefusal::AlreadyIn,
        "the computer is in the account already",
        "wallet_join_already_in",
    ),
    (
        WalletRefusal::RemovedComputer,
        "the computer was removed; the recovery kit or an approval is needed",
        "wallet_join_removed_computer",
    ),
    (
        WalletRefusal::BadDeviceKey,
        "the computer's key is malformed",
        "wallet_join_bad_device_key",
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
