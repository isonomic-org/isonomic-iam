// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Key log rule 2 for an entry an owner wallet vouches for: the one shape
//! it takes, and every other shape refused.

use id_core::log::{
    replay, BindingCheck, Commitment, Directory, Entry, Kind, Log, LogError, Op, Role, Vouch,
    DOMAIN, VERSION,
};
use id_core::{to_cbor, Digest, PublicKey, Signed, Signer};
use id_eth::{
    binding_message, bound_address, owner_address, owner_message, EthBinding, EthKey, WalletJoin,
    SCHEME,
};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];
const CHAIN: u64 = 8453;

fn key(n: u8) -> StoredKey {
    let memory = MemoryKeyStore::new();
    let handle = memory.insert_ed25519_seed("k", &[n; 32]).expect("seed");
    let store: Arc<dyn KeyStore> = Arc::new(memory);
    StoredKey::open(store, handle).expect("key")
}

fn fp(n: u8) -> Digest {
    key(n).public_key().fingerprint()
}

fn dev(n: u8) -> Commitment {
    Commitment::device(&key(n).public_key())
}

/// Keys by number: device 1, its rotation keys 11 and 12, kit 90, and the
/// newcomer's device key 2 with rotation key 21.
fn rec() -> Commitment {
    Commitment::recovery(&key(90).public_key())
}

fn wallet() -> EthKey {
    EthKey::from_seed(&[7; 32])
}

/// A log of two entries: the first, and one that binds the wallet.
fn log(owner: bool) -> Log {
    let add = vec![Op::add(key(1).public_key())];
    let next = vec![dev(11), rec()];
    let mut log = Log::create(Kind::Person, None, add, next, 100, &key(1)).expect("create");
    let binding = if owner {
        wallet().bind_owner(log.id())
    } else {
        wallet().bind(log.id())
    };
    let ops = vec![Op::Bind(binding)];
    log.append(ops, vec![dev(12), rec()], 110, &key(11), CHECKS)
        .expect("bind");
    log
}

/// What the wallet signs to let `device` in next.
fn join(log: &Log, device: &PublicKey, rotation: Digest) -> WalletJoin {
    WalletJoin {
        account: wallet().address(),
        wallet: wallet().address(),
        identity: log.id().clone(),
        device_key: device.clone(),
        rotation_key: rotation,
        encryption_key: vec![],
        seq: log.state().seq + 1,
        deadline: 200,
        chain_id: CHAIN,
    }
}

fn vouch(join: &WalletJoin, by: &EthKey) -> Vouch {
    Vouch {
        scheme: SCHEME.to_string(),
        account: join.account.to_vec(),
        deadline: join.deadline,
        chain_id: join.chain_id,
        proof: by.sign_message(&join.message()),
    }
}

/// The entry that lets computer 2 in, as it should be.
fn good(log: &Log) -> Entry {
    let device = key(2).public_key();
    let mut next = log.state().next.clone();
    next.push(dev(21));
    Entry {
        version: VERSION,
        seq: log.state().seq + 1,
        prev: Some(log.state().head),
        genesis: None,
        ops: vec![Op::add(device.clone())],
        next,
        at: 150,
        vouch: Some(vouch(&join(log, &device, fp(21)), &wallet())),
    }
}

/// `log` with `entry` after it, signed by key `n`, replayed.
fn with(log: &Log, entry: &Entry, n: u8) -> Result<Vec<Signed>, LogError> {
    let signed = Signed::seal(DOMAIN, to_cbor(entry).expect("encode"), &key(n)).expect("seal");
    let mut entries = log.entries().to_vec();
    entries.push(signed);
    replay(&entries, CHECKS).map(|_| entries)
}

#[test]
fn an_owner_wallet_lets_a_device_add_itself() {
    let mut log = log(true);
    assert_eq!(owner_address(log.state()), Some(wallet().address()));
    let by_hand = with(&log, &good(&log), 2).expect("the entry made by hand");
    let before = log.state().next.clone();
    let word = vouch(&join(&log, &key(2).public_key(), fp(21)), &wallet());
    let state = log
        .append_vouched(fp(21), None, word, 150, &key(2), CHECKS)
        .expect("joined");
    assert_eq!(state.keys.len(), 2);
    assert_eq!(state.next[..2], before[..]);
    assert_eq!(state.next[2..], [dev(21)]);
    assert_eq!(log.entries(), by_hand);

    // It is a device like any other: it writes the next entry with its own
    // rotation key, and the first computer still can after that.
    let next = vec![dev(12), rec(), dev(22)];
    log.append(vec![], next, 160, &key(21), CHECKS)
        .expect("its own entry");
    let next = vec![dev(13), rec(), dev(22)];
    log.append(vec![], next, 170, &key(12), CHECKS)
        .expect("the first computer's");
    // And the kit removes it, with its commitment.
    let out = vec![Op::RemoveKey(key(2).public_key())];
    let state = log
        .append(out, vec![dev(13), rec_after()], 180, &key(90), CHECKS)
        .expect("the kit's");
    assert!(!state.keys.contains_key(&key(2).public_key()));
    let late = log.append(vec![], vec![], 190, &key(22), CHECKS);
    assert_eq!(late.err(), Some(LogError::NotCommitted(6)));
}

fn rec_after() -> Commitment {
    Commitment::recovery(&key(91).public_key())
}

#[test]
fn the_word_is_plain_text_and_differs_from_a_binding() {
    let log = log(false);
    let mut want = binding_message(log.id());
    want.extend_from_slice(b"\nThis wallet may add computers");
    assert_eq!(owner_message(log.id()), want);
    // A wallet that only signed the binding never agreed to this.
    assert_eq!(owner_address(log.state()), None);
    let got = with(&log, &good(&log), 2);
    assert_eq!(got.err(), Some(LogError::NotVouched(2)));
}

#[test]
fn the_word_covers_the_encryption_key() {
    let log = log(true);
    let device = key(2).public_key();
    let add = |enc: Option<Vec<u8>>| Op::AddKey {
        key: device.clone(),
        enc: enc.map(Into::into),
    };
    let signed_with = |enc: &[u8]| {
        let mut join = join(&log, &device, fp(21));
        join.encryption_key = enc.to_vec();
        vouch(&join, &wallet())
    };
    let try_with = |carried: Option<Vec<u8>>, signed: &[u8]| {
        let mut entry = good(&log);
        entry.ops = vec![add(carried)];
        entry.vouch = Some(signed_with(signed));
        with(&log, &entry, 2)
    };
    let enc = vec![7; 32];
    let entries = try_with(Some(enc.clone()), &enc).expect("the key the wallet saw");
    // Read again from what is known, it is checked the same way.
    let mut known = Directory::default();
    for _ in 0..2 {
        let state = known.accept(&entries, CHECKS).expect("accepted");
        assert_eq!(state.keys[&device], Some(enc.clone()));
    }
    let mut own = log.clone();
    let state = own
        .append_vouched(
            fp(21),
            Some(enc.clone()),
            signed_with(&enc),
            150,
            &key(2),
            CHECKS,
        )
        .expect("written");
    assert_eq!(state.keys[&device], Some(enc.clone()));
    assert_eq!(own.entries(), entries);

    let refused = Some(LogError::NotVouched(2));
    assert_eq!(try_with(Some(vec![8; 32]), &enc).err(), refused, "another");
    assert_eq!(try_with(None, &enc).err(), refused, "left out");
    assert_eq!(try_with(Some(enc), &[]).err(), refused, "put in");
    assert_eq!(try_with(Some(vec![]), &[]).err(), refused, "empty");
}

#[test]
fn any_other_shape_is_refused() {
    let log = log(true);
    let refused = |what: &str, change: &dyn Fn(&mut Entry)| {
        let mut entry = good(&log);
        change(&mut entry);
        let got = with(&log, &entry, 2);
        assert_eq!(got.err(), Some(LogError::NotVouched(2)), "{what}");
    };
    refused("another change", &|e| {
        e.ops.push(Op::RemoveKey(key(1).public_key()));
    });
    refused("no change", &|e| e.ops.clear());
    refused("the binding changed", &|e| {
        e.ops = vec![Op::Unbind(SCHEME.to_string())];
    });
    refused("another key added", &|e| {
        e.ops = vec![Op::add(key(3).public_key())];
    });
    refused("a commitment dropped", &|e| {
        e.next.remove(0);
    });
    refused("the kit dropped", &|e| {
        e.next.remove(1);
    });
    refused("another kit", &|e| e.next[1] = rec_after());
    refused("the order changed", &|e| e.next.swap(0, 1));
    refused("two rotation keys", &|e| e.next.insert(2, dev(22)));
    refused("one more at the end", &|e| e.next.push(dev(22)));
    refused("no rotation key", &|e| {
        e.next.pop();
    });
    refused("a recovery key of its own", &|e| {
        e.next[2].role = Role::Recovery;
    });
    refused("another rotation key", &|e| e.next[2] = dev(22));
    refused("a key committed already", &|e| e.next[2] = dev(12));
    refused("written after the deadline", &|e| e.at = 201);
    let word = |f: fn(&mut Vouch)| move |e: &mut Entry| f(e.vouch.as_mut().expect("vouch"));
    refused("a later deadline", &word(|v| v.deadline += 1));
    refused("another chain", &word(|v| v.chain_id += 1));
    refused("another account", &word(|v| v.account[0] ^= 1));
    refused("an account of another length", &word(|v| v.account.push(0)));
    refused("another scheme", &word(|v| v.scheme = "other".into()));
    refused("no signature", &word(|v| v.proof.clear()));
    refused("a changed signature", &word(|v| v.proof[5] ^= 1));
}

#[test]
fn the_word_of_another_wallet_place_or_identity_is_refused() {
    let log = log(true);
    let device = key(2).public_key();
    let good_join = join(&log, &device, fp(21));
    let not_vouched = Some(LogError::NotVouched(2));
    let try_with = |v: Vouch| {
        let mut entry = good(&log);
        entry.vouch = Some(v);
        with(&log, &entry, 2).err()
    };
    assert_eq!(try_with(vouch(&good_join, &wallet())), None);
    let thief = EthKey::from_seed(&[8; 32]);
    assert_eq!(try_with(vouch(&good_join, &thief)), not_vouched);
    let mut other = good_join.clone();
    other.wallet = thief.address();
    assert_eq!(try_with(vouch(&other, &thief)), not_vouched);
    let mut other = good_join.clone();
    other.seq += 1;
    assert_eq!(try_with(vouch(&other, &wallet())), not_vouched);
    let mut other = good_join.clone();
    other.identity = self::log(true).id().clone();
    assert_eq!(try_with(vouch(&other, &wallet())), not_vouched);
    let mut other = good_join;
    other.device_key = key(3).public_key();
    assert_eq!(try_with(vouch(&other, &wallet())), not_vouched);
}

#[test]
fn a_word_counts_once_and_only_from_the_new_key() {
    let mut log = log(true);
    let word = vouch(&join(&log, &key(2).public_key(), fp(21)), &wallet());
    // Signed by a key it does not add, or carried where it has no use.
    let entry = good(&log);
    let by_other = with(&log, &entry, 3);
    assert_eq!(by_other.err(), Some(LogError::NotVouched(2)));
    let by_rotation = with(&log, &entry, 12);
    assert_eq!(by_rotation.err(), Some(LogError::NotVouched(2)));
    let mut bare = entry;
    bare.vouch = None;
    assert_eq!(with(&log, &bare, 2).err(), Some(LogError::NotCommitted(2)));

    // Without the checker, and then used and tried again.
    let blind = log.append_vouched(fp(21), None, word.clone(), 150, &key(2), &[]);
    assert_eq!(blind.err(), Some(LogError::NotVouched(2)));
    log.append_vouched(fp(21), None, word.clone(), 150, &key(2), CHECKS)
        .expect("joined");
    let again = log.append_vouched(fp(22), None, word, 150, &key(2), CHECKS);
    assert_eq!(again.err(), Some(LogError::NotVouched(3)));
    // Nor does the wallet add a key the identity already has.
    let own = vouch(&join(&log, &key(2).public_key(), fp(22)), &wallet());
    let again = log.append_vouched(fp(22), None, own, 150, &key(2), CHECKS);
    assert_eq!(again.err(), Some(LogError::NotVouched(3)));
}

#[test]
fn a_wallet_no_longer_bound_as_the_owner_is_refused() {
    let as_key = |log: &Log| Op::Bind(wallet().bind(log.id()));
    let dropped = |_: &Log| Op::Unbind(SCHEME.to_string());
    for change in [&as_key as &dyn Fn(&Log) -> Op, &dropped] {
        let mut log = log(true);
        let ops = vec![change(&log)];
        log.append(ops, vec![dev(13), rec()], 120, &key(12), CHECKS)
            .expect("change");
        let got = with(&log, &good(&log), 2);
        assert_eq!(got.err(), Some(LogError::NotVouched(3)));
    }
}

/// The entry after `log`'s last that only a kit could write, with a new
/// kit in the old one's place.
fn by_kit(log: &mut Log, ops: Vec<Op>) {
    log.append(ops, vec![dev(13), rec_after()], 120, &key(90), CHECKS)
        .expect("the kit's");
}

#[test]
fn the_recovery_kit_ends_an_owner_until_it_is_bound_again() {
    let mut ended = log(true);
    by_kit(&mut ended, vec![Op::RemoveKey(key(1).public_key())]);
    assert_eq!(owner_address(ended.state()), None);
    assert_eq!(bound_address(ended.state()), Some(wallet().address()));
    let got = with(&ended, &good(&ended), 2);
    assert_eq!(got.err(), Some(LogError::NotVouched(3)));
    // Bound again later, by a computer.
    let again = vec![Op::Bind(wallet().bind_owner(ended.id()))];
    ended
        .append(again, vec![dev(14), rec_after()], 130, &key(13), CHECKS)
        .expect("again");
    assert!(with(&ended, &good(&ended), 2).is_ok());

    // Or by the kit's own entry, with the binding the log has already.
    let mut kept = log(true);
    let binding = kept.state().bindings[SCHEME].clone();
    by_kit(&mut kept, vec![Op::Bind(binding)]);
    assert_eq!(owner_address(kept.state()), Some(wallet().address()));
    assert!(with(&kept, &good(&kept), 2).is_ok());
}

#[test]
fn an_agent_or_an_app_has_no_owner_wallet() {
    for kind in [Kind::Agent, Kind::App] {
        let add = vec![Op::add(key(1).public_key())];
        let next = vec![dev(11), rec()];
        let mut log = Log::create(kind, None, add, next, 100, &key(1)).expect("create");
        let ops = vec![Op::Bind(wallet().bind_owner(log.id()))];
        log.append(ops, vec![dev(12), rec()], 110, &key(11), CHECKS)
            .expect("bind");
        assert_eq!(bound_address(log.state()), Some(wallet().address()));
        assert_eq!(owner_address(log.state()), None);
        let got = with(&log, &good(&log), 2);
        assert_eq!(got.err(), Some(LogError::NotVouched(2)));
    }
}

#[test]
fn the_first_entry_carries_no_word() {
    let log = log(true);
    let mut first: Entry = id_core::from_cbor(log.entries()[0].payload()).expect("entry");
    first.vouch = good(&log).vouch;
    let payload = to_cbor(&first).expect("encode");
    let signed = Signed::seal(DOMAIN, payload, &key(1)).expect("seal");
    let got = replay(&[signed], CHECKS);
    assert_eq!(got.err(), Some(LogError::NotVouched(0)));
}

#[test]
fn a_directory_checks_the_word_again_as_a_replay_would() {
    /// Knows the binding, and takes no wallet's word.
    struct BindingOnly;
    impl BindingCheck for BindingOnly {
        fn scheme(&self) -> &str {
            SCHEME
        }
        fn verify(&self, id: &id_core::PrincipalId, b: &id_core::log::Binding) -> bool {
            EthBinding.verify(id, b)
        }
    }
    let log = log(true);
    let entries = with(&log, &good(&log), 2).expect("joined");
    // Learned whole, and learned as a continuation of what was known.
    for known in [0, 1, 2] {
        let mut directory = Directory::default();
        if known > 0 {
            directory.accept(&entries[..known], CHECKS).expect("start");
        }
        let state = directory.accept(&entries, CHECKS).expect("whole");
        assert_eq!(state.keys.len(), 2);
        directory.accept(&entries, CHECKS).expect("again");
        let strict: &[&dyn BindingCheck] = &[&BindingOnly];
        let want = Some(LogError::NotVouched(2));
        assert_eq!(replay(&entries, strict).err(), want);
        assert_eq!(directory.accept(&entries, strict).err(), want);
        // An older copy does not reach the word.
        assert!(directory.accept(&entries[..2], strict).is_ok());
    }
}
