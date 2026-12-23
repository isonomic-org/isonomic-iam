// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Any bytes, two ways. As a notice: decoding never panics, and whatever
//! decodes encodes back to bytes that decode to the same notice with the
//! same ID. As the fields of a notice: they are signed with one of the
//! account's own keys and checked against its key log, so that every
//! refusal after the signature is reached with a real signature. Checking
//! never panics, and a notice that verifies agrees with the log.
#![no_main]

use iam_account::notice::{joins, verify_notice, Notice, NoticeError, SignedNotice, VERSION};
use iam_account::JoinWay;
use id_core::log::{self, Commitment, Kind, Log, Op};
use id_core::{Digest, KeyAlg, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, OnceLock};

/// An account and every key that ever signed for it.
struct World {
    log: Log,
    /// Device keys, rotation keys, the recovery kit's keys and a stranger.
    keys: Vec<StoredKey>,
}

/// Entry 0 makes the account with d1; entry 1 lets d2 in, approved by
/// d1's rotation key; entry 2 lets d3 in with the recovery kit; entry 3
/// signs d2 out; entry 4 lets d4 in, approved again.
fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| {
        let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
        let key =
            |label: &str| StoredKey::generate(store.clone(), KeyAlg::Ed25519, label).expect("key");
        let [d1, d2, d3, d4, r1, r1b, r1c, r2, r3, r4, kit, kit2, stranger] = [
            "d1", "d2", "d3", "d4", "r1", "r1b", "r1c", "r2", "r3", "r4", "kit", "kit2", "stranger",
        ]
        .map(key);
        let dev = |k: &StoredKey| Commitment::device(&k.public_key());
        let rec = |k: &StoredKey| Commitment::recovery(&k.public_key());

        let next = vec![dev(&r1), rec(&kit)];
        let ops = vec![Op::add(d1.public_key())];
        let mut log = Log::create(Kind::Person, None, ops, next, 1, &d1).expect("new");
        let next = vec![dev(&r1b), dev(&r2), rec(&kit)];
        log.append(vec![Op::add(d2.public_key())], next, 2, &r1, &[])
            .expect("approval");
        let next = vec![dev(&r1b), dev(&r2), dev(&r3), rec(&kit2)];
        log.append(vec![Op::add(d3.public_key())], next, 3, &kit, &[])
            .expect("kit");
        let next = vec![dev(&r1b), dev(&r3), rec(&kit2)];
        log.append(vec![Op::RemoveKey(d2.public_key())], next, 4, &r2, &[])
            .expect("sign out");
        let next = vec![dev(&r1c), dev(&r3), dev(&r4), rec(&kit2)];
        log.append(vec![Op::add(d4.public_key())], next, 5, &r1b, &[])
            .expect("approval");
        // A notice that does verify, so the log is known to be usable.
        let told = Notice::of(&log, &d2.public_key(), JoinWay::Approval)
            .expect("notice")
            .sign(&d1)
            .expect("sign");
        verify_notice(&log, &told).expect("verifies");
        let keys = vec![
            d1, d2, d3, d4, r1, r1b, r1c, r2, r3, r4, kit, kit2, stranger,
        ];
        World { log, keys }
    })
}

/// The bytes as a notice someone sent.
fn as_bytes(log: &Log, data: &[u8]) {
    if let Ok(n) = SignedNotice::from_bytes(data) {
        let back = SignedNotice::from_bytes(&n.to_bytes().expect("encode")).expect("decode");
        assert_eq!((back.id(), back.notice()), (n.id(), n.notice()));
        assert_eq!(back, n);
        let _ = verify_notice(log, &n);
    }
}

/// The bytes as the fields of a notice, signed with one of the world's
/// keys: `seq`, which entry's digest (or one made of the bytes), the key it
/// names, the way, and the signer.
fn as_fields(w: &World, data: &[u8]) {
    let [seq, pick, named, way, by, rest @ ..] = data else {
        return;
    };
    let entries = w.log.entries();
    let n = entries.len();
    // Mostly within the log, sometimes just past it or far past it.
    let seq = match seq % 8 {
        7 => u64::from(*seq) << 32,
        s => u64::from(s) % (n as u64 + 2),
    };
    let entry = match rest.get(..32) {
        Some(bytes) if pick & 1 == 1 => Digest::from_bytes(bytes.try_into().expect("32 bytes")),
        _ => entries[usize::from(*pick >> 1) % n].id(log::DOMAIN),
    };
    let computer = w.keys[usize::from(*named) % w.keys.len()].public_key();
    let ways = [
        JoinWay::EmailCode,
        JoinWay::RecoveryKit,
        JoinWay::Approval,
        JoinWay::Wallet,
    ];
    let way = ways[usize::from(*way) % ways.len()];
    let signer = &w.keys[usize::from(*by) % w.keys.len()];
    let notice = Notice {
        version: VERSION,
        account: w.log.id().clone(),
        seq,
        entry,
        computer: computer.clone(),
        way,
    };
    let signed = notice.sign(signer).expect("sign");
    match verify_notice(&w.log, &signed) {
        Ok(told) => {
            // It says what the log says.
            assert_eq!(told.join.seq, seq);
            assert_eq!(told.join.entry, entry);
            assert_eq!(told.join.computer, computer);
            assert!(told.join.fits(way));
            assert_eq!(told.teller, signer.public_key());
            assert!(joins(&w.log).contains(&told.join));
        }
        Err(NoticeError::AheadOfLog { have, want }) => {
            assert_eq!((have, want), (w.log.state().seq, seq));
        }
        Err(
            NoticeError::OtherEntry
            | NoticeError::NotAJoin
            | NoticeError::WrongWay
            | NoticeError::NotADevice,
        ) => {}
        Err(other) => panic!("a well-signed notice of this account refused as {other:?}"),
    }
}

fuzz_target!(|data: &[u8]| {
    let w = world();
    as_bytes(&w.log, data);
    as_fields(w, data);
});
