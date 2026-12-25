// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! User operations for the entry point 0.8, against the hashes the entry
//! point itself gave for the contracts' examples.

#[path = "support/hex.rs"]
mod hex;

use hex::{bytes, fixed};
use id_core::{KeyAlg, Signer};
use id_eth::admission::{Contract, Key};
use id_eth::user_op::{pack, signature, UserOperation, DOMAIN_NAME, DOMAIN_VERSION};
use id_eth::Address;
use id_keys::{KeyStore, MemoryKeyStore, StoredKey, TypedData};
use std::sync::Arc;

const EXAMPLES: &str = include_str!("vectors/user-operations.txt");

struct Example {
    name: String,
    op: UserOperation,
    delegate: Address,
    hash: [u8; 32],
}

fn data(hex: &str) -> Vec<u8> {
    if hex == "-" {
        Vec::new()
    } else {
        bytes(hex)
    }
}

/// The entry point, its domain separator, and every example.
fn examples() -> (Contract, [u8; 32], Vec<Example>) {
    let mut entry_point = None;
    let mut all = Vec::new();
    for line in EXAMPLES.lines() {
        let l: Vec<&str> = line.split(' ').collect();
        match l[0] {
            "entry-point" => {
                let chain_id = l[1].parse().expect("a chain id");
                let contract = Contract {
                    chain_id,
                    address: fixed(l[2]),
                };
                entry_point = Some((contract, fixed(l[3])));
            }
            "op" => all.push(Example {
                name: l[1].to_string(),
                op: UserOperation {
                    sender: fixed(l[2]),
                    nonce: fixed(l[3]),
                    init_code: data(l[4]),
                    call_data: data(l[5]),
                    account_gas_limits: fixed(l[6]),
                    pre_verification_gas: fixed(l[7]),
                    gas_fees: fixed(l[8]),
                    paymaster_and_data: data(l[9]),
                },
                delegate: fixed(l[10]),
                hash: fixed(l[11]),
            }),
            _ => {}
        }
    }
    let (contract, separator) = entry_point.expect("the entry point");
    (contract, separator, all)
}

#[test]
fn each_hash_is_the_entry_points() {
    let (entry_point, separator, all) = examples();
    assert_eq!(all.len(), 10);
    assert_eq!(
        entry_point.separator(DOMAIN_NAME, DOMAIN_VERSION),
        separator
    );
    for example in &all {
        let hash = example.op.hash(&entry_point, &example.delegate);
        assert_eq!(hash, example.hash, "{}", example.name);
    }
}

#[test]
fn only_the_marker_makes_an_eip7702_operation() {
    let (_, _, all) = examples();
    let marked: Vec<&str> = all
        .iter()
        .filter(|e| e.op.is_eip7702())
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(marked, ["eip7702", "eip7702Short", "eip7702WithData"]);
    let op = |init_code: &[u8]| UserOperation {
        init_code: init_code.to_vec(),
        ..UserOperation::default()
    };
    assert!(!op(&[]).is_eip7702());
    assert!(!op(&[0x77]).is_eip7702());
    // The delegate counts for a marked operation alone.
    let (a, b) = ([1; 20], [2; 20]);
    assert_eq!(op(&[]).struct_hash(&a), op(&[]).struct_hash(&b));
    assert_ne!(
        op(&[0x77, 2]).struct_hash(&a),
        op(&[0x77, 2]).struct_hash(&b)
    );
}

#[test]
fn a_computers_key_signs_the_hash_the_entry_point_gives() {
    let (entry_point, separator, all) = examples();
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let key = StoredKey::generate(store, KeyAlg::P256, "device").expect("generate");
    let typical = all.iter().find(|e| e.name == "typical").expect("typical");
    let data = TypedData::new(&separator, &typical.op.struct_hash(&typical.delegate));
    assert_eq!(data.digest(), typical.hash);
    assert_eq!(
        data.digest(),
        typical.op.hash(&entry_point, &typical.delegate)
    );
    let sig = key.sign_typed(&data).expect("sign");
    let public = key.public_key();
    assert!(id_eth::change::is_signed_by_key(
        &typical.hash,
        &public,
        &sig
    ));
    let encoded = signature(&Key::Public(public.clone()), &sig);
    assert_eq!(read(&encoded), (2, &public.bytes[..], &sig[..]));
}

/// The word at `at`, as a number, the way the account contract reads one.
fn word(data: &[u8], at: usize) -> usize {
    let w = &data[at..at + 32];
    assert!(w[..24].iter().all(|b| *b == 0), "a small number at {at}");
    usize::try_from(u64::from_be_bytes(w[24..].try_into().expect("8 bytes"))).expect("fits")
}

/// The scheme, the key and the signature, read as the account contract
/// reads `abi.encode(Key key, bytes sig)`.
fn read(encoded: &[u8]) -> (usize, &[u8], &[u8]) {
    let key_at = word(encoded, 0);
    let scheme = word(encoded, key_at);
    let public_at = key_at + word(encoded, key_at + 32);
    let public_len = word(encoded, public_at);
    let public = &encoded[public_at + 32..public_at + 32 + public_len];
    let sig_at = word(encoded, 32);
    let sig_len = word(encoded, sig_at);
    (scheme, public, &encoded[sig_at + 32..sig_at + 32 + sig_len])
}

#[test]
fn a_signature_is_written_as_the_account_reads_it() {
    let store = MemoryKeyStore::new();
    let handle = store.insert_p256_secret("k", &[7; 32]).expect("insert");
    let public = store.public_key(&handle).expect("public key");
    let sig = [0xab; 64];
    let encoded = signature(&Key::Public(public.clone()), &sig);
    // Two offsets, the key (scheme, offset, length, 65 bytes in 3 words),
    // then the signature (length, 2 words): all in whole words.
    assert_eq!(encoded.len(), 2 * 32 + (3 + 3) * 32 + 3 * 32);
    assert_eq!(read(&encoded), (2, &public.bytes[..], &sig[..]));
    let wallet = [0x11; 20];
    let encoded = signature(&Key::Wallet(wallet), &[0xcd; 65]);
    assert_eq!(read(&encoded), (3, &wallet[..], &[0xcd; 65][..]));
}

#[test]
fn gas_is_packed_high_first() {
    let word = pack(1, 2);
    assert_eq!(word[15], 1);
    assert_eq!(word[31], 2);
    assert_eq!(pack(u128::MAX, 0)[..16], [0xff; 16]);
    let (_, _, all) = examples();
    let typical = all.iter().find(|e| e.name == "typical").expect("typical");
    let (high, low) = typical.op.account_gas_limits.split_at(16);
    let half = |b: &[u8]| u128::from_be_bytes(b.try_into().expect("16 bytes"));
    assert_eq!(pack(half(high), half(low)), typical.op.account_gas_limits);
}
