// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The owner wallet's root, run over
//! `crates/id-core/tests/vectors/backup-wallet.txt`. With
//! `ISONOMIC_WRITE_BACKUP_VECTORS` set, the test writes the file instead.

mod common;

use common::{hex, read, unhex, vectors, writing};
use id_backup::hpke::Agreement;
use id_backup::wallet::{root, same_signature, KeyOf, WalletError};
use id_core::Signer;
use id_eth::{Address, EthKey};
use k256::ecdsa::Signature;

const HEADER: &str = "\
# The owner wallet's backup root (id_backup::wallet), and what each
# signature leads to. Made by tests/wallet.rs in crates/id-backup.
#
# message ACCOUNT CHAIN N HEX: the bytes the wallet signs for key number N.
# good NAME ACCOUNT CHAIN N OWNER SIGNATURE FIND WRAP AUTH: the root's
# backup-find, the public key of backup-wrap (X25519) and of backup-auth
# (Ed25519).
# bad NAME ACCOUNT CHAIN N OWNER SIGNATURE ERROR: refused.
#
# The owner wallet's key is EthKey::from_seed(32 bytes of 7), another
# wallet's of 8. Chain 901.
";

fn parse_address(text: &str) -> Address {
    unhex(text).try_into().expect("20 bytes")
}

fn key_of(fields: &[String]) -> KeyOf {
    KeyOf {
        account: parse_address(&fields[0]),
        chain_id: fields[1].parse().expect("a chain"),
        number: fields[2].parse().expect("a number"),
    }
}

/// The same signature with `s` high and the other recovery byte.
fn high_s(signature: &[u8]) -> Vec<u8> {
    let parsed = Signature::from_slice(&signature[..64]).expect("a signature");
    let (r, s) = parsed.split_scalars();
    let high = Signature::from_scalars(r, -*s).expect("a signature");
    // 27 and 28 swap, as 0 and 1 do.
    let v = signature[64];
    let flipped = if v >= 27 { 27 + ((v - 27) ^ 1) } else { v ^ 1 };
    [&high.to_bytes()[..], &[flipped]].concat()
}

fn error_name(error: WalletError) -> &'static str {
    match error {
        WalletError::Unsupported => "unsupported",
        WalletError::Malformed => "malformed",
        WalletError::NotOwner => "not-owner",
    }
}

fn outcome(key: &KeyOf, owner: &Address, signature: &[u8]) -> Vec<String> {
    match root(key, owner, signature) {
        Ok(root) => vec![
            hex(&root.find()),
            hex(&root.wrap_key().public_key()),
            hex(&root.auth().public_key().bytes),
        ],
        Err(e) => vec![error_name(e).to_owned()],
    }
}

fn write() {
    let (owner, other) = (EthKey::from_seed(&[7; 32]), EthKey::from_seed(&[8; 32]));
    let account = owner.address();
    let one = KeyOf {
        account,
        chain_id: 901,
        number: 1,
    };
    let two = KeyOf { number: 2, ..one };
    let signed = owner.sign_message(&one.message());
    let mut zero_one = signed.clone();
    zero_one[64] -= 27;
    let mut bad_v = signed.clone();
    bad_v[64] = 29;
    let mut no_r = signed.clone();
    no_r[..32].fill(0);
    let good: [(&str, &KeyOf, Vec<u8>); 4] = [
        ("signed", &one, signed.clone()),
        ("v-0-or-1", &one, zero_one),
        ("high-s", &one, high_s(&signed)),
        ("key-number-2", &two, owner.sign_message(&two.message())),
    ];
    let bad: [(&str, &KeyOf, Vec<u8>); 6] = [
        ("another-wallet", &one, other.sign_message(&one.message())),
        (
            "another-key-number",
            &one,
            owner.sign_message(&two.message()),
        ),
        ("contract-wallet-short", &one, signed[..64].to_vec()),
        (
            "contract-wallet-long",
            &one,
            [&signed[..], &signed[..]].concat(),
        ),
        ("v-29", &one, bad_v),
        ("r-zero", &one, no_r),
    ];
    let mut out = String::from(HEADER);
    for key in [&one, &two] {
        out += &format!(
            "\nmessage {} {} {} {}",
            hex(&key.account),
            key.chain_id,
            key.number,
            hex(&key.message())
        );
    }
    out.push('\n');
    for (kind, cases) in [("good", &good[..]), ("bad", &bad[..])] {
        for (name, key, signature) in cases {
            let line = [
                kind.to_owned(),
                (*name).to_owned(),
                hex(&key.account),
                key.chain_id.to_string(),
                key.number.to_string(),
                hex(&account),
                hex(signature),
            ];
            let result = outcome(key, &account, signature);
            out += &format!("\n{} {}", line.join(" "), result.join(" "));
        }
    }
    out.push('\n');
    std::fs::write(vectors("backup-wallet.txt"), out).expect("written");
}

#[test]
fn the_wallet_root_is_what_the_vectors_say() {
    if writing() {
        write();
    }
    let lines = read("backup-wallet.txt");
    let (mut good, mut bad) = (0, 0);
    for fields in &lines {
        match fields[0].as_str() {
            "message" => {
                let key = key_of(&fields[1..4]);
                assert_eq!(hex(&key.message()), fields[4]);
            }
            kind @ ("good" | "bad") => {
                let key = key_of(&fields[2..5]);
                let owner = parse_address(&fields[5]);
                let got = outcome(&key, &owner, &unhex(&fields[6]));
                assert_eq!(got, fields[7..], "{}", fields[1]);
                if kind == "good" {
                    good += 1;
                } else {
                    bad += 1;
                }
            }
            other => panic!("unknown line {other}"),
        }
    }
    assert_eq!((good, bad), (4, 6));
}

#[test]
fn the_message_says_what_signing_it_does() {
    let key = KeyOf {
        account: [0xab; 20],
        chain_id: 901,
        number: 1,
    };
    let text = String::from_utf8(key.message()).expect("text");
    assert!(text.starts_with("Isonomic backup key\n\n"));
    assert!(text.contains("Anyone who has this\nsignature can open your backups."));
    assert!(text.ends_with(
        "Account: 0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB\nChain: 901\nKey number: 1"
    ));
}

#[test]
fn a_wallet_that_signs_the_same_way_twice_is_one_that_can_open() {
    let owner = EthKey::from_seed(&[7; 32]);
    let key = KeyOf {
        account: owner.address(),
        chain_id: 901,
        number: 1,
    };
    let signed = owner.sign_message(&key.message());
    let mut zero_one = signed.clone();
    zero_one[64] -= 27;
    assert!(same_signature(&signed, &signed));
    assert!(same_signature(&signed, &zero_one));
    assert!(same_signature(&signed, &high_s(&signed)));
    let other = owner.sign_message(&KeyOf { number: 2, ..key }.message());
    assert!(!same_signature(&signed, &other));
    assert!(!same_signature(&signed, &signed[..64]));
}
