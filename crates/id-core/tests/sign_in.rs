// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The sign-in page (`apps/sign-in`) builds the framing and the key
//! fingerprint of this crate a second time, in TypeScript. Both sides read
//! `apps/sign-in/test/vectors.txt`, so neither can change alone.

use id_core::{frame, KeyAlg, PublicKey};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::BTreeMap;
use std::path::Path;

fn vectors() -> BTreeMap<String, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/sign-in/test/vectors.txt");
    std::fs::read_to_string(path)
        .expect("the page's vectors")
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (name, value) = l.split_once(" = ").expect("name = value");
            (name.to_owned(), value.to_owned())
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn the_page_and_this_crate_agree_on_fingerprints() {
    let v = vectors();
    let ed = PublicKey::new(KeyAlg::Ed25519, (1..=32).collect()).expect("key");
    assert_eq!(hex(&ed.bytes), v["ed25519_key"]);
    assert_eq!(hex(ed.fingerprint().as_bytes()), v["ed25519_fingerprint"]);
    let mut bytes: Vec<u8> = (0..65).collect();
    bytes[0] = 4;
    let p256 = PublicKey::new(KeyAlg::P256, bytes).expect("key");
    assert_eq!(hex(&p256.bytes), v["p256_key"]);
    assert_eq!(hex(p256.fingerprint().as_bytes()), v["p256_fingerprint"]);
}

#[test]
fn the_page_and_this_crate_agree_on_the_request_a_computer_signs() {
    let v = vectors();
    let pair = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).expect("seed");
    let key = PublicKey::new(KeyAlg::Ed25519, pair.public_key().as_ref().to_vec()).expect("key");
    let message = format!(
        "v=2\nuser_code={}\ncomputer={}\nalg=ed25519\nkey={}\nenc={}\nexpires={}",
        v["request_user_code"],
        v["request_computer"],
        hex(&key.bytes),
        v["request_enc"],
        v["request_expires"],
    );
    let framed = frame("sign-in-request", message.as_bytes());
    assert_eq!(hex(&key.bytes), v["request_key"]);
    assert_eq!(hex(&framed), v["request_framed"]);
    let proof = pair.sign(&framed);
    assert_eq!(hex(proof.as_ref()), v["request_proof"]);
    key.verify("sign-in-request", message.as_bytes(), proof.as_ref())
        .expect("verifies");
}
