// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The transaction that brings an admission to the chain (EIP-1559).

use id_eth::{keccak256, Address};
use k256::ecdsa::SigningKey;

/// Account 7 of the test phrase that every local node starts with. It is
/// public, so whatever it holds is anyone's: never send it anything of value.
const TEST_SENDER: [u8; 32] = [
    0x4b, 0xbb, 0xf8, 0x5c, 0xe3, 0x37, 0x74, 0x67, 0xaf, 0xe5, 0xd4, 0x6f, 0x80, 0x4f, 0x22, 0x18,
    0x13, 0xb2, 0xbb, 0x87, 0xf2, 0x4d, 0x81, 0xf6, 0x0f, 0x1f, 0xcd, 0xbf, 0x7c, 0xbf, 0x43, 0x56,
];

fn sender() -> SigningKey {
    SigningKey::from_slice(&TEST_SENDER).expect("a valid key")
}

pub fn sender_address() -> Address {
    let point = sender().verifying_key().to_encoded_point(false);
    let hash = keccak256(&[&point.as_bytes()[1..]]);
    let mut out = [0; 20];
    out.copy_from_slice(&hash[12..]);
    out
}

/// What a transaction needs besides its call.
pub struct Terms {
    pub chain_id: u64,
    pub nonce: u64,
    /// What the block's maker gets of it.
    pub tip: u64,
    /// The most to pay for one unit of gas.
    pub fee: u64,
    pub gas: u64,
}

/// A transaction that calls `to` with `data`, signed by the test sender.
pub fn signed(terms: &Terms, to: &Address, data: &[u8]) -> Vec<u8> {
    let fields = [
        integer(&terms.chain_id.to_be_bytes()),
        integer(&terms.nonce.to_be_bytes()),
        integer(&terms.tip.to_be_bytes()),
        integer(&terms.fee.to_be_bytes()),
        integer(&terms.gas.to_be_bytes()),
        string(to),
        integer(&[]),
        string(data),
        list(&[]),
    ]
    .concat();
    let hash = keccak256(&[&[2], &list(&fields)]);
    let (signature, recovery) = sender()
        .sign_prehash_recoverable(&hash)
        .expect("signing a 32-byte hash");
    let signature = signature.to_bytes();
    let (r, s) = signature.split_at(32);
    let signed = [
        fields,
        integer(&[recovery.to_byte()]),
        integer(r),
        integer(s),
    ];
    [&[2][..], &list(&signed.concat())].concat()
}

/// A number without its leading zeros.
fn integer(bytes: &[u8]) -> Vec<u8> {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    string(&bytes[start..])
}

fn string(bytes: &[u8]) -> Vec<u8> {
    match bytes {
        [one] if *one < 0x80 => vec![*one],
        _ => prefixed(0x80, bytes),
    }
}

fn list(items: &[u8]) -> Vec<u8> {
    prefixed(0xc0, items)
}

fn prefixed(base: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len().to_be_bytes();
    let len = &len[len.iter().position(|b| *b != 0).unwrap_or(len.len())..];
    let short = u8::try_from(body.len()).ok().filter(|n| *n < 56);
    let head = match short {
        Some(n) => vec![base + n],
        // A length has 8 bytes at most.
        None => [&[base + 55 + len.len() as u8][..], len].concat(),
    };
    [&head[..], body].concat()
}
