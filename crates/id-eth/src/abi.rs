// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The pieces of the contracts' ABI encoding and of EIP-712 typed data that
//! the rest of this crate builds from: words, numbers, byte strings, call
//! selectors, and the reading of words back out of call data and logs.

use crate::keccak256;

/// One 32-byte word.
pub(crate) type Word = [u8; 32];

/// The typed-data type of a domain with a name, a version, a chain and a
/// contract.
pub(crate) const DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

/// A word holding `bytes`, 32 at most, at its end.
pub(crate) fn right(bytes: &[u8]) -> Word {
    let mut out = [0; 32];
    out[32 - bytes.len()..].copy_from_slice(bytes);
    out
}

pub(crate) fn number(n: u64) -> Word {
    right(&n.to_be_bytes())
}

/// Where something starts, `n` bytes in.
pub(crate) fn offset(n: usize) -> Word {
    number(n as u64)
}

/// Bytes the way a call or a log holds them: their length, then whole words.
pub(crate) fn padded(bytes: &[u8]) -> Vec<u8> {
    let mut out = [&offset(bytes.len())[..], bytes].concat();
    out.resize(out.len().next_multiple_of(32), 0);
    out
}

/// The first four bytes of a call to `function`, given as its signature.
pub(crate) fn selector(function: &str) -> [u8; 4] {
    let [a, b, c, d, ..] = keccak256(&[function.as_bytes()]);
    [a, b, c, d]
}

/// The hash of a type: its own text, then those of the types it uses.
pub(crate) fn type_hash(parts: &[&str]) -> Word {
    keccak256(&[parts.concat().as_bytes()])
}

/// The hash of an array whose members are `words`.
pub(crate) fn array(words: impl Iterator<Item = Word>) -> Word {
    keccak256(&[&words.flatten().collect::<Vec<u8>>()])
}

/// The number in a word, if it fits 64 bits.
pub(crate) fn small(word: &Word) -> Option<u64> {
    let (high, low) = word.split_at(24);
    let low = low.try_into().ok()?;
    high.iter()
        .all(|b| *b == 0)
        .then(|| u64::from_be_bytes(low))
}

/// The word at `at`, if `data` holds all of it.
pub(crate) fn word(data: &[u8], at: usize) -> Option<&Word> {
    data.get(at..at.checked_add(32)?)?.try_into().ok()
}

/// The number in the word at `at`, as a size or an offset.
pub(crate) fn size(data: &[u8], at: usize) -> Option<usize> {
    usize::try_from(small(word(data, at)?)?).ok()
}

/// The bytes whose offset is in the word at `at`.
pub(crate) fn bytes(data: &[u8], at: usize) -> Option<&[u8]> {
    let start = size(data, at)?;
    let len = size(data, start)?;
    let start = start.checked_add(32)?;
    data.get(start..start.checked_add(len)?)
}
