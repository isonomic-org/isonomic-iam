// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The one byte encoding: CBOR, with a size limit and no trailing bytes.
//!
//! Signatures and IDs are always computed over bytes exactly as they were
//! received, never over a re-encoding, so nothing here depends on two
//! encoders agreeing byte for byte.

use crate::Error;
use serde::{de::DeserializeOwned, Serialize};

/// Largest encoded value this crate will produce or decode.
pub const MAX_ENCODED_BYTES: usize = 64 * 1024;

/// Encodes a value.
pub fn to_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    to_cbor_within(value, MAX_ENCODED_BYTES)
}

/// Encodes a value of at most `max` bytes.
pub fn to_cbor_within<T: Serialize>(value: &T, max: usize) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).map_err(|_| Error::Malformed("value to encode"))?;
    if out.len() > max {
        return Err(Error::TooLarge);
    }
    Ok(out)
}

/// Decodes a value. Refuses oversized input and input with bytes left over.
pub fn from_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    from_cbor_within(bytes, MAX_ENCODED_BYTES)
}

/// Decodes a value of at most `max` bytes, with nothing left over.
pub fn from_cbor_within<T: DeserializeOwned>(bytes: &[u8], max: usize) -> Result<T, Error> {
    if bytes.len() > max {
        return Err(Error::TooLarge);
    }
    let mut rest = bytes;
    let value = ciborium::de::from_reader_with_recursion_limit(&mut rest, 32)
        .map_err(|_| Error::Malformed("encoding"))?;
    if !rest.is_empty() {
        return Err(Error::Malformed("encoding: trailing bytes"));
    }
    Ok(value)
}
