// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Principal IDs.

use crate::{Digest, Error};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The ID of anything that can hold authority: a person, a device, an agent,
/// an app, and later an organization or a team.
///
/// A real ID is `did:iso:` followed by the digest of the first entry of the
/// principal's key log, in hexadecimal, so it never changes when keys do.
/// Other text that passes the length and character checks is accepted too,
/// which keeps test names short.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PrincipalId(String);

impl PrincipalId {
    /// Longest accepted ID, in bytes.
    pub const MAX_LEN: usize = 128;

    /// Checks and wraps an ID.
    pub fn new(text: impl Into<String>) -> Result<Self, Error> {
        let text = text.into();
        let ok = !text.is_empty()
            && text.len() <= Self::MAX_LEN
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b":._-".contains(&b));
        if ok {
            Ok(PrincipalId(text))
        } else {
            Err(Error::Malformed("principal id"))
        }
    }

    /// The ID of the principal whose key log starts with the entry that has
    /// this digest.
    pub fn from_genesis(first_entry: &Digest) -> Self {
        PrincipalId(format!("did:iso:{}", first_entry.to_hex()))
    }

    /// The digest [`PrincipalId::from_genesis`] was given, or `None` when the
    /// text is of another form.
    pub fn genesis(&self) -> Option<Digest> {
        let hex = self.0.strip_prefix("did:iso:")?;
        let mut out = [0u8; 32];
        if hex.len() != 64 {
            return None;
        }
        for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
            let digits = std::str::from_utf8(pair).ok()?;
            *byte = u8::from_str_radix(digits, 16).ok()?;
        }
        Some(Digest(out))
    }

    /// The text form.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PrincipalId {
    type Error = Error;
    fn try_from(text: String) -> Result<Self, Error> {
        PrincipalId::new(text)
    }
}

impl From<PrincipalId> for String {
    fn from(id: PrincipalId) -> String {
        id.0
    }
}

impl fmt::Display for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_real_id_gives_its_genesis_back_and_other_text_gives_none() {
        let digest = Digest::of("log", b"first");
        let id = PrincipalId::from_genesis(&digest);
        assert_eq!(id.genesis(), Some(digest));
        let hex = digest.to_hex();
        for text in [
            "alice".to_string(),
            "did:iso:".to_string(),
            hex.clone(),
            format!("did:iso:{}", &hex[1..]),
            format!("did:iso:{hex}0"),
            format!("did:iso:{}g", &hex[1..]),
            format!("did:iso:{}-1", &hex[2..]),
        ] {
            let id = PrincipalId::new(text.clone()).expect("an id's characters");
            assert_eq!(id.genesis(), None, "{text}");
        }
    }
}
