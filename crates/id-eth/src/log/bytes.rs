// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Byte strings inside lists, pairs and options, encoded as bytes: what
//! `#[serde(with = "serde_bytes")]` does for one byte string.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// One byte string, as bytes.
struct B<T>(T);

impl<T: serde_bytes::Serialize> Serialize for B<&T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: serde_bytes::Deserialize<'de>> Deserialize<'de> for B<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(B)
    }
}

/// A list of byte strings.
pub(super) mod each {
    use super::B;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<T, S>(list: &[T], serializer: S) -> Result<S::Ok, S::Error>
    where
        T: serde_bytes::Serialize,
        S: Serializer,
    {
        serializer.collect_seq(list.iter().map(B))
    }

    pub fn deserialize<'de, T, D>(deserializer: D) -> Result<Vec<T>, D::Error>
    where
        T: serde_bytes::Deserialize<'de>,
        D: Deserializer<'de>,
    {
        let list = Vec::<B<T>>::deserialize(deserializer)?;
        Ok(list.into_iter().map(|b| b.0).collect())
    }
}

/// A list of pairs of byte strings.
pub(super) mod pairs {
    use super::B;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<T, U, S>(list: &[(T, U)], serializer: S) -> Result<S::Ok, S::Error>
    where
        T: serde_bytes::Serialize,
        U: serde_bytes::Serialize,
        S: Serializer,
    {
        serializer.collect_seq(list.iter().map(|(t, u)| (B(t), B(u))))
    }

    pub fn deserialize<'de, T, U, D>(deserializer: D) -> Result<Vec<(T, U)>, D::Error>
    where
        T: serde_bytes::Deserialize<'de>,
        U: serde_bytes::Deserialize<'de>,
        D: Deserializer<'de>,
    {
        let list = Vec::<(B<T>, B<U>)>::deserialize(deserializer)?;
        Ok(list.into_iter().map(|(t, u)| (t.0, u.0)).collect())
    }
}

/// A pair of byte strings, or none.
pub(super) mod pair {
    use super::B;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<T, U, S>(pair: &Option<(T, U)>, serializer: S) -> Result<S::Ok, S::Error>
    where
        T: serde_bytes::Serialize,
        U: serde_bytes::Serialize,
        S: Serializer,
    {
        pair.as_ref()
            .map(|(t, u)| (B(t), B(u)))
            .serialize(serializer)
    }

    pub fn deserialize<'de, T, U, D>(deserializer: D) -> Result<Option<(T, U)>, D::Error>
    where
        T: serde_bytes::Deserialize<'de>,
        U: serde_bytes::Deserialize<'de>,
        D: Deserializer<'de>,
    {
        let pair = Option::<(B<T>, B<U>)>::deserialize(deserializer)?;
        Ok(pair.map(|(t, u)| (t.0, u.0)))
    }
}
