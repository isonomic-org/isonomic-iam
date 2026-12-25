// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The recovery kit.
//!
//! A kit is 24 words on paper and nothing else. The words stand for a
//! 256-bit seed, and everything the kit can do is derived from that seed:
//!
//! ```text
//! phrase (24 words: 256 random bits and a checksum)
//!   └─ seed
//!        ├─ HKDF(seed, "isonomic-id/v1", "recovery" ‖ u32 i) → Ed25519 recovery key i
//!        ├─ HKDF(seed, "isonomic-id/v1", "eth" ‖ counter)    → the Ethereum key
//!        └─ HKDF(seed, "isonomic-id/v1", "backup-find" | "backup-wrap" | "backup-auth")
//!                                                            → what opens a backup
//! ```
//!
//! - **The kit keeps no state.** Recovery key `i` signs one log entry, which
//!   commits to key `i + 1`. To recover, [`RecoveryKit::find`] derives keys
//!   in order until one matches a recovery commitment at the head of the
//!   log.
//! - **A kit is never stored on a device.** It exists in memory while an
//!   identity is set up and while one is recovered, and its seed is wiped
//!   when it is dropped. A host shows the phrase once, asks for it back, and
//!   commits to key 0.
//! - **The words are not a wallet.** They use the standard word list and
//!   checksum, but the keys are not derived the way wallets derive theirs.
//!   Typing the words into a wallet shows an unrelated account, and exposes
//!   the phrase to that wallet; tell people not to.
//!
//! The three backup derivations are the backup design's, while how a
//! backup is opened without a computer is still to be decided
//! (`docs/backup.md`).
//!
//! The seed carries 256 bits, so nothing is stretched and there is no
//! passphrase.

mod phrase;

pub use phrase::{word_list, Phrase, PhraseError, LIST_SHA256, PHRASE_WORDS};

use id_core::log::{Commitment, Role, State, MAX_ENTRIES};
use id_core::{Error, KeyAlg, PublicKey, Signer};
use id_eth::EthKey;
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::fmt;
use zeroize::Zeroizing;

/// The salt of every derivation from a kit's seed.
const SALT: &[u8] = b"isonomic-id/v1";

/// How many recovery keys [`RecoveryKit::find`] tries. A log has at most
/// this many entries, and each recovery key signs one, so no kit gets
/// further.
pub const MAX_RECOVERY_KEYS: u32 = MAX_ENTRIES as u32;

struct Len32;

impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// A recovery kit, in memory only for as long as it is needed.
pub struct RecoveryKit {
    seed: Zeroizing<[u8; 32]>,
}

impl RecoveryKit {
    /// A new kit from the system's random generator.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        // The system generator failing is not a state this library can run in.
        SystemRandom::new()
            .fill(seed.as_mut_slice())
            .expect("system random generator");
        RecoveryKit { seed }
    }

    /// The kit a person typed in.
    pub fn restore(typed: &str) -> Result<Self, PhraseError> {
        Phrase::parse(typed).map(|phrase| Self::from_phrase(&phrase))
    }

    /// The kit a checked phrase stands for.
    pub fn from_phrase(phrase: &Phrase) -> Self {
        RecoveryKit {
            seed: phrase.seed(),
        }
    }

    /// The words to write down. They are the whole kit.
    pub fn phrase(&self) -> Phrase {
        Phrase::from_seed(&self.seed)
    }

    /// Recovery key `index`. Key 0 is committed to when the identity is
    /// made; key `i + 1` when key `i` signs.
    pub fn recovery_key(&self, index: u32) -> RecoveryKey {
        let mut secret = Zeroizing::new([0u8; 32]);
        let info = [b"recovery".as_slice(), &index.to_be_bytes()];
        // Neither step can fail: 32 bytes is a valid HKDF-SHA256 output
        // length, and every 32 bytes are an Ed25519 seed.
        hkdf::Salt::new(hkdf::HKDF_SHA256, SALT)
            .extract(self.seed.as_slice())
            .expand(&info, Len32)
            .and_then(|okm| okm.fill(secret.as_mut_slice()))
            .expect("32 bytes from HKDF");
        let pair = Ed25519KeyPair::from_seed_unchecked(secret.as_slice()).expect("an Ed25519 seed");
        RecoveryKey { index, pair }
    }

    /// The commitment to recovery key `index`, for an entry's `next`.
    pub fn commitment(&self, index: u32) -> Commitment {
        Commitment::recovery(&self.recovery_key(index).public_key())
    }

    /// The recovery key this kit may sign the next entry of a log with: the
    /// first one whose fingerprint `state` commits to as a recovery key.
    /// `None` means the kit is not this identity's, or is spent: a later
    /// kit replaced it.
    ///
    /// After signing with key `i`, commit to [`RecoveryKit::commitment`]
    /// `(i + 1)` to keep this kit, or to key 0 of a new kit to replace it.
    pub fn find(&self, state: &State) -> Option<RecoveryKey> {
        let committed: Vec<_> = state
            .next
            .iter()
            .filter(|c| c.role == Role::Recovery)
            .map(|c| c.key)
            .collect();
        if committed.is_empty() {
            return None;
        }
        (0..MAX_RECOVERY_KEYS)
            .map(|index| self.recovery_key(index))
            .find(|key| committed.contains(&key.public_key().fingerprint()))
    }

    /// The name the pointer to this kit's backup is found by. The service
    /// sees it, hashed under the domain [`id_core::backup::POINTER`], so it
    /// opens nothing.
    pub fn backup_find(&self) -> [u8; 32] {
        *self.derive(b"backup-find")
    }

    /// The X25519 secret that computers seal a backup's finder and archive
    /// key to, as the seed of the sealing key. Never sent anywhere.
    pub fn backup_wrap(&self) -> Zeroizing<[u8; 32]> {
        self.derive(b"backup-wrap")
    }

    /// The key that signs an undo, a purge and a pointer rewrite of this
    /// kit's backup. Its public half is what the service keeps.
    pub fn backup_auth(&self) -> BackupAuthKey {
        let secret = self.derive(b"backup-auth");
        let pair = Ed25519KeyPair::from_seed_unchecked(secret.as_slice()).expect("an Ed25519 seed");
        BackupAuthKey { pair }
    }

    fn derive(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        let info = [info];
        hkdf::Salt::new(hkdf::HKDF_SHA256, SALT)
            .extract(self.seed.as_slice())
            .expand(&info, Len32)
            .and_then(|okm| okm.fill(out.as_mut_slice()))
            .expect("32 bytes from HKDF");
        out
    }

    /// The identity's Ethereum key, the same from the same words every time.
    pub fn eth_key(&self) -> EthKey {
        EthKey::from_seed(&self.seed)
    }
}

impl fmt::Debug for RecoveryKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKit")
    }
}

/// One of a kit's recovery keys: a rotation key with the recovery role. It
/// signs one log entry.
pub struct RecoveryKey {
    index: u32,
    pair: Ed25519KeyPair,
}

impl RecoveryKey {
    /// Which of the kit's keys this is.
    pub fn index(&self) -> u32 {
        self.index
    }
}

impl Signer for RecoveryKey {
    fn public_key(&self) -> PublicKey {
        PublicKey {
            alg: KeyAlg::Ed25519,
            bytes: self.pair.public_key().as_ref().to_vec(),
        }
    }

    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.pair.sign(framed).as_ref().to_vec())
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryKey({})", self.index)
    }
}

/// The key a kit signs for its backup with ([`RecoveryKit::backup_auth`]).
pub struct BackupAuthKey {
    pair: Ed25519KeyPair,
}

impl Signer for BackupAuthKey {
    fn public_key(&self) -> PublicKey {
        PublicKey {
            alg: KeyAlg::Ed25519,
            bytes: self.pair.public_key().as_ref().to_vec(),
        }
    }

    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.pair.sign(framed).as_ref().to_vec())
    }
}

impl fmt::Debug for BackupAuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupAuthKey")
    }
}

/// The backup service's own tests hold the value for a seed of 32 bytes of
/// 99, computed with another implementation.
#[test]
fn the_backup_derivations_are_the_stated_ones() {
    let kit = RecoveryKit {
        seed: Zeroizing::new([99; 32]),
    };
    let find = id_core::hex(&kit.backup_find());
    assert_eq!(
        find,
        "7ae983eca856360d18162e0bcea47a71bbc02a60a6ca75c04d5fa7eb30c6d308"
    );
    let (wrap, auth) = (kit.backup_wrap(), kit.backup_auth().public_key().bytes);
    let all = [kit.backup_find(), *wrap, auth.try_into().expect("32 bytes")];
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a, b);
        }
    }
}
