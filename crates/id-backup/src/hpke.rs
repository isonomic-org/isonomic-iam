// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! HPKE (RFC 9180) in base mode, one message to one key: DHKEM(P-256,
//! HKDF-SHA256) for a computer's encryption key, DHKEM(X25519, HKDF-SHA256)
//! for a root's, each with HKDF-SHA256 and ChaCha20-Poly1305.
//!
//! The receiver's half is a trait ([`Agreement`]), so a key kept where it
//! cannot be read, such as a computer's secure chip, opens a wrap as well
//! as one in memory ([`Secret`]).

use p256::elliptic_curve::sec1::ToEncodedPoint;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305, NONCE_LEN};
use ring::hmac::{self, HMAC_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The key encapsulation a key belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Kem {
    /// DHKEM(P-256, HKDF-SHA256): a 65-byte uncompressed point.
    #[serde(rename = "p256")]
    P256,
    /// DHKEM(X25519, HKDF-SHA256): 32 bytes.
    #[serde(rename = "x25519")]
    X25519,
}

impl Kem {
    fn id(self) -> [u8; 2] {
        match self {
            Kem::P256 => [0x00, 0x10],
            Kem::X25519 => [0x00, 0x20],
        }
    }
}

/// HKDF-SHA256 and ChaCha20-Poly1305.
const KDF: [u8; 2] = [0x00, 0x01];
const AEAD: [u8; 2] = [0x00, 0x03];
const KEY_LEN: usize = 32;

/// The receiving half of a key: its public key, and the Diffie-Hellman
/// value with a sender's encapsulated key.
pub trait Agreement {
    /// Its encapsulation.
    fn kem(&self) -> Kem;
    /// Its public key, encoded as the KEM encodes it.
    fn public_key(&self) -> Vec<u8>;
    /// The shared value with `enc`, or `None` for a key that is no good.
    fn agree(&self, enc: &[u8]) -> Option<Zeroizing<Vec<u8>>>;
}

/// A secret key in memory.
pub struct Secret {
    kem: Kem,
    bytes: Zeroizing<[u8; 32]>,
}

impl Secret {
    /// The secret `bytes` of `kem`, or `None` for P-256 bytes that are no
    /// scalar.
    #[must_use]
    pub fn new(kem: Kem, bytes: &[u8; 32]) -> Option<Self> {
        let mut secret = Secret {
            kem,
            bytes: Zeroizing::new([0; 32]),
        };
        secret.bytes.copy_from_slice(bytes);
        (kem == Kem::X25519 || secret.p256().is_some()).then_some(secret)
    }

    /// A fresh secret from the system's random generator.
    #[must_use]
    pub fn generate(kem: Kem) -> Self {
        let random = SystemRandom::new();
        loop {
            let mut bytes = Zeroizing::new([0u8; 32]);
            // The system generator failing is not a state this library can run in.
            random.fill(bytes.as_mut_slice()).expect("system random");
            if let Some(secret) = Secret::new(kem, &bytes) {
                return secret;
            }
        }
    }

    fn p256(&self) -> Option<p256::SecretKey> {
        p256::SecretKey::from_slice(self.bytes.as_slice()).ok()
    }

    fn x25519(&self) -> x25519_dalek::StaticSecret {
        x25519_dalek::StaticSecret::from(*self.bytes)
    }
}

impl Agreement for Secret {
    fn kem(&self) -> Kem {
        self.kem
    }

    fn public_key(&self) -> Vec<u8> {
        match self.kem {
            Kem::P256 => self.p256().map_or_else(Vec::new, |secret| {
                secret
                    .public_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec()
            }),
            Kem::X25519 => x25519_dalek::PublicKey::from(&self.x25519())
                .as_bytes()
                .to_vec(),
        }
    }

    fn agree(&self, enc: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        match self.kem {
            Kem::P256 => {
                // Uncompressed only, as the KEM encodes it.
                if enc.len() != 65 || enc.first() != Some(&4) {
                    return None;
                }
                let theirs = p256::PublicKey::from_sec1_bytes(enc).ok()?;
                let secret = self.p256()?;
                let shared =
                    p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), theirs.as_affine());
                Some(Zeroizing::new(shared.raw_secret_bytes().to_vec()))
            }
            Kem::X25519 => {
                let theirs: [u8; 32] = enc.try_into().ok()?;
                let shared = self
                    .x25519()
                    .diffie_hellman(&x25519_dalek::PublicKey::from(theirs));
                shared
                    .was_contributory()
                    .then(|| Zeroizing::new(shared.as_bytes().to_vec()))
            }
        }
    }
}

/// A message sealed to one key: the sender's encapsulated key, and the
/// ciphertext with its tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub enc: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// `plaintext` sealed to `public_key` of `kem`, with `info` and `aad`, or
/// `None` for a public key that is no good.
#[must_use]
pub fn seal(
    (kem, public_key): (Kem, &[u8]),
    (info, aad): (&[u8], &[u8]),
    plaintext: &[u8],
) -> Option<Sealed> {
    seal_from(&Secret::generate(kem), public_key, (info, aad), plaintext)
}

/// [`seal`] with the sender's ephemeral secret given, for fixed vectors.
pub(crate) fn seal_from(
    ephemeral: &Secret,
    public_key: &[u8],
    (info, aad): (&[u8], &[u8]),
    plaintext: &[u8],
) -> Option<Sealed> {
    let dh = ephemeral.agree(public_key)?;
    let enc = ephemeral.public_key();
    let (key, nonce) = schedule(ephemeral.kem, &dh, (&enc, public_key), info);
    let mut ciphertext = plaintext.to_vec();
    aead(&key)
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut ciphertext,
        )
        .ok()?;
    Some(Sealed { enc, ciphertext })
}

/// What `sealed` holds for `recipient`, with `info` and `aad`, or `None`
/// where it is not for it or was changed.
#[must_use]
pub fn open(
    recipient: &dyn Agreement,
    sealed: &Sealed,
    (info, aad): (&[u8], &[u8]),
) -> Option<Zeroizing<Vec<u8>>> {
    let dh = recipient.agree(&sealed.enc)?;
    let public_key = recipient.public_key();
    let (key, nonce) = schedule(recipient.kem(), &dh, (&sealed.enc, &public_key), info);
    let mut buffer = Zeroizing::new(sealed.ciphertext.clone());
    let opened = aead(&key)
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut buffer,
        )
        .ok()?;
    Some(Zeroizing::new(opened.to_vec()))
}

fn aead(key: &[u8; KEY_LEN]) -> LessSafeKey {
    // 32 bytes are a ChaCha20-Poly1305 key.
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("a 32-byte key"))
}

/// The key and nonce of the one message: the KEM's shared secret from
/// `dh` and its context, then the key schedule of base mode.
fn schedule(
    kem: Kem,
    dh: &[u8],
    (enc, public_key): (&[u8], &[u8]),
    info: &[u8],
) -> (Zeroizing<[u8; KEY_LEN]>, [u8; NONCE_LEN]) {
    let kem_suite = [b"KEM".as_slice(), &kem.id()].concat();
    let eae_prk = labeled_extract(&kem_suite, b"", b"eae_prk", dh);
    let context = [enc, public_key].concat();
    let shared = labeled_expand(&kem_suite, &eae_prk, (b"shared_secret", &context), 32);

    let suite = [b"HPKE".as_slice(), &kem.id(), &KDF, &AEAD].concat();
    let psk_id_hash = labeled_extract(&suite, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&suite, b"", b"info_hash", info);
    let context = [&[0u8][..], psk_id_hash.as_slice(), info_hash.as_slice()].concat();
    let secret = labeled_extract(&suite, &shared, b"secret", b"");
    let key = labeled_expand(&suite, &secret, (b"key", &context), KEY_LEN);
    let nonce = labeled_expand(&suite, &secret, (b"base_nonce", &context), NONCE_LEN);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&key);
    let mut base_nonce = [0u8; NONCE_LEN];
    base_nonce.copy_from_slice(&nonce);
    (out, base_nonce)
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let input = Zeroizing::new([b"HPKE-v1".as_slice(), suite, label, ikm].concat());
    let tag = hmac::sign(&hmac::Key::new(HMAC_SHA256, salt), &input);
    Zeroizing::new(tag.as_ref().to_vec())
}

fn labeled_expand(
    suite: &[u8],
    prk: &[u8],
    (label, info): (&[u8], &[u8]),
    len: usize,
) -> Zeroizing<Vec<u8>> {
    // Every length here is at most one block of SHA-256.
    debug_assert!(len <= 32);
    let len_bytes = u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes();
    let info = [&len_bytes[..], b"HPKE-v1", suite, label, info, &[1]].concat();
    let block = hmac::sign(&hmac::Key::new(HMAC_SHA256, prk), &info);
    Zeroizing::new(block.as_ref()[..len].to_vec())
}

#[cfg(test)]
mod tests;
