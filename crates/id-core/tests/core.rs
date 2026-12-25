// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Envelope, codec and ID behaviour, plus the dependency allow-list.

use id_core::{
    frame, from_cbor, Digest, Error, KeyAlg, PrincipalId, PublicKey, Signed, Signer,
    MAX_ENCODED_BYTES,
};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

struct Ed(Ed25519KeyPair);

impl Ed {
    fn from_seed(seed: u8) -> Self {
        Ed(Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("seed"))
    }
}

impl Signer for Ed {
    fn public_key(&self) -> PublicKey {
        PublicKey::new(KeyAlg::Ed25519, self.0.public_key().as_ref().to_vec()).expect("key")
    }
    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign(framed).as_ref().to_vec())
    }
}

#[test]
fn envelope_round_trips_and_verifies() {
    let signer = Ed::from_seed(1);
    let sealed = Signed::seal("test", b"hello".to_vec(), &signer).expect("seal");
    sealed.verify("test").expect("verifies");
    let bytes = sealed.to_bytes().expect("encode");
    let back = Signed::from_bytes(&bytes).expect("decode");
    assert_eq!(back, sealed);
    assert_eq!(back.id("test"), Digest::of("test", b"hello"));
}

#[test]
fn a_signature_is_bound_to_its_domain_payload_and_key() {
    let signer = Ed::from_seed(1);
    let sealed = Signed::seal("grant", b"hello".to_vec(), &signer).expect("seal");
    assert_eq!(sealed.verify("log"), Err(Error::BadSignature));

    let other = Signed::seal("grant", b"hullo".to_vec(), &signer).expect("seal");
    let mut bytes = sealed.to_bytes().expect("encode");
    let other_bytes = other.to_bytes().expect("encode");
    // Swap in the other payload: same length, different content.
    let at = bytes
        .windows(5)
        .position(|w| w == b"hello")
        .expect("payload");
    bytes[at..at + 5].copy_from_slice(b"hullo");
    let forged = Signed::from_bytes(&bytes).expect("decode");
    assert_eq!(forged.verify("grant"), Err(Error::BadSignature));
    assert_ne!(bytes, other_bytes);
}

#[test]
fn p256_signatures_verify() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("gen");
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .expect("pair");
    let key = PublicKey::new(KeyAlg::P256, pair.public_key().as_ref().to_vec()).expect("key");
    let sig = pair.sign(&rng, &frame("test", b"msg")).expect("sign");
    key.verify("test", b"msg", sig.as_ref()).expect("verifies");
    assert_eq!(
        key.verify("test", b"other", sig.as_ref()),
        Err(Error::BadSignature)
    );
}

#[test]
fn decoding_refuses_trailing_bytes_oversize_and_bad_keys() {
    let sealed = Signed::seal("test", vec![7; 8], &Ed::from_seed(2)).expect("seal");
    let mut bytes = sealed.to_bytes().expect("encode");
    bytes.push(0);
    assert!(Signed::from_bytes(&bytes).is_err());
    assert_eq!(from_cbor::<u8>(&vec![0u8; 70_000]), Err(Error::TooLarge));
    for (alg, len) in [
        (KeyAlg::Ed25519, 31),
        (KeyAlg::Ed25519, 33),
        (KeyAlg::P256, 33),
        (KeyAlg::P256, 64),
        (KeyAlg::P256, 66),
    ] {
        assert_eq!(
            PublicKey::new(alg, vec![0; len]),
            Err(Error::BadKey),
            "{alg:?} of {len} bytes"
        );
    }
    assert!(from_cbor::<Signed>(&[0xff, 0x00, 0x13]).is_err());
}

#[test]
fn digests_differ_by_domain_and_fingerprints_by_scheme() {
    assert_ne!(Digest::of("a", b"x"), Digest::of("b", b"x"));
    assert_eq!(Digest::of("a", b"x").to_hex().len(), 64);
    let key = Ed::from_seed(3).public_key();
    assert_ne!(key.fingerprint(), Digest::of("key", &key.bytes));
}

#[test]
fn principal_ids_are_checked() {
    assert!(PrincipalId::new("iso:person:abc-123").is_ok());
    for bad in ["", "Has Upper", "space here", &"x".repeat(129)] {
        assert!(PrincipalId::new(bad).is_err(), "{bad:?} should be refused");
    }
    assert!(from_cbor::<PrincipalId>(&id_core::to_cbor(&"NOT OK").expect("encode")).is_err());
}

/// The library must stay pure: no network and no chain client can enter the
/// dependency tree without a reviewed change to `docs/deps-allow.txt`.
#[test]
fn every_dependency_is_on_the_allow_list() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let allow = std::fs::read_to_string(root.join("docs/deps-allow.txt")).expect("allow-list");
    let allow: BTreeSet<&str> = allow
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).expect("Cargo.lock");
    let extra: Vec<&str> = lock
        .lines()
        .filter_map(|l| l.strip_prefix("name = \"")?.strip_suffix('"'))
        .filter(|name| !allow.contains(name))
        .collect();
    assert!(extra.is_empty(), "not on docs/deps-allow.txt: {extra:?}");
}

/// The packages after the two last headings of `docs/deps-allow.txt` are for
/// a few crates each: an HTTPS client for `iam-email-login`, under its
/// feature `hosted`, and for `email-login-test`; and what times the
/// benchmarks for `iam-bench`. Every other crate of the workspace, with
/// everything it depends on (development and build dependencies included),
/// stays inside the list above those headings, and so does the email login
/// without that feature.
#[test]
fn only_the_test_login_and_the_benchmarks_use_their_own_packages() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let allow = std::fs::read_to_string(root.join("docs/deps-allow.txt")).expect("allow-list");
    let split = |text: &str, at: &str| -> (String, String) {
        let (before, after) = text.split_once(at).expect(at);
        (before.to_string(), after.to_string())
    };
    let (rest, bench) = split(&allow, "# Benchmarks only");
    let (library, hosted) = split(&rest, "# The way to a hosted test login only");
    let names = |text: &str| -> BTreeSet<String> {
        let lines = text.lines().skip(1).map(str::trim);
        let lines = lines.filter(|l| !l.is_empty() && !l.starts_with('#'));
        lines.map(String::from).collect()
    };
    let (library, hosted, bench) = (names(&library), names(&hosted), names(&bench));
    assert!(bench.contains("criterion") && hosted.contains("ureq"));
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).expect("Cargo.lock");
    // Each package's name, whether it is in the workspace, and its
    // dependencies' names.
    let mut packages: BTreeMap<String, (bool, BTreeSet<String>)> = BTreeMap::new();
    for block in lock.split("[[package]]").skip(1) {
        let field = |key: &str| {
            let prefix = format!("{key} = \"");
            let line = block.lines().find_map(|l| l.strip_prefix(prefix.as_str()));
            line.and_then(|l| l.strip_suffix('"')).map(String::from)
        };
        let name = field("name").expect("a name");
        let local = field("source").is_none();
        let deps = block
            .lines()
            .skip_while(|l| !l.starts_with("dependencies = ["))
            .skip(1)
            .take_while(|l| !l.starts_with(']'))
            .filter_map(|l| l.trim().trim_end_matches(',').strip_prefix('"'))
            .filter_map(|d| d.trim_end_matches('"').split(' ').next())
            .map(String::from);
        let entry = packages.entry(name).or_default();
        entry.0 |= local;
        entry.1.extend(deps);
    }
    // The email login takes the HTTPS client, its JSON and its TLS, and
    // nothing else from that list; the features say when.
    let email = &packages["iam-email-login"].1;
    let taken: BTreeSet<String> = email.intersection(&hosted).cloned().collect();
    assert_eq!(
        taken,
        ["rustls", "serde_json", "ureq"].map(String::from).into()
    );
    let email_toml = root.join("crates/iam-email-login/Cargo.toml");
    let email_toml = std::fs::read_to_string(email_toml).expect("Cargo.toml");
    assert!(email_toml.contains(r#"hosted = ["dep:rustls", "dep:serde_json", "dep:ureq"]"#));
    assert!(email_toml.contains(r#"test-calls = ["hosted"]"#));
    for name in &taken {
        let optional = email_toml
            .lines()
            .any(|l| l.starts_with(&format!("{name} = ")) && l.contains("optional = true"));
        assert!(optional, "{name} is optional in iam-email-login");
    }
    // Cargo.lock does not say who turns `hosted` on: only the test login.
    for dir in ["crates", "spikes"] {
        for entry in std::fs::read_dir(root.join(dir)).expect(dir) {
            let path = entry.expect("entry").path();
            let Ok(toml) = std::fs::read_to_string(path.join("Cargo.toml")) else {
                continue;
            };
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let turns_on = toml.lines().any(|l| {
                l.contains("iam-email-login/")
                    || l.starts_with("iam-email-login") && l.contains("features")
            });
            assert!(
                !turns_on || name == "email-login-test",
                "{name} turns on the email login's features"
            );
        }
    }
    // Everything the workspace's crates reach, those in `but` left out, and
    // the email login without `hosted`.
    let reach = |but: &[&str]| -> BTreeSet<String> {
        let local = packages.iter().filter(|(_, (local, _))| *local);
        let names = local.map(|(name, _)| name.clone());
        let mut todo: Vec<String> = names.filter(|n| !but.contains(&n.as_str())).collect();
        assert!(todo.iter().any(|n| n == "id-core"), "crates found");
        let mut reached = BTreeSet::new();
        while let Some(name) = todo.pop() {
            if reached.insert(name.clone()) {
                let deps = packages.get(&name).into_iter().flat_map(|p| p.1.clone());
                let email = name == "iam-email-login";
                todo.extend(deps.filter(|d| !(email && taken.contains(d))));
            }
        }
        reached
    };
    // Wallet sign-in in tests reads JSON too, and takes nothing else that is
    // not in the library.
    let local = &packages["wallet-login-test"].1;
    let taken = ["id-core", "id-eth", "id-keys", "k256", "serde_json"];
    assert_eq!(*local, taken.map(String::from).into());
    let reached = reach(&["iam-bench", "email-login-test", "wallet-login-test"]);
    let outside: Vec<&String> = reached.difference(&library).collect();
    assert!(
        outside.is_empty(),
        "used outside the hosted email login, the test login and the benchmarks: {outside:?}"
    );
    let reached = reach(&["iam-bench"]);
    let outside: Vec<&String> = reached.intersection(&bench).collect();
    assert!(
        outside.is_empty(),
        "used outside the benchmarks but listed for them only: {outside:?}"
    );
}

/// Whatever is sealed can be stored: an envelope too large to encode is
/// refused when it is made, not when it is first written out.
#[test]
fn sealing_refuses_an_envelope_too_large_to_encode() {
    let signer = Ed::from_seed(3);
    // The payload alone fits the limit; the key and signature around it do
    // not.
    for len in [MAX_ENCODED_BYTES - 50, MAX_ENCODED_BYTES, 70_000] {
        assert_eq!(
            Signed::seal("test", vec![7; len], &signer).err(),
            Some(Error::TooLarge),
            "payload of {len} bytes"
        );
    }
    let sealed = Signed::seal("test", vec![7; MAX_ENCODED_BYTES - 200], &signer).expect("seal");
    let bytes = sealed.to_bytes().expect("encode");
    assert!(bytes.len() <= MAX_ENCODED_BYTES);
    let back = Signed::from_bytes(&bytes).expect("decode");
    assert_eq!(back, sealed);
    assert_eq!(back.verify("test"), Ok(()));
}

/// A key that can never verify anything is reported as a bad key, not as a
/// bad signature.
#[test]
fn a_key_of_the_wrong_length_is_a_bad_key_when_verifying() {
    let signer = Ed::from_seed(4);
    let sealed = Signed::seal("test", b"hello".to_vec(), &signer).expect("seal");
    let sig = signer.sign(&frame("test", b"hello")).expect("sign");
    let good = signer.public_key();
    assert_eq!(good.verify("test", b"hello", &sig), Ok(()));
    for (alg, len) in [
        (KeyAlg::Ed25519, 0),
        (KeyAlg::Ed25519, 31),
        (KeyAlg::Ed25519, 33),
        (KeyAlg::P256, 32),
        (KeyAlg::P256, 64),
    ] {
        let bad = PublicKey {
            alg,
            bytes: good.bytes.iter().copied().cycle().take(len).collect(),
        };
        assert_eq!(
            bad.verify("test", b"hello", &sig),
            Err(Error::BadKey),
            "{alg:?} of {len} bytes"
        );
    }
    // The right length but the wrong key, or a broken signature, is a bad
    // signature.
    let other = Ed::from_seed(5).public_key();
    assert_eq!(
        other.verify("test", b"hello", &sig),
        Err(Error::BadSignature)
    );
    assert_eq!(
        good.verify("test", b"hello", &sig[..63]),
        Err(Error::BadSignature)
    );
    assert_eq!(sealed.verify("test"), Ok(()));
}
