// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The frozen stream and checkpoint formats, as `tests/vectors/streams.txt`
//! writes them down for anyone who reads them, such as a backup service.
//! `cargo test -p id-stream --test vectors -- --ignored` writes the file
//! again; every value in it is fixed.

mod common;

use common::Ed;
use id_core::{hex, to_cbor, Digest, KeyResolver, PrincipalId, PublicKey, Signed, Timestamp};
use id_stream::{
    chain_bytes, row_data, verify_checkpoint, Checkpoint, Expected, Head, SignedCheckpoint,
    Standing, StreamId, CHECKPOINT_DOMAIN, ROW_DOMAIN,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const STREAM: StreamId = StreamId([0x51; 16]);
const AT: Timestamp = 1_767_000_000;

fn path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/streams.txt")
}

fn author() -> PrincipalId {
    PrincipalId::from_genesis(&Digest::of("log", b"author"))
}

/// Every key speaks for every author: the vectors are about bytes.
struct Anyone;

impl KeyResolver for Anyone {
    fn is_current_key(&self, _: &PrincipalId, _: &PublicKey, _: Timestamp) -> bool {
        true
    }
}

/// Rows "row 0" to "row 2", their data digests and heads.
fn rows() -> Vec<(Vec<u8>, Digest, Head)> {
    let mut at: Option<Head> = None;
    let mut out = Vec::new();
    for i in 0..3 {
        let bytes = format!("row {i}").into_bytes();
        let head = chain_bytes(&STREAM, at.as_ref(), &bytes).expect("chain");
        out.push((bytes.clone(), row_data(&bytes), head));
        at = Some(head);
    }
    out
}

fn checkpoint(version: u8) -> Checkpoint {
    let head = rows().last().expect("rows").2;
    let mut body = Checkpoint::new(author(), STREAM, head, AT);
    body.version = version;
    body
}

/// The values the file must hold, by name.
fn values() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (i, (_, data, head)) in rows().iter().enumerate() {
        out.push((format!("row-{i}-data"), data.to_hex()));
        out.push((format!("row-{i}-head"), head.digest.to_hex()));
    }
    let signer = Ed::new(1);
    let good = checkpoint(1).sign(&signer).expect("sign");
    out.push(("checkpoint".into(), hex(&good.to_bytes().expect("bytes"))));
    out.push(("checkpoint-id".into(), good.id().to_hex()));
    let forced = |domain: &str, body: &Checkpoint| {
        let sealed = Signed::seal(domain, to_cbor(body).expect("cbor"), &signer);
        hex(&sealed.expect("seal").to_bytes().expect("bytes"))
    };
    out.push((
        "bad-version".into(),
        forced(CHECKPOINT_DOMAIN, &checkpoint(2)),
    ));
    out.push(("bad-domain".into(), forced(ROW_DOMAIN, &checkpoint(1))));
    out
}

fn unhex(text: &str) -> Vec<u8> {
    let digit = |i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex");
    (0..text.len()).step_by(2).map(digit).collect()
}

fn written() -> BTreeMap<String, String> {
    let text = std::fs::read_to_string(path()).expect("vectors");
    let lines = text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let pair = |l: &str| l.split_once(' ').map(|(k, v)| (k.to_owned(), v.to_owned()));
    lines.map(|l| pair(l).expect("name value")).collect()
}

#[test]
fn the_formats_are_as_written_down() {
    let file = written();
    for (name, value) in values() {
        assert_eq!(file.get(&name), Some(&value), "{name}");
    }
}

#[test]
fn the_checkpoint_verifies_and_the_bad_ones_do_not() {
    let file = written();
    let author = author();
    let data: Vec<Digest> = rows().iter().map(|r| r.1).collect();
    let verify = |name: &str| {
        let read = SignedCheckpoint::from_bytes(&unhex(&file[name]))?;
        let expected = Expected {
            stream: &STREAM,
            author: &author,
            from: None,
        };
        let checked = verify_checkpoint(&read, expected, data.clone(), &Anyone, AT, None);
        Ok::<_, Box<dyn std::error::Error>>(checked?.standing)
    };
    assert_eq!(verify("checkpoint").ok(), Some(Standing::Current));
    assert!(verify("bad-version").is_err());
    assert!(verify("bad-domain").is_err());
}

#[test]
#[ignore = "writes the vectors again"]
fn write_vectors() {
    let mut out = String::from(HEADER);
    for (name, value) in values() {
        out += &format!("{name} {value}\n");
    }
    std::fs::write(path(), out).expect("write");
}

const HEADER: &str = "\
# Streams and checkpoints, version 1, frozen (docs/spec.md). Hex.
#
# The stream is 16 bytes of 51. Rows 0 to 2 are the bytes \"row 0\" to
# \"row 2\": each one's data digest and chained head. The checkpoint covers
# row 2, by the person whose genesis digest is digest(\"log\", \"author\"),
# at 1767000000, signed by the Ed25519 key of tests/common Ed::new(1) (a
# seed of 0000000000000001 then 23 bytes of 0 and 57). Its envelope is
# CBOR, and its ID the digest of its payload under checkpoint.
#
# bad-version is version 2 and must not be read. bad-domain is signed
# under row instead of checkpoint and must not verify.

";
