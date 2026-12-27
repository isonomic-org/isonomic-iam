// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The backup service checks the same bytes: `tests/vectors/backup.txt`
//! holds a request and its body digest, and requests it must refuse.

mod common;

use common::Ed;
use id_core::backup::{body_digest, Request, OP, OP_BODY, ROOT, VERSION};
use id_core::{clock, hex, to_cbor, Digest, PrincipalId, Signed};
use std::collections::BTreeMap;
use std::path::Path;

fn vectors() -> BTreeMap<String, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/backup.txt");
    let text = std::fs::read_to_string(path).expect("vectors");
    let lines = text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let pair = |l: &str| l.split_once(' ').map(|(k, v)| (k.to_owned(), v.to_owned()));
    lines.map(|l| pair(l).expect("name value")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let digit = |i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex");
    (0..text.len()).step_by(2).map(digit).collect()
}

fn request() -> Request {
    Request {
        version: VERSION,
        op: "put-pack".into(),
        person: PrincipalId::from_genesis(&Digest::of("log", b"person")),
        leaf: Digest::of("backup-leaf-name", b"leaf"),
        to: Digest::of("key", b"machine"),
        counter: 7,
        body: body_digest(b"args", &[0xab; 32], 1_000),
        at: 1_767_000_000,
    }
}

/// A request sealed as given, under `domain`, skipping the checks that
/// [`Request::seal`] makes.
fn forced(domain: &str, request: &Request) -> Signed {
    let bytes = to_cbor(request).expect("cbor");
    Signed::seal(domain, bytes, &Ed::seeded(&[7; 32])).expect("seal")
}

#[test]
fn the_request_and_its_body_digest_are_as_written_down() {
    let v = vectors();
    let body = body_digest(b"args", &[0xab; 32], 1_000);
    assert_eq!(body.to_hex(), v["body-digest"]);
    let sealed = request().seal(&Ed::seeded(&[7; 32])).expect("seal");
    assert_eq!(hex(&sealed.to_bytes().expect("bytes")), v["request"]);
    let read = Signed::from_bytes(&unhex(&v["request"])).expect("envelope");
    assert_eq!(Request::open(&read), Ok(request()));
    assert_eq!(hex(&read.signer().bytes), v["request-signer"]);
    assert_eq!(read.id(OP).to_hex(), v["request-id"]);
}

#[test]
fn the_requests_to_refuse_are_refused() {
    let v = vectors();
    let mut cases = BTreeMap::new();
    cases.insert("bad-domain", forced(ROOT, &request()));
    cases.insert("bad-body-domain", forced(OP_BODY, &request()));
    let mut changed = request();
    changed.version = 2;
    cases.insert("bad-version", forced(OP, &changed));
    let mut changed = request();
    changed.op = "Put-Pack".into();
    cases.insert("bad-op-case", forced(OP, &changed));
    let mut changed = request();
    changed.op = "a".repeat(33);
    cases.insert("bad-op-long", forced(OP, &changed));
    let mut changed = request();
    changed.op = String::new();
    cases.insert("bad-op-empty", forced(OP, &changed));
    for (name, sealed) in cases {
        assert_eq!(hex(&sealed.to_bytes().expect("bytes")), v[name], "{name}");
        let read = Signed::from_bytes(&unhex(&v[name])).expect("envelope");
        assert!(Request::open(&read).is_err(), "{name}");
    }
}

#[test]
fn a_request_dated_too_far_ahead_is_for_the_reader_to_refuse() {
    let v = vectors();
    let now: u64 = v["now"].parse().expect("now");
    let latest: u64 = v["latest"].parse().expect("latest");
    assert_eq!(latest, now + clock::MAX_AHEAD_SECS);
    assert!(!clock::ahead(latest, 0, now));
    assert!(clock::ahead(latest + 1, 0, now));
}
