// Copyright 2027 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Version 1 against fixed bytes and a test-only sketch of the changed messages.
//! Each request pair is signed twice. Bad data must fail after signature verification.

use iam_email_login::{
    mock::MockService, Answer, ChallengeId, Refusal, Reply, Request, Service, DOMAIN, VERSION,
};
use id_core::{from_cbor, to_cbor, Digest, PrincipalId, Signed};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

fn bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex byte"))
        .collect()
}

fn pairs(kind: &str) -> impl Iterator<Item = (&'static str, Vec<u8>, Vec<u8>)> + '_ {
    include_str!("messages/pairs.tsv")
        .lines()
        .filter_map(move |line| {
            let mut columns = line.split('\t');
            let name = columns.next().expect("case");
            if columns.next().expect("kind") != kind {
                return None;
            }
            let good = bytes(columns.next().expect("valid"));
            let bad = bytes(columns.next().expect("changed"));
            assert!(columns.next().is_none());
            Some((name, good, bad))
        })
}

// Only the two calls under discussion. These types never enter the client or mock.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftRequest {
    v: u8,
    at: u64,
    #[serde(with = "serde_bytes")]
    n: [u8; 16],
    call: DraftCall,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
enum DraftCall {
    Begin {
        email: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    Join {
        c: ChallengeId,
        head: Digest,
        rot: Digest,
        id: PrincipalId,
    },
}

fn draft_request(payload: &[u8], account: &PrincipalId) -> Option<DraftRequest> {
    let request: DraftRequest = from_cbor(payload).ok()?;
    let matches = match &request.call {
        DraftCall::Begin { name, .. } => name
            .as_ref()
            .is_none_or(|s| !s.trim().is_empty() && s.len() <= 64 && !s.contains(char::is_control)),
        // The account must come from the verified log, independently of this message.
        DraftCall::Join { id, .. } => id == account,
    };
    (request.v == 2 && matches).then_some(request)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftReply {
    v: u8,
    a: DraftAnswer,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum DraftAnswer {
    Refused(DraftReason),
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum DraftReason {
    NoChallenge,
    CodeExpired,
    CodeReplaced,
    CodeUsed,
    MailFailed,
    TooManyCodes(u64),
    TooManyComputers(u64),
}

fn draft_reply(bytes: &[u8]) -> Option<DraftReply> {
    let reply: DraftReply = from_cbor(bytes).ok()?;
    (reply.v == 2).then_some(reply)
}

#[test]
fn signed_fields_bind_the_request_to_one_version_and_account() {
    assert_eq!(VERSION, 1);
    let account = PrincipalId::from_genesis(&Digest::from_bytes([0xab; 32]));
    let mut count = 0;
    for (case, good, bad) in pairs("request") {
        count += 1;
        for (wire, valid) in [(&good, true), (&bad, false)] {
            let signed = Signed::from_bytes(wire).expect("envelope");
            signed.verify(DOMAIN).expect("both requests are signed");
            let v1 = Request::open(wire);
            let draft = draft_request(signed.payload(), &account);
            assert_eq!(v1.is_ok(), valid && case.starts_with("v1-"), "{case}");
            assert_eq!(draft.is_some(), valid && case.starts_with("v2-"), "{case}");
            if let Ok((request, _)) = &v1 {
                assert_eq!(to_cbor(request).expect("v1 request"), signed.payload());
            }
            if let Some(request) = draft {
                assert_eq!(to_cbor(&request).expect("draft request"), signed.payload());
            }
            // In particular, a well-formed but wrong account is a semantic failure.
            if case == "v2-join" && !valid {
                let other = PrincipalId::from_genesis(&Digest::from_bytes([0xcd; 32]));
                assert!(draft_request(signed.payload(), &other).is_some());
            }
            let mut mock = MockService::new(1_700_000_000);
            let reply = Reply::decode(&mock.call(wire).expect("mock")).expect("reply");
            if v1.is_err() {
                assert_eq!(reply, Answer::Refused(Refusal::BadRequest), "{case}");
                assert!(mock.outbox().is_empty());
                assert_eq!(mock.managed_keys(), 0);
            } else if case == "v1-begin" {
                assert!(matches!(reply, Answer::CodeSent { .. }));
                assert_eq!(mock.outbox().len(), 1);
            } else {
                assert_eq!(reply, Answer::Refused(Refusal::NoChallenge));
            }
        }
    }
    assert_eq!(count, 7);
}

#[test]
fn an_unsigned_reply_must_match_its_version_and_reason_shape() {
    let mut count = 0;
    for (case, good, bad) in pairs("reply") {
        count += 1;
        let answer = Reply::decode(&good);
        let draft = draft_reply(&good);
        assert_eq!(answer.is_ok(), case.starts_with("v1-"), "{case}");
        assert_eq!(draft.is_some(), case.starts_with("v2-"), "{case}");
        if let Ok(answer) = answer {
            assert_eq!(Reply::encode(answer).expect("v1 reply"), good);
        }
        if let Some(reply) = draft {
            assert_eq!(to_cbor(&reply).expect("draft reply"), good);
        }
        assert!(Reply::decode(&bad).is_err(), "{case}");
        assert!(draft_reply(&bad).is_none(), "{case}");
    }
    assert_eq!(count, 11);
}

#[test]
fn python_checks_each_signed_payload_and_the_exact_changed_field() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/messages/check.py");
    for python in ["python3", "python"] {
        match Command::new(python).arg("-I").arg(&script).status() {
            Ok(status) => {
                assert!(status.success(), "email vector check failed");
                return;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => panic!("could not run {python}: {e}"),
        }
    }
    panic!("python3 required to check email vectors");
}
