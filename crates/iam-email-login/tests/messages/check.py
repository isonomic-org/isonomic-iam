# Copyright 2027 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the email examples independently of Rust, including both signatures in each pair."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parents[3] / "vectors"))
from crosscheck import Envelope, cbor, ed_public, need, unhex  # noqa: E402

EMAIL = "ana@example.com"
NAME = "<Ana & Zoë>"
JOIN = {"c": bytes([7]) * 16, "head": bytes([8]) * 32, "rot": bytes([9]) * 32}
ACCOUNT = "did:iso:" + "ab" * 32


def requests():
    # Only one field changes. A fresh signature covers even the bad value.
    yield "v1-begin", "begin", {"email": EMAIL}, {"email": 8}
    yield "v1-join", "join", JOIN, dict(JOIN, head=JOIN["head"][:-1])
    plain = {"email": EMAIL}
    named = dict(plain, name=NAME)
    yield "v2-optional", "begin", plain, dict(plain, name=8)
    yield "v2-name", "begin", named, dict(named, name="first\nsecond")
    yield "v2-length", "begin", dict(plain, name="é" * 32), dict(plain, name="é" * 32 + "a")
    bound = dict(JOIN, id=ACCOUNT)
    yield "v2-join", "join", bound, dict(bound, id="did:iso:" + "cd" * 32)
    yield "v2-missing", "join", bound, JOIN


def refusals():
    for tag in ("no-challenge", "too-many-codes", "too-many-computers"):
        yield "v1-" + tag, tag, {tag: 7}
    yield "v1-too-soon", {"too-soon": 30}, {"too-soon": "30"}
    for tag in ("no-challenge", "code-expired", "code-replaced", "code-used", "mail-failed"):
        yield "v2-" + tag, tag, tag + "-unknown"
    for tag, seconds in (("too-many-codes", 3599), ("too-many-computers", 86399)):
        yield "v2-" + tag, {tag: seconds}, {tag: str(seconds)}


def examples():
    for label, tag, good, bad in requests():
        def request(fields):
            return {"v": int(label[1]), "at": 1700000000, "n": bytes(range(16)),
                    "call": {tag: fields}}
        yield label, "request", request(good), request(bad)
    for label, good, bad in refusals():
        def reply(reason):
            return {"v": int(label[1]), "a": {"refused": reason}}
        yield label, "reply", reply(good), reply(bad)


def check(path):
    lines = path.read_text(encoding="ascii").splitlines()
    cases = list(examples())
    need(len(lines) == len(cases), "missing or extra pairs")
    key = ("ed25519", ed_public(bytes([42]) * 32))
    for line, (label, kind, good, bad) in zip(lines, cases):
        case, column, positive, negative = line.split("\t")
        need(case == label and column == kind, label)
        for raw, expected in ((positive, good), (negative, bad)):
            if kind == "request":
                signed = Envelope(unhex(raw), "email-login")
                need(signed.key == key, label + " signer")
                body = signed.body
            else:
                body = cbor(unhex(raw))
            need(body == expected, label + " fields")
    print(f"{len(lines)} email message pairs checked")


if __name__ == "__main__":
    check(Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "pairs.tsv")
