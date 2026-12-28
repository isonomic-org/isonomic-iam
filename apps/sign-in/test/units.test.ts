// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it, mock } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { normalizeAddress } from "../src/address.ts";
import {
  ADMISSION_FROZEN,
  type Admission,
  admissionHash,
  contractForm,
  eip712Hash,
  recoverSigner,
  typedData,
} from "../src/admission.ts";
import { ConfigError, isTestConfig, parseConfig } from "../src/config.ts";
import { HttpPrivy, type PrivyError } from "../src/privy.ts";
import { HttpRelay, RelayError } from "../src/relay.ts";
import {
  fingerprint,
  frame,
  REQUEST_DOMAIN,
  RequestError,
  readRequest,
  requestMessage,
  shortFingerprint,
  toBase64Url,
} from "../src/request.ts";
import { FakeComputer } from "./fakes/computer.ts";
import { FakeWallet } from "./fakes/wallet.ts";

describe("EIP-712", () => {
  it("matches the example in the EIP", () => {
    const types = {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
      ],
      Person: [
        { name: "name", type: "string" },
        { name: "wallet", type: "address" },
      ],
      Mail: [
        { name: "from", type: "Person" },
        { name: "to", type: "Person" },
        { name: "contents", type: "string" },
      ],
    };
    const domain = {
      name: "Ether Mail",
      version: "1",
      chainId: 1,
      verifyingContract: "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC",
    };
    const message = {
      from: { name: "Cow", wallet: "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826" },
      to: { name: "Bob", wallet: "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB" },
      contents: "Hello, Bob!",
    };
    assert.equal(
      bytesToHex(eip712Hash(types, "Mail", domain, message)),
      "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2",
    );
  });
});

const enc = (n: number) => new Uint8Array([2, 4, ...new Uint8Array(64).fill(n)]);

describe("admission", () => {
  const account = normalizeAddress("0x1111111111111111111111111111111111111111");
  const contract = normalizeAddress(`0x${"ad".repeat(20)}`);
  const base = (wallet: FakeWallet): Admission => ({
    account,
    wallet: wallet.address,
    genesis: new Uint8Array(32).fill(6),
    key: { alg: "ed25519", bytes: new Uint8Array(32).fill(7) },
    encryptionKey: enc(7),
    sequence: 3n,
    deadline: 1_900_000_000n,
    chainId: 31337n,
    contract,
  });

  it("is marked not frozen", () => {
    assert.equal(ADMISSION_FROZEN, false);
  });

  it("is what the contract checks, by its own examples", () => {
    const file = "../../crates/id-eth/tests/vectors/admissions.txt";
    const lines = readFileSync(file, "utf8").split("\n");
    const all = lines.filter((l) => l.startsWith("admission ")).map((l) => l.split(" "));
    assert.equal(all.length, 4);
    for (const l of all) {
      const [, chain, at, account, wallet, genesis, key, enc, sequence, deadline, , digest, sig] =
        l as string[];
      const address = (hex?: string) => normalizeAddress(`0x${hex}`);
      const tagged = hexToBytes(key!);
      const a: Admission = {
        account: address(account),
        wallet: address(wallet),
        genesis: hexToBytes(genesis!),
        key: { alg: tagged[0] === 1 ? "ed25519" : "p256", bytes: tagged.slice(1) },
        encryptionKey: hexToBytes(enc!),
        sequence: BigInt(sequence!),
        deadline: BigInt(deadline!),
        chainId: BigInt(chain!),
        contract: address(at),
      };
      assert.equal(bytesToHex(admissionHash(a)), digest);
      assert.equal(recoverSigner(a, `0x${sig}`), a.wallet);
      assert.equal(contractForm(`0x${sig}`), `0x${sig}`);
    }
  });

  it("hands a signature over in the form the contract takes", async () => {
    const w = new FakeWallet();
    const a = base(w);
    const params = [w.address, JSON.stringify(typedData(a))];
    const sig = (await w.request({ method: "eth_signTypedData_v4", params })) as string;
    const last = Number.parseInt(sig.slice(-2), 16);
    const early = `${sig.slice(0, -2)}0${last - 27}`;
    assert.equal(recoverSigner(a, early), w.address);
    assert.equal(contractForm(early), sig);
    // The second form of the same signature, which anyone can make.
    const s = secp256k1.Point.CURVE().n - BigInt(`0x${sig.slice(66, 130)}`);
    const high = `${sig.slice(0, 66)}${s.toString(16).padStart(64, "0")}${(55 - last).toString(16)}`;
    assert.equal(recoverSigner(a, high), w.address);
    assert.equal(contractForm(high), sig);
    assert.equal(contractForm(sig), sig);
    assert.throws(() => contractForm("0x1234"));
  });

  it("names the chain and the contract in the domain and the rest in the message", () => {
    const w = new FakeWallet();
    const m = typedData(base(w)).message;
    assert.deepEqual(Object.keys(m), [
      "account",
      "wallet",
      "genesis",
      "key",
      "encryptionKey",
      "sequence",
      "deadline",
    ]);
    assert.equal(m.account, account);
    assert.equal(m.wallet, w.address);
    assert.equal(m.genesis, `0x${"06".repeat(32)}`);
    assert.equal(m.key, `0x01${"07".repeat(32)}`);
    assert.equal(m.encryptionKey, `0x0204${"07".repeat(64)}`);
    const d = typedData(base(w)).domain;
    assert.equal(d.chainId, "31337");
    assert.equal(d.verifyingContract, contract);
  });

  it("commits to every field", () => {
    const w = new FakeWallet();
    const a = base(w);
    const h = bytesToHex(admissionHash(a));
    const changed: Admission[] = [
      { ...a, account: w.address },
      { ...a, wallet: account },
      { ...a, key: { alg: "ed25519", bytes: new Uint8Array(32).fill(8) } },
      { ...a, genesis: new Uint8Array(32).fill(5) },
      { ...a, sequence: 4n },
      { ...a, deadline: a.deadline + 1n },
      { ...a, chainId: 1n },
      { ...a, contract: account },
      { ...a, encryptionKey: enc(8) },
    ];
    for (const c of changed) assert.notEqual(bytesToHex(admissionHash(c)), h);
  });

  it("recovers the wallet that signed", async () => {
    const w = new FakeWallet();
    const a = base(w);
    const sig = (await w.request({
      method: "eth_signTypedData_v4",
      params: [w.address, JSON.stringify(typedData(a))],
    })) as string;
    assert.equal(recoverSigner(a, sig), w.address);
    assert.notEqual(recoverSigner({ ...a, sequence: 9n }, sig), w.address);
    assert.equal(recoverSigner(a, "0x1234"), null);
  });
});

describe("what the page and id-core agree on", () => {
  const v = new Map(
    readFileSync("test/vectors.txt", "utf8")
      .split("\n")
      .filter((l) => l && !l.startsWith("#"))
      .map((l) => l.split(" = ") as [string, string]),
  );
  const get = (name: string): string => v.get(name) ?? assert.fail(name);

  it("the device key's fingerprint", async () => {
    for (const alg of ["ed25519", "p256"] as const) {
      const key = { alg, bytes: hexToBytes(get(`${alg}_key`)) };
      assert.equal(await fingerprint(key), get(`${alg}_fingerprint`));
    }
    assert.equal(shortFingerprint("eeb495aee08d78ef9e4bb1f1d7a69b53"), "eeb4 95ae e08d 78ef 9e4b");
  });

  it("the request a computer signs", async () => {
    const key = { alg: "ed25519" as const, bytes: hexToBytes(get("request_key")) };
    const userCode = get("request_user_code");
    const computer = get("request_computer");
    const expires = Number(get("request_expires"));
    const encryptionKey = hexToBytes(get("request_enc"));
    const framed = frame(REQUEST_DOMAIN, requestMessage({ userCode, computer, key, encryptionKey, expires }));
    assert.equal(bytesToHex(framed), get("request_framed"));
    const link = FakeComputer.link(`https://sign-in.test/?user_code=${userCode}`, {
      v: 2,
      user_code: userCode,
      computer,
      alg: key.alg,
      key: toBase64Url(key.bytes),
      enc: toBase64Url(encryptionKey),
      expires,
      proof: toBase64Url(hexToBytes(get("request_proof"))),
    });
    assert.deepEqual(await readRequest(link, expires - 1), {
      userCode,
      computer,
      key,
      encryptionKey,
      expires,
    });
  });
});

describe("the computer's request", () => {
  const page = "https://sign-in.test/";
  const make = async (alg: "p256" | "ed25519") => {
    const c = new FakeComputer("unused", "Work laptop", alg);
    c.userCode = "QWER-7788";
    await c.makeKey();
    return c;
  };
  const problem = async (url: URL, now = 1000) =>
    readRequest(url, now).then(
      () => null,
      (e: unknown) => (e instanceof RequestError ? e.problem : "other"),
    );

  for (const alg of ["p256", "ed25519"] as const) {
    it(`reads a ${alg} request bound to its code`, async () => {
      const c = await make(alg);
      const url = FakeComputer.link(`${page}?user_code=QWER-7788`, await c.request(2000));
      const r = await readRequest(url, 1000);
      assert.equal(r.userCode, "QWER-7788");
      assert.equal(r.computer, "Work laptop");
      assert.deepEqual(r.key.bytes, c.publicKey);
      assert.deepEqual(r.encryptionKey, c.encryptionKey);
    });
  }

  it("refuses another computer's key put in the request", async () => {
    const c = await make("p256");
    const other = await make("p256");
    const req = await c.request(2000);
    req.key = (await other.request(2000)).key;
    assert.equal(await problem(FakeComputer.link(`${page}?user_code=QWER-7788`, req)), "bad_proof");
  });

  it("refuses another encryption key put in the request, or none of a known kind", async () => {
    const c = await make("p256");
    const link = (req: Record<string, unknown>) => FakeComputer.link(`${page}?user_code=QWER-7788`, req);
    const req = await c.request(2000);
    const other = await (await make("p256")).request(2000);
    assert.equal(await problem(link({ ...req, enc: other.enc })), "bad_proof");
    const { enc: _, ...without } = req;
    assert.equal(await problem(link(without)), "malformed");
    assert.equal(await problem(link({ ...req, v: 1 })), "malformed");
    for (const bad of [
      enc(7),
      enc(7).subarray(1),
      enc(7).subarray(0, 65),
      new Uint8Array([1, ...enc(7).subarray(1)]),
    ]) {
      c.encryptionKey = new Uint8Array(bad);
      assert.equal(await problem(link(await c.request(2000))), "malformed");
    }
    // The device key again.
    c.encryptionKey = new Uint8Array([2, ...c.publicKey]);
    assert.equal(await problem(link(await c.request(2000))), "malformed");
  });

  it("tells a browser that lacks the check from a changed link", async () => {
    const c = await make("ed25519");
    const url = FakeComputer.link(`${page}?user_code=QWER-7788`, await c.request(2000));
    const lacks = mock.method(crypto.subtle, "importKey", async () => {
      throw new DOMException("Unrecognized algorithm", "NotSupportedError");
    });
    try {
      assert.equal(await problem(url), "unsupported");
    } finally {
      lacks.mock.restore();
    }
  });

  it("refuses a request moved to another code", async () => {
    const c = await make("p256");
    const req = await c.request(2000);
    assert.equal(await problem(FakeComputer.link(`${page}?user_code=ZZZZ-0000`, req)), "code_mismatch");
    req.user_code = "ZZZZ-0000";
    assert.equal(await problem(FakeComputer.link(`${page}?user_code=ZZZZ-0000`, req)), "bad_proof");
  });

  it("refuses an expired, a missing or a malformed request", async () => {
    const c = await make("ed25519");
    assert.equal(
      await problem(FakeComputer.link(`${page}?user_code=QWER-7788`, await c.request(1000))),
      "expired",
    );
    assert.equal(await problem(new URL(`${page}?user_code=QWER-7788`)), "missing");
    assert.equal(await problem(new URL(`${page}?user_code=QWER-7788#request=%%%`)), "malformed");
    const req = await c.request(2000);
    assert.equal(
      await problem(FakeComputer.link(`${page}?user_code=QWER-7788`, { ...req, computer: "a\nb" })),
      "malformed",
    );
    assert.equal(
      await problem(FakeComputer.link(`${page}?user_code=QWER-7788`, { ...req, key: "AAAA" })),
      "malformed",
    );
  });
});

describe("config", () => {
  it("the checked-in config is the marked test setup", () => {
    const c = parseConfig(JSON.parse(readFileSync("public/config.json", "utf8")));
    assert.equal(isTestConfig(c), true);
    assert.doesNotMatch(String(c.returnUrl), /token|code/i);
  });

  it("refuses what it cannot use", () => {
    const good = JSON.parse(readFileSync("public/config.json", "utf8"));
    for (const bad of [
      { ...good, privyAppId: "" },
      { ...good, relayUrl: "ftp://x" },
      { ...good, chainId: 0 },
      { ...good, admissionContract: "0x12" },
      { ...good, returnUrl: "javascript:alert(1)" },
      { ...good, passkeyDomain: "elsewhere.test" },
      { ...good, domain: "notlocalhost" },
      { ...good, passkeyDomain: "" },
      null,
    ]) {
      assert.throws(() => parseConfig(bad), ConfigError);
    }
  });
});

describe("the relay over HTTP", () => {
  const wallet = normalizeAddress("0x2222222222222222222222222222222222222222");
  const account = normalizeAddress("0x3333333333333333333333333333333333333333");
  const reply =
    (status: number, body: unknown, seen: { url: string; init?: RequestInit }[] = []): typeof fetch =>
    async (url, init) => {
      seen.push({ url: String(url), ...(init ? { init } : {}) });
      return new Response(JSON.stringify(body), { status });
    };

  it("reads every account of a wallet, account and wallet apart", async () => {
    const body = {
      accounts: [
        { account, wallet, genesis: `0x${"0a".repeat(32)}`, next_sequence: "4", label: "Home" },
        { account: wallet, wallet, genesis: `0x${"0b".repeat(32)}`, next_sequence: "1" },
        // Not opened yet.
        { account, wallet, genesis: null, next_sequence: "0" },
      ],
    };
    const seen: { url: string }[] = [];
    const list = await new HttpRelay("https://relay.test", reply(200, body, seen)).accounts(wallet);
    assert.equal(seen[0]!.url, `https://relay.test/v1/accounts?wallet=${wallet}`);
    assert.deepEqual(list, [
      { account, wallet, genesis: new Uint8Array(32).fill(10), nextSequence: 4n, label: "Home" },
      { account: wallet, wallet, genesis: new Uint8Array(32).fill(11), nextSequence: 1n },
    ]);
  });

  it("takes no account whose identity or number it cannot read", async () => {
    const good = { account, wallet, genesis: `0x${"0a".repeat(32)}`, next_sequence: "4" };
    const list = (a: unknown) =>
      new HttpRelay("https://relay.test", reply(200, { accounts: [a] })).accounts(wallet);
    assert.equal((await list(good)).length, 1);
    for (const bad of [
      { ...good, genesis: undefined },
      { ...good, genesis: "0x0a" },
      { ...good, genesis: "0a".repeat(33) },
      { ...good, next_sequence: "-1" },
      { ...good, next_sequence: "x" },
    ]) {
      await assert.rejects(list(bad), (e) => e instanceof RelayError && e.problem === "unavailable");
    }
  });

  it("hands over the typed data and the signature", async () => {
    const seen: { url: string; init?: RequestInit }[] = [];
    const admission: Admission = {
      account,
      wallet,
      genesis: new Uint8Array(32),
      key: { alg: "ed25519", bytes: new Uint8Array(32) },
      encryptionKey: enc(1),
      sequence: 1n,
      deadline: 2n,
      chainId: 3n,
      contract: account,
    };
    await new HttpRelay("https://relay.test", reply(200, { taken: true }, seen)).submit({
      admission,
      signature: "0xab",
    });
    const sent = JSON.parse(String(seen[0]!.init!.body));
    assert.equal(seen[0]!.url, "https://relay.test/v1/admissions");
    assert.equal(sent.signature, "0xab");
    assert.deepEqual(sent.typed_data, JSON.parse(JSON.stringify(typedData(admission))));
  });

  it("tells a refusal from an outage", async () => {
    const problem = (f: typeof fetch) =>
      new HttpRelay("https://relay.test", f).accounts(wallet).then(
        () => "none",
        (e: RelayError) => e.problem,
      );
    assert.equal(await problem(reply(400, {})), "refused");
    assert.equal(await problem(reply(503, {})), "unavailable");
    assert.equal(await problem(reply(408, {})), "unavailable");
    assert.equal(await problem(reply(429, {})), "unavailable");
    assert.equal(await problem(reply(200, { accounts: [{ account: "x" }] })), "unavailable");
    assert.equal(
      await problem(async () => {
        throw new TypeError("offline");
      }),
      "unavailable",
    );
  });
});

describe("Privy over HTTP", () => {
  const config = { privyAppId: "app", privyBaseUrl: "https://privy.test" };
  const session = { userId: "u", accessToken: "t", ownWallet: false, hasPasskey: false };
  const problem = (status: number) =>
    new HttpPrivy(config, async () => new Response("{}", { status }))
      .deviceVerify(session, "C", "approve")
      .then(
        () => "none",
        (e: PrivyError) => e.problem,
      );

  it("sends the app id and the person's token to device_verify", async () => {
    let seen: Request | null = null;
    await new HttpPrivy(config, async (url, init) => {
      seen = new Request(url, init);
      return new Response("{}", { status: 200 });
    }).deviceVerify(session, "ABCD-1234", "deny");
    const req = seen as unknown as Request;
    assert.equal(req.url, "https://privy.test/api/oauth/v2/device_verify");
    assert.equal(req.headers.get("privy-app-id"), "app");
    assert.equal(req.headers.get("authorization"), "Bearer t");
    assert.deepEqual(await req.json(), { user_code: "ABCD-1234", action: "deny" });
  });

  it("reads 400 as a code that is not valid and 401 as signed out", async () => {
    assert.equal(await problem(400), "code_not_valid");
    assert.equal(await problem(401), "signed_out");
    assert.equal(await problem(500), "unavailable");
    // Neither says anything about the code.
    assert.equal(await problem(408), "unavailable");
    assert.equal(await problem(429), "unavailable");
  });

  it("reads a connection dropped during the answer as a lost answer", async () => {
    const cut = new ReadableStream({ pull: (c) => c.error(new TypeError("dropped")) });
    const privy = new HttpPrivy(config, async () => new Response(cut, { status: 200 }));
    await assert.rejects(privy.deviceVerify(session, "C", "approve"), { problem: "unavailable" });
  });
});
