// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The relay over real HTTP, called by the page's own client, against the
// contract in memory.

import assert from "node:assert/strict";
import { once } from "node:events";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, it } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { Admissions } from "../relay/admissions.ts";
import { relayServer } from "../relay/server.ts";
import { normalizeAddress } from "../src/address.ts";
import { type Admission, type SignedAdmission, typedData } from "../src/admission.ts";
import { HttpRelay, type RelayError } from "../src/relay.ts";
import { FakeChain } from "./fakes/chain.ts";
import { FakeWallet } from "./fakes/wallet.ts";

const CONTRACT = normalizeAddress(`0x${"ad".repeat(20)}`);
const PAGE = "https://sign-in.test";
const PER_MINUTE = 30;
const PER_HOUR = 4;
const HEAD = { "Content-Type": "application/json" };

let chain: FakeChain;
let wallet: FakeWallet;
let server: Server;
let base: string;
let relay: HttpRelay;

beforeEach(async () => {
  chain = new FakeChain();
  wallet = new FakeWallet();
  chain.add({
    account: wallet.address,
    wallet: wallet.address,
    genesis: new Uint8Array(32).fill(9),
    nextSequence: 3n,
  });
  const now = () => chain.now;
  const admissions = new Admissions(chain, { chainId: 31337n, contract: CONTRACT, now, perHour: PER_HOUR });
  server = relayServer(admissions, { origins: [PAGE], now, callsPerMinute: PER_MINUTE });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  relay = new HttpRelay(base);
});

afterEach(() => {
  server.closeAllConnections();
  server.close();
});

const enc = (n: number) => new Uint8Array([2, 4, ...new Uint8Array(64).fill(n)]);

async function signed(change: Partial<Admission> = {}): Promise<SignedAdmission> {
  const [held] = await chain.accounts(wallet.address);
  const admission: Admission = {
    account: wallet.address,
    wallet: wallet.address,
    genesis: held!.genesis,
    key: { alg: "ed25519", bytes: new Uint8Array(32).fill(7) },
    encryptionKey: enc(8),
    sequence: held!.nextSequence,
    deadline: BigInt(chain.now + 600),
    chainId: 31337n,
    contract: CONTRACT,
    ...change,
  };
  wallet.chainId = `0x${admission.chainId.toString(16)}`;
  const params = [wallet.address, JSON.stringify(typedData(admission))];
  const signature = await wallet.request({ method: "eth_signTypedData_v4", params });
  return { admission, signature: signature as string };
}

const wire = (s: SignedAdmission) => ({ typed_data: typedData(s.admission), signature: s.signature });

async function post(body: unknown, headers: Record<string, string> = HEAD): Promise<[number, unknown]> {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  const res = await fetch(`${base}/v1/admissions`, { method: "POST", headers, body: text });
  const said = (await res.json()) as { error?: string };
  return [res.status, said.error];
}

describe("the relay", () => {
  it("lists a wallet's accounts as the page reads them", async () => {
    const genesis = new Uint8Array(32).fill(9);
    const own = { account: wallet.address, wallet: wallet.address, genesis, nextSequence: 3n };
    const other = { ...own, account: CONTRACT, nextSequence: 0n };
    chain.add(other);
    assert.deepEqual(await relay.accounts(wallet.address), [own, other]);
    assert.deepEqual(await relay.accounts(CONTRACT), []);
    assert.equal((await fetch(`${base}/v1/accounts`)).status, 400);
    assert.equal((await fetch(`${base}/v1/accounts?wallet=0x12`)).status, 400);
  });

  it("puts an admission on the chain once, however often it is sent", async () => {
    const s = await signed();
    await relay.submit(s);
    await relay.submit(s);
    // Long after its deadline too: the first answer may have been lost.
    chain.now += 10_000;
    await relay.submit(s);
    assert.equal(chain.admitted.length, 1);
    assert.equal(chain.sent, 1);
  });

  it("sends one transaction for the same admission twice at once", async () => {
    const s = await signed();
    let release = () => {};
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const sending = new Promise<void>((resolve) => {
      chain.whileSending = () => {
        resolve();
        return held;
      };
    });
    const first = relay.submit(s);
    await sending;
    const second = relay.submit(s);
    // The second is with the relay once a later call has been answered.
    await relay.accounts(wallet.address);
    release();
    await Promise.all([first, second]);
    assert.equal(chain.sent, 1);
  });

  it("says it does not know after a lost answer, and then that it was taken", async () => {
    const s = await signed();
    chain.loseNextAnswer = true;
    assert.deepEqual(await post(wire(s)), [503, "unavailable"]);
    await relay.submit(s);
    assert.equal(chain.sent, 1);
  });

  it("takes one that somebody else put on the chain meanwhile", async () => {
    const s = await signed();
    chain.whileSending = () => {
      chain.whileSending = () => {};
      chain.take(s);
    };
    await relay.submit(s);
    assert.equal(chain.admitted.length, 1);
  });

  it("pays for nothing the contract or the key log refuses", async () => {
    const good = await signed();
    const flipped = { ...good, signature: `${good.signature.slice(0, 20)}00${good.signature.slice(22)}` };
    const other = { admission: { ...good.admission, sequence: 9n }, signature: good.signature };
    const cases: [SignedAdmission, number, string][] = [
      [await signed({ chainId: 1n }), 400, "wrong_contract"],
      [await signed({ contract: wallet.address }), 400, "wrong_contract"],
      [flipped, 400, "bad_signature"],
      [other, 400, "bad_signature"],
      [highS(good), 400, "bad_signature"],
      [await signed({ encryptionKey: new Uint8Array([2, 4]) }), 400, "bad_encryption_key"],
      [await signed({ deadline: BigInt(chain.now - 1) }), 410, "expired"],
    ];
    for (const [s, status, error] of cases) assert.deepEqual(await post(wire(s)), [status, error]);
    assert.equal(chain.sent, 0);
  });

  it("passes on what only the contract can refuse", async () => {
    const s = await signed({ genesis: new Uint8Array(32).fill(1) });
    assert.deepEqual(await post(wire(s)), [409, "refused"]);
    assert.deepEqual(await post(wire(await signed({ sequence: 2n }))), [409, "refused"]);
    await assert.rejects(relay.submit(s), (e: RelayError) => e.problem === "refused");
  });

  it("takes a signature that ends in 0 or 1, and hands on 27 or 28", async () => {
    const s = await signed();
    const v = Number.parseInt(s.signature.slice(130), 16) - 27;
    const short = `${s.signature.slice(0, 130)}0${v}`;
    const admit = chain.admit.bind(chain);
    let given = "";
    chain.admit = (got) => {
      given = got.signature;
      return admit(got);
    };
    assert.deepEqual(await post({ ...wire(s), signature: short }), [200, undefined]);
    assert.equal(given, s.signature);
  });

  it("reads only the typed data the wallet was shown", async () => {
    const good = wire(await signed());
    const t = good.typed_data;
    const key = { ...t.message, key: `0x03${"07".repeat(32)}` };
    const long = { ...t.message, sequence: (1n << 64n).toString() };
    for (const bad of [
      "",
      "[]",
      "null",
      { ...good, signature: "0x12" },
      { ...good, signature: undefined },
      { ...good, typed_data: { ...t, extra: 1 } },
      { ...good, typed_data: { ...t, primaryType: "Permit" } },
      { ...good, typed_data: { ...t, types: { ...t.types, Admission: [] } } },
      { ...good, typed_data: { ...t, domain: { ...t.domain, version: "2" } } },
      { ...good, typed_data: { ...t, message: key } },
      { ...good, typed_data: { ...t, message: long } },
      { ...good, typed_data: { ...t, message: { ...t.message, sequence: 3 } } },
    ]) {
      assert.deepEqual(await post(bad), [400, "malformed"], JSON.stringify(bad));
    }
    assert.deepEqual(await post(good, { "Content-Type": "text/plain" }), [415, "not_json"]);
    assert.deepEqual(await post("x".repeat(9000)), [413, "too_large"]);
    assert.equal(chain.sent, 0);
  });

  it("answers only its own calls, and only its own pages in a browser", async () => {
    const ask = (path: string, method: string, origin: string) =>
      fetch(base + path, { method, headers: { Origin: origin } });
    const pre = await ask("/v1/admissions", "OPTIONS", PAGE);
    assert.equal(pre.status, 204);
    assert.equal(pre.headers.get("access-control-allow-origin"), PAGE);
    assert.equal(pre.headers.get("access-control-allow-headers"), "Content-Type");
    const foreign = await ask("/v1/admissions", "OPTIONS", "https://other.test");
    assert.equal(foreign.headers.get("access-control-allow-origin"), null);
    assert.equal((await ask("/v1/admissions", "GET", PAGE)).status, 405);
    assert.equal((await ask("/v1/accounts", "POST", PAGE)).status, 405);
    assert.equal((await ask("/", "GET", PAGE)).status, 404);
    assert.equal((await ask("//", "GET", PAGE)).status, 404);
  });

  it("is unavailable while the chain is, which refuses nothing", async () => {
    const s = await signed();
    chain.down = true;
    assert.deepEqual(await post(wire(s)), [503, "unavailable"]);
    await assert.rejects(relay.accounts(wallet.address), (e: RelayError) => e.problem === "unavailable");
    chain.down = false;
    await relay.submit(s);
  });

  it("limits what one client asks and what it pays for in all", async () => {
    for (let i = 0; i < PER_HOUR; i++) await relay.submit(await signed());
    const next = await signed();
    // Over the limit is not an answer about the admission.
    assert.deepEqual(await post(wire(next)), [429, "busy"]);
    await assert.rejects(relay.submit(next), (e: RelayError) => e.problem === "unavailable");
    assert.equal(chain.sent, PER_HOUR);

    const statuses = new Set<number>();
    for (let i = 0; i < PER_MINUTE; i++) {
      statuses.add((await fetch(`${base}/v1/accounts?wallet=${wallet.address}`)).status);
    }
    assert.deepEqual([...statuses], [200, 429]);
    chain.now += 3600;
    await relay.submit(await signed());
  });
});

/** The same signature in its second form. */
function highS(s: SignedAdmission): SignedAdmission {
  const n = secp256k1.Point.Fn.ORDER;
  const low = BigInt(`0x${s.signature.slice(66, 130)}`);
  const v = s.signature.slice(130) === "1b" ? "1c" : "1b";
  const high = (n - low).toString(16).padStart(64, "0");
  return { ...s, signature: s.signature.slice(0, 66) + high + v };
}
