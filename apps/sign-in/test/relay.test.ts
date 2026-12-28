// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The page's relay client against a stand-in that answers as isonomic-chain's
// admission relay does, and the test chain's settings.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { normalizeAddress } from "../src/address.ts";
import { type Admission, contractForm, typedData } from "../src/admission.ts";
import { ConfigError } from "../src/config.ts";
import { HttpRelay, type RelayError } from "../src/relay.ts";
import { hostsFrom, targetConfig } from "../targets.ts";
import { StandInRelay } from "./fakes/relay-server.ts";
import { FakeWallet } from "./fakes/wallet.ts";

const NOW = 1_800_000_000n;
const contract = normalizeAddress("0x4ccba62ce239c3442d11103687385849fc20677c");
const account = normalizeAddress("0x3333333333333333333333333333333333333333");
const genesis = `0x${"0a".repeat(32)}`;

function setup() {
  const relay = new StandInRelay({ chainId: 901n, contract }, () => NOW);
  const wallet = new FakeWallet();
  wallet.chainId = "0x385";
  relay.accounts.push({ account, wallet: wallet.address, genesis, nextSequence: 2n });
  const client = new HttpRelay("https://relay.test", relay.fetch);
  const admission = (change: Partial<Admission> = {}): Admission => ({
    account,
    wallet: wallet.address,
    genesis: new Uint8Array(32).fill(10),
    key: { alg: "ed25519", bytes: new Uint8Array(32).fill(5) },
    encryptionKey: new Uint8Array([2, ...new Uint8Array(64).fill(6)]),
    sequence: 2n,
    deadline: NOW + 600n,
    chainId: 901n,
    contract,
    ...change,
  });
  const sign = async (a: Admission) => {
    const raw = await wallet.request({
      method: "eth_signTypedData_v4",
      params: [wallet.address, JSON.stringify(typedData(a))],
    });
    return { admission: a, signature: contractForm(String(raw)) };
  };
  return { relay, wallet, client, admission, sign };
}

const problem = (p: Promise<unknown>) =>
  p.then(
    () => "taken",
    (e: RelayError) => e.problem,
  );

describe("the relay client against the relay's own answers", () => {
  it("says an admission too near its deadline expired, not refused", async () => {
    const { client, admission, sign } = setup();
    const signed = await sign(admission());
    await client.submit(signed);
    const late = new HttpRelay(
      "https://relay.test",
      async () => new Response('{"error":"expired"}', { status: 410 }),
    );
    assert.equal(await problem(late.submit(signed)), "expired");
  });

  it("lists the wallet's accounts and hands over an admission once", async () => {
    const { relay, wallet, client, admission, sign } = setup();
    const [choice] = await client.accounts(wallet.address);
    assert.equal(choice?.account, account);
    assert.equal(choice?.nextSequence, 2n);
    const signed = await sign(admission());
    await client.submit(signed);
    // Handed over again, as after a lost answer: taken, and counted once.
    await client.submit(signed);
    assert.equal(relay.taken.size, 1);
    assert.equal((await client.accounts(wallet.address))[0]?.nextSequence, 3n);
  });

  it("is refused what the contract refuses", async () => {
    const { client, admission, sign } = setup();
    const refusals = [
      admission({ sequence: 3n }),
      admission({ genesis: new Uint8Array(32).fill(11) }),
      admission({ chainId: 902n }),
    ];
    for (const a of refusals) {
      const signed =
        a.chainId === 901n ? await sign(a) : { admission: a, signature: (await sign(admission())).signature };
      assert.equal(await problem(client.submit(signed)), "refused");
    }
  });

  it("is refused a signature not in the contract's own form", async () => {
    const { client, admission, sign } = setup();
    const signed = await sign(admission());
    const v = signed.signature.slice(-2) === "1b" ? "00" : "01";
    assert.equal(
      await problem(client.submit({ ...signed, signature: signed.signature.slice(0, -2) + v })),
      "refused",
    );
  });

  it("takes a busy or unanswered relay as no answer, to try again", async () => {
    const { relay, client, admission, sign } = setup();
    const signed = await sign(admission());
    relay.busyNext = true;
    assert.equal(await problem(client.submit(signed)), "unavailable");
    await client.submit(signed);
    const silent = new HttpRelay("https://relay.test", async () => new Response("{}", { status: 200 }));
    assert.equal(await problem(silent.submit(signed)), "unavailable");
  });
});

describe("the test chain's settings", () => {
  const base = JSON.parse(readFileSync(new URL("../public/config.json", import.meta.url), "utf8"));

  const hosts = { domain: "sign-in.example", relayUrl: "https://relay.example/" };

  it("name the hosted test chain, with its hosts given at build time", () => {
    const config = targetConfig(base, "test-chain", hosts);
    assert.equal(config.chainId, 901);
    assert.equal(config.admissionContract, contract);
    assert.equal(config.relayUrl, "https://relay.example");
    assert.equal(config.domain, "sign-in.example");
    assert.equal(config.passkeyDomain, undefined);
    const passkeys = targetConfig(base, "test-chain", { ...hosts, passkeyDomain: "example" });
    assert.equal(passkeys.passkeyDomain, "example");
    const port = targetConfig(base, "test-chain", { ...hosts, relayUrl: "https://relay.example:8443" });
    assert.equal(port.relayUrl, "https://relay.example:8443");
    const served = targetConfig(base, "test-chain", { ...hosts, domain: "sign-in.example:8443" });
    assert.equal(served.domain, "sign-in.example:8443");
  });

  it("need the page's own host and the relay's address", () => {
    for (const bad of [
      { ...hosts, relayUrl: undefined },
      { ...hosts, relayUrl: "ftp://relay" },
      { ...hosts, domain: undefined },
      { ...hosts, domain: "localhost" },
      { ...hosts, domain: "LOCALHOST:8080" },
      { ...hosts, domain: "app.localhost" },
      { ...hosts, domain: "127.0.0.2" },
      { ...hosts, domain: "[::1]" },
      { ...hosts, domain: "0.0.0.0" },
      { ...hosts, domain: "a.example/path" },
      { ...hosts, relayUrl: "http://relay.example" },
      { ...hosts, relayUrl: "https://127.0.0.1:8545" },
      { ...hosts, relayUrl: "https://localhost" },
      { ...hosts, relayUrl: "https://[::1]:8443" },
      { ...hosts, relayUrl: "https://localhost./" },
      { ...hosts, relayUrl: "https://[::ffff:7f00:1]:8545" },
      { ...hosts, domain: "app.localhost." },
    ]) {
      assert.throws(() => targetConfig(base, "test-chain", bad), ConfigError);
    }
    assert.throws(() => targetConfig(base, "../public/config", hosts), ConfigError);
  });

  it("are read from the build's environment", () => {
    const env = { SIGN_IN_DOMAIN: "a.example", SIGN_IN_RELAY_URL: "https://r.example" };
    assert.deepEqual(hostsFrom(env), {
      domain: "a.example",
      relayUrl: "https://r.example",
      passkeyDomain: undefined,
    });
  });
});
