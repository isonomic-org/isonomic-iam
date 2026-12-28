// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// A stand-in for isonomic-chain's admission relay over HTTP, answering as
// its docs/admission-relay.md says: the same paths, bodies, statuses and
// errors, with an account table in place of the contract.

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hexToBytes } from "@noble/hashes/utils.js";
import { type Address, isAddress, normalizeAddress } from "../../src/address.ts";
import { eip712Hash, recoverAddress } from "../../src/admission.ts";

/** One account as the contract holds it. */
export interface ChainAccount {
  account: Address;
  wallet: Address;
  /** 0x and 64 hex digits. */
  genesis: string;
  nextSequence: bigint;
}

/** The relay's own margin before a deadline, in seconds. */
const DEADLINE_MARGIN = 60n;

export class StandInRelay {
  readonly accounts: ChainAccount[] = [];
  /** Admissions on the chain, by account and number. */
  readonly taken = new Map<string, string>();
  /** Answers the next admission `503`, as when it has not landed yet. */
  busyNext = false;
  private readonly chainId: bigint;
  private readonly contract: Address;
  private readonly now: () => bigint;

  constructor(target: { chainId: bigint; contract: Address }, now: () => bigint) {
    this.chainId = target.chainId;
    this.contract = target.contract;
    this.now = now;
  }

  /** Answers a request as the relay would. */
  readonly fetch: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    if (method === "GET" && url.pathname === "/v1/accounts") return this.list(url);
    if (method === "POST" && url.pathname === "/v1/admissions") return this.admit(init);
    return answer(404, { error: "not_found" });
  };

  private list(url: URL): Response {
    const wallet = url.searchParams.get("wallet");
    if (!isAddress(wallet)) return answer(400, { error: "bad_wallet" });
    const own = this.accounts.filter((a) => a.wallet === normalizeAddress(wallet));
    const one = (a: ChainAccount) => ({
      account: a.account,
      wallet: a.wallet,
      genesis: a.genesis,
      next_sequence: a.nextSequence.toString(),
    });
    return answer(200, { accounts: own.map(one) });
  }

  private admit(init: RequestInit | undefined): Response {
    const type = new Headers(init?.headers).get("content-type");
    if (type !== "application/json") return answer(415, { error: "not_json" });
    let body: { typed_data: Typed; signature: string };
    try {
      body = JSON.parse(String(init?.body));
    } catch {
      return answer(400, { error: "malformed", detail: "not JSON" });
    }
    const { typed_data: t, signature } = body;
    const m = t?.message;
    if (!m || typeof signature !== "string") return answer(400, { error: "malformed", detail: "fields" });
    if (
      BigInt(t.domain.chainId) !== this.chainId ||
      normalizeAddress(t.domain.verifyingContract) !== this.contract
    )
      return answer(400, { error: "wrong_contract" });
    // In the relay's order: the deadline before the signature, both before
    // whether it was taken already.
    if (BigInt(m.deadline) < this.now() + DEADLINE_MARGIN) return answer(410, { error: "expired" });
    if (!this.ownKey(t, signature, m.wallet)) return answer(400, { error: "bad_signature" });
    const held = this.accounts.find((a) => a.account === normalizeAddress(m.account));
    const refused = (reason: string) => answer(409, { error: "refused", reason });
    if (!held || held.wallet !== normalizeAddress(m.wallet)) return refused("NotAccountWallet");
    if (held.genesis !== m.genesis.toLowerCase()) return refused("GenesisMismatch");
    const id = `${held.account}/${m.sequence}`;
    if (this.taken.get(id) === signature) return answer(200, { taken: true });
    if (BigInt(m.sequence) !== held.nextSequence) return refused("NotNext");
    if (this.busyNext) {
      this.busyNext = false;
      return answer(503, { error: "unavailable" });
    }
    this.taken.set(id, signature);
    held.nextSequence += 1n;
    return answer(200, { taken: true });
  }

  /** By the wallet's own key, in the one form the contract settles alone. */
  private ownKey(t: Typed, signature: string, wallet: string): boolean {
    try {
      const sig = hexToBytes(signature.slice(2));
      const s = secp256k1.Signature.fromBytes(sig.subarray(0, 64)).s;
      const low = s <= secp256k1.Point.CURVE().n / 2n;
      const v = sig[64] === 27 || sig[64] === 28;
      const hash = eip712Hash(t.types, t.primaryType, t.domain, t.message);
      return low && v && recoverAddress(hash, signature) === normalizeAddress(wallet);
    } catch {
      return false;
    }
  }
}

type Typed = {
  types: Record<string, { name: string; type: string }[]>;
  primaryType: string;
  domain: { chainId: string; verifyingContract: string } & Record<string, unknown>;
  message: Record<"account" | "wallet" | "genesis" | "sequence" | "deadline", string> &
    Record<string, string>;
};

function answer(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}
