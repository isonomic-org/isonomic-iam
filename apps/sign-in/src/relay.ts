// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// Where a signed admission goes: the admission relay of isonomic-chain
// (its docs/admission-relay.md), which puts it on the chain and pays the
// fee. This page needs two of its calls.

import { hexToBytes } from "@noble/hashes/utils.js";
import { type Address, isAddress, normalizeAddress } from "./address.ts";
import { type Admission, type SignedAdmission, typedData } from "./admission.ts";

/** One account a wallet can admit a key to. A wallet may hold several, and
 * an account is never assumed to be the wallet's address or to have one
 * workspace: the page lists what the relay returns. */
export interface AccountChoice {
  account: Address;
  wallet: Address;
  /** The hash of its first record, 32 bytes. */
  genesis: Uint8Array;
  /** The account's next admission number. */
  nextSequence: bigint;
  /** A name to show, if the relay has one. */
  label?: string;
}

/** `expired`: the relay takes no admission this close to its deadline, and
 * says nothing then of whether it took it before. */
export type RelayProblem = "refused" | "expired" | "unavailable";

/** How long before its deadline an admission is still handed over: the
 * relay's own 60 seconds, and time for the call. */
export const DEADLINE_MARGIN_SECONDS = 90;

export class RelayError extends Error {
  readonly problem: RelayProblem;
  constructor(problem: RelayProblem) {
    super(problem);
    this.problem = problem;
  }
}

export interface Relay {
  /** The accounts `wallet` can sign admissions for: those opened already. */
  accounts(wallet: Address): Promise<AccountChoice[]>;
  /** Hands over a signed admission. Resolves once the relay has taken it.
   * Handing over the same one again must resolve too: when an answer is
   * lost, the page sends it a second time. `refused` means it was not
   * taken. */
  submit(signed: SignedAdmission): Promise<void>;
}

export class HttpRelay implements Relay {
  private readonly base: string;
  private readonly fetcher: typeof fetch;
  constructor(base: string, fetcher: typeof fetch = (...a) => fetch(...a)) {
    this.base = base;
    this.fetcher = fetcher;
  }

  async accounts(wallet: Address): Promise<AccountChoice[]> {
    const res = await this.send(`/v1/accounts?wallet=${wallet}`, { method: "GET" });
    const body = (await res.json().catch(() => null)) as { accounts?: unknown } | null;
    if (!Array.isArray(body?.accounts)) throw new RelayError("unavailable");
    // One that is not opened yet has no genesis to read, and the page takes
    // none of those.
    const opened = body.accounts.filter((a: Record<string, unknown> | null) => a?.next_sequence !== "0");
    return opened.map((a: Record<string, unknown>) => {
      const { genesis, next_sequence: next } = a;
      if (!isAddress(a.account) || !isAddress(a.wallet)) throw new RelayError("unavailable");
      if (typeof genesis !== "string" || !/^0x[0-9a-f]{64}$/.test(genesis))
        throw new RelayError("unavailable");
      if (typeof next !== "string" || !/^\d{1,20}$/.test(next)) throw new RelayError("unavailable");
      const choice: AccountChoice = {
        account: normalizeAddress(a.account),
        wallet: normalizeAddress(a.wallet),
        genesis: hexToBytes(genesis.slice(2)),
        nextSequence: BigInt(next),
      };
      if (typeof a.label === "string") choice.label = a.label;
      return choice;
    });
  }

  async submit(signed: SignedAdmission): Promise<void> {
    const res = await this.send("/v1/admissions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ typed_data: typedData(signed.admission), signature: signed.signature }),
    });
    // Only `taken` says it is on the chain; any other answer says nothing.
    const body = (await res.json().catch(() => null)) as { taken?: unknown } | null;
    if (body?.taken !== true) throw new RelayError("unavailable");
  }

  private async send(path: string, init: RequestInit): Promise<Response> {
    let res: Response;
    try {
      res = await this.fetcher(this.base + path, { ...init, credentials: "omit" });
    } catch {
      throw new RelayError("unavailable");
    }
    // A timeout or a rate limit is not an answer about the admission.
    if (res.status === 410) throw new RelayError("expired");
    const refused = res.status >= 400 && res.status < 500 && res.status !== 408 && res.status !== 429;
    if (refused) throw new RelayError("refused");
    if (!res.ok) throw new RelayError("unavailable");
    return res;
  }
}

/** Whether `choices` show `a`'s account still taking `a`'s number next, so
 * nothing, it or another, has used it. Not where the account is not listed. */
export function numberFree(choices: AccountChoice[], a: Admission): boolean {
  return choices.find((c) => c.account === a.account)?.nextSequence === a.sequence;
}
