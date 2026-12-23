// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// Where a signed admission goes. The relay that puts it on the chain is
// separate work; this page needs only the two calls below. The HTTP paths
// are provisional and change with the relay.

import { type Address, isAddress, normalizeAddress } from "./address.ts";
import { type SignedAdmission, typedData } from "./admission.ts";

/** One account a wallet can admit a key to. A wallet may hold several, and
 * an account is never assumed to be the wallet's address or to have one
 * workspace: the page lists what the relay returns. */
export interface AccountChoice {
  account: Address;
  wallet: Address;
  /** The account's next admission number. */
  nextSequence: bigint;
  /** A name to show, if the relay has one. */
  label?: string;
}

export type RelayProblem = "refused" | "unavailable";

export class RelayError extends Error {
  readonly problem: RelayProblem;
  constructor(problem: RelayProblem) {
    super(problem);
    this.problem = problem;
  }
}

export interface Relay {
  /** The accounts `wallet` can sign admissions for. */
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
    return body.accounts.map((a: Record<string, unknown>) => {
      if (!isAddress(a.account) || !isAddress(a.wallet) || typeof a.next_sequence !== "string") {
        throw new RelayError("unavailable");
      }
      const choice: AccountChoice = {
        account: normalizeAddress(a.account),
        wallet: normalizeAddress(a.wallet),
        nextSequence: BigInt(a.next_sequence),
      };
      if (typeof a.label === "string") choice.label = a.label;
      return choice;
    });
  }

  async submit(signed: SignedAdmission): Promise<void> {
    await this.send("/v1/admissions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ typed_data: typedData(signed.admission), signature: signed.signature }),
    });
  }

  private async send(path: string, init: RequestInit): Promise<Response> {
    let res: Response;
    try {
      res = await this.fetcher(this.base + path, { ...init, credentials: "omit" });
    } catch {
      throw new RelayError("unavailable");
    }
    // A timeout or a rate limit is not an answer about the admission.
    const refused = res.status >= 400 && res.status < 500 && res.status !== 408 && res.status !== 429;
    if (refused) throw new RelayError("refused");
    if (!res.ok) throw new RelayError("unavailable");
    return res;
  }
}
