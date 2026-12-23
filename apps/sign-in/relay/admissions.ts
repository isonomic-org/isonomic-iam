// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// Takes a signed admission and puts it on the chain, once.
//
// The relay is not trusted with anything: it holds no key of an account, and
// the contract and the key log check the wallet's signature themselves. What
// it checks here only keeps it from paying for what one of the two refuses.

import { bytesToHex } from "@noble/hashes/utils.js";
import type { Address } from "../src/address.ts";
import { admissionHash, recoverSigner, type SignedAdmission } from "../src/admission.ts";
import { type AdmissionChain, type ChainAccount, ChainError } from "./chain.ts";
import { Limit } from "./limit.ts";
import { hasEncryptionKey, hasOneForm } from "./read.ts";

export type Outcome =
  | "taken" // it is on the chain, from now or from before
  | "wrong_contract" // for another chain or contract
  | "bad_signature" // not the wallet's, or not in its one form
  | "bad_encryption_key"
  | "expired"
  | "refused" // the contract does not take it
  | "busy" // the relay has paid for as many as it does in this hour
  | "unavailable"; // not known: the same one may be sent again

export interface AdmissionsConfig {
  chainId: bigint;
  contract: Address;
  /** Unix seconds. */
  now: () => number;
  /** Admissions the relay pays for in an hour, from everyone. */
  perHour: number;
}

export class Admissions {
  private readonly chain: AdmissionChain;
  private readonly config: AdmissionsConfig;
  /** What is on its way, so the same admission sent twice is paid for once. */
  private readonly sending = new Map<string, Promise<Outcome>>();
  private readonly paid: Limit;

  constructor(chain: AdmissionChain, config: AdmissionsConfig) {
    this.chain = chain;
    this.config = config;
    this.paid = new Limit(config.perHour, 3600, config.now);
  }

  accounts(wallet: Address): Promise<ChainAccount[]> {
    return this.chain.accounts(wallet);
  }

  async submit(signed: SignedAdmission): Promise<Outcome> {
    const a = signed.admission;
    if (a.chainId !== this.config.chainId || a.contract !== this.config.contract) return "wrong_contract";
    if (!hasOneForm(signed.signature) || recoverSigner(a, signed.signature) !== a.wallet) {
      return "bad_signature";
    }
    if (!hasEncryptionKey(a)) return "bad_encryption_key";
    const id = bytesToHex(admissionHash(a));
    const running = this.sending.get(id);
    if (running) return running;
    const outcome = this.send(signed).finally(() => this.sending.delete(id));
    this.sending.set(id, outcome);
    return outcome;
  }

  private async send(signed: SignedAdmission): Promise<Outcome> {
    const a = signed.admission;
    try {
      // First, and also after the deadline: an answer may have been lost.
      if (await this.chain.taken(a)) return "taken";
      if (a.deadline < BigInt(this.config.now())) return "expired";
      if (!this.paid.allow("all")) return "busy";
      try {
        await this.chain.admit(signed);
        return "taken";
      } catch (e) {
        // Anyone may put a signed admission on the chain, so one that is
        // refused may be there already.
        if (e instanceof ChainError && e.problem === "refused") {
          return (await this.chain.taken(a)) ? "taken" : "refused";
        }
        throw e;
      }
    } catch (e) {
      if (e instanceof ChainError) return e.problem;
      throw e;
    }
  }
}
