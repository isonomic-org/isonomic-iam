// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// What the relay needs of the account contract. The real part, which reads
// and writes the chain, waits for the contract's ABI; the tests have a chain
// in memory (`test/fakes/chain.ts`) with the rules agreed so far.

import type { Address } from "../src/address.ts";
import type { Admission, SignedAdmission } from "../src/admission.ts";

/** One account on the chain that a wallet may add computers to. */
export interface ChainAccount {
  account: Address;
  wallet: Address;
  /** The digest of the first entry of its key log, as the contract holds it. */
  genesis: Uint8Array;
  /** A number the contract takes next. */
  nextSequence: bigint;
}

export type ChainProblem =
  | "refused" // the contract does not take this admission
  | "unavailable"; // no answer, or the outcome is not known

export class ChainError extends Error {
  readonly problem: ChainProblem;
  constructor(problem: ChainProblem) {
    super(problem);
    this.problem = problem;
  }
}

/** The contract, behind the few calls the relay makes. Every call throws a
 * `ChainError` and nothing else. */
export interface AdmissionChain {
  /** The accounts `wallet` may add computers to. A wallet may have several. */
  accounts(wallet: Address): Promise<ChainAccount[]>;
  /** Whether the contract has taken this very admission. */
  taken(admission: Admission): Promise<boolean>;
  /** Puts the admission on the chain, and resolves once it is there.
   * `refused` is only for an admission that cannot be taken as it is: what
   * was sent and got lost, or may still arrive, is `unavailable`. */
  admit(signed: SignedAdmission): Promise<void>;
}
