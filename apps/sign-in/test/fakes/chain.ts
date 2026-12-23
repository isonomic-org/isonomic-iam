// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The account contract in memory, with the rules agreed so far: the wallet
// signs, a number is used once, and an account keeps its first identity.

import { type AdmissionChain, type ChainAccount, ChainError } from "../../relay/chain.ts";
import type { Address } from "../../src/address.ts";
import { type Admission, admissionHash, recoverSigner, type SignedAdmission } from "../../src/admission.ts";
import { toHex } from "../../src/request.ts";

export class FakeChain implements AdmissionChain {
  readonly held = new Map<Address, ChainAccount>();
  /** The hash of every admission taken, in order. */
  readonly admitted: string[] = [];
  /** Transactions sent, taken or not. */
  sent = 0;
  now = 1_800_000_000;
  /** No call gets through. */
  down = false;
  /** Takes the next admission, but the answer never arrives. */
  loseNextAnswer = false;
  /** Runs while a transaction is on its way. */
  whileSending: () => void | Promise<void> = () => {};

  add(account: ChainAccount): void {
    this.held.set(account.account, account);
  }

  async accounts(wallet: Address): Promise<ChainAccount[]> {
    this.up();
    return [...this.held.values()].filter((a) => a.wallet === wallet);
  }

  async taken(admission: Admission): Promise<boolean> {
    this.up();
    return this.admitted.includes(toHex(admissionHash(admission)));
  }

  async admit(signed: SignedAdmission): Promise<void> {
    this.up();
    this.sent += 1;
    await this.whileSending();
    this.take(signed);
    if (this.loseNextAnswer) {
      this.loseNextAnswer = false;
      throw new ChainError("unavailable");
    }
  }

  /** The contract's own checks. Anyone may call it. */
  take({ admission: a, signature }: SignedAdmission): void {
    const held = this.held.get(a.account);
    const fits =
      held !== undefined &&
      held.wallet === a.wallet &&
      toHex(held.genesis) === toHex(a.genesis) &&
      held.nextSequence === a.sequence &&
      a.deadline >= BigInt(this.now) &&
      recoverSigner(a, signature) === a.wallet;
    if (!fits) throw new ChainError("refused");
    held.nextSequence += 1n;
    this.admitted.push(toHex(admissionHash(a)));
  }

  private up(): void {
    if (this.down) throw new ChainError("unavailable");
  }
}
