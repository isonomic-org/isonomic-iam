// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

import type { Address } from "../../src/address.ts";
import { recoverSigner, type SignedAdmission } from "../../src/admission.ts";
import { type AccountChoice, type Relay, RelayError, type RelayProblem } from "../../src/relay.ts";
import { toHex } from "../../src/request.ts";

/** Keeps what it is handed and refuses an admission its wallet did not sign. */
export class FakeRelay implements Relay {
  readonly submitted: SignedAdmission[] = [];
  readonly byWallet = new Map<Address, AccountChoice[]>();
  /** Cannot be reached the next time it is asked for accounts. */
  failNextAccounts = false;
  /** Takes the next admission, but its answer never arrives. */
  loseNextAnswer = false;
  /** Takes nothing the next time it is handed one, and answers this. */
  failNextSubmit: RelayProblem | null = null;
  /** Runs once, as the next admission is handed over, before the answer. */
  onNextSubmit: (() => void) | null = null;

  async accounts(wallet: Address): Promise<AccountChoice[]> {
    if (this.failNextAccounts) {
      this.failNextAccounts = false;
      throw new RelayError("unavailable");
    }
    return this.byWallet.get(wallet) ?? [];
  }

  async submit(signed: SignedAdmission): Promise<void> {
    const before = this.onNextSubmit;
    this.onNextSubmit = null;
    before?.();
    const failed = this.failNextSubmit;
    this.failNextSubmit = null;
    if (failed) throw new RelayError(failed);
    if (recoverSigner(signed.admission, signed.signature) !== signed.admission.wallet) {
      throw new RelayError("refused");
    }
    // As the chain does: the account's identity and next number or nothing.
    const a = signed.admission;
    const held = this.byWallet.get(a.wallet)?.find((c) => c.account === a.account);
    const known = this.submitted.some((s) => s.signature === signed.signature);
    if (!known && held && toHex(held.genesis) !== toHex(a.genesis)) throw new RelayError("refused");
    if (!known && held?.nextSequence !== a.sequence) throw new RelayError("refused");
    if (!known) {
      this.submitted.push(signed);
      // As the chain does: the account's next number moves on.
      if (held) held.nextSequence += 1n;
    }
    if (this.loseNextAnswer) {
      this.loseNextAnswer = false;
      throw new RelayError("unavailable");
    }
  }
}
