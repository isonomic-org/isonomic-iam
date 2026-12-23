// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

import type { Address } from "../../src/address.ts";
import { recoverSigner, type SignedAdmission } from "../../src/admission.ts";
import { type AccountChoice, type Relay, RelayError } from "../../src/relay.ts";

/** Keeps what it is handed and refuses an admission its wallet did not sign. */
export class FakeRelay implements Relay {
  readonly submitted: SignedAdmission[] = [];
  readonly byWallet = new Map<Address, AccountChoice[]>();
  /** Cannot be reached the next time it is asked for accounts. */
  failNextAccounts = false;
  /** Takes the next admission, but its answer never arrives. */
  loseNextAnswer = false;

  async accounts(wallet: Address): Promise<AccountChoice[]> {
    if (this.failNextAccounts) {
      this.failNextAccounts = false;
      throw new RelayError("unavailable");
    }
    return this.byWallet.get(wallet) ?? [];
  }

  async submit(signed: SignedAdmission): Promise<void> {
    if (recoverSigner(signed.admission, signed.signature) !== signed.admission.wallet) {
      throw new RelayError("refused");
    }
    if (!this.submitted.some((s) => s.signature === signed.signature)) this.submitted.push(signed);
    if (this.loseNextAnswer) {
      this.loseNextAnswer = false;
      throw new RelayError("unavailable");
    }
  }
}
