// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

import type { SignedAdmission } from "./admission.ts";
import { DEADLINE_MARGIN_SECONDS } from "./relay.ts";

/** What the page handed the relay to admit the computer's key: the latest
 * admission, whether the relay said it took it, and until when one it
 * replaced for the same number may still land: its deadline, with the
 * margin the page allows for clocks that differ. From the first hand-over
 * on, the account is settled: the key may be in it already. */
export class Handed {
  private last: { signed: SignedAdmission; taken: boolean } | null = null;
  private replacedUntil: bigint | null = null;

  /** The latest admission handed over, if any. */
  get latest(): SignedAdmission | null {
    return this.last?.signed ?? null;
  }

  /** Whether the relay said it took the latest. */
  get taken(): boolean {
    return this.last?.taken ?? false;
  }

  /** `signed` is handed over, the latest again or, where `replacing`, a new
   * one for the latest's number, which may land until its deadline. */
  hand(signed: SignedAdmission, replacing: boolean): void {
    if (replacing && this.last) this.replacedUntil = this.last.signed.admission.deadline;
    this.last = { signed, taken: false };
  }

  /** The relay took the latest. */
  took(): void {
    if (this.last) this.last.taken = true;
  }

  /** The relay refused the latest, at `now` (Unix seconds); `before` was the
   * latest before it was handed. Only the refused one is known not to be in:
   * the account is free only where nothing else handed over may land. */
  refused(before: SignedAdmission | null, now: number): void {
    const margin = BigInt(DEADLINE_MARGIN_SECONDS);
    if (this.replacedUntil !== null && this.replacedUntil + margin < BigInt(now)) this.replacedUntil = null;
    const again = before !== null && this.last?.signed === before;
    if (again && this.replacedUntil === null) this.forget();
    else this.last = before && { signed: before, taken: false };
  }

  /** Nothing handed over is in. */
  forget(): void {
    this.last = null;
    this.replacedUntil = null;
  }
}
