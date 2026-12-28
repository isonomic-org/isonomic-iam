// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

import type { SignedAdmission } from "./admission.ts";

/** What the page handed the relay to admit the computer's key: the latest
 * admission, and whether the relay said it took it. From the first
 * hand-over on, the account is settled: the key may be in it already. */
export class Handed {
  private last: { signed: SignedAdmission; taken: boolean } | null = null;

  /** The latest admission handed over, if any. */
  get latest(): SignedAdmission | null {
    return this.last?.signed ?? null;
  }

  /** Whether the relay said it took the latest. */
  get taken(): boolean {
    return this.last?.taken ?? false;
  }

  /** `signed` is handed over: the latest again, or a new one. */
  hand(signed: SignedAdmission): void {
    this.last = { signed, taken: false };
  }

  /** The relay took the latest. */
  took(): void {
    if (this.last) this.last.taken = true;
  }

  /** The relay refused the latest; `before` was the latest before it was
   * handed, and `free` is whether the account, read again since, still
   * takes the refused one's number next. Then nothing handed over for it
   * is in. Otherwise `before`, if any, may be why, and is kept. */
  refused(before: SignedAdmission | null, free: boolean): void {
    if (free || !before) this.forget();
    else this.hand(before);
  }

  /** Nothing handed over is in. */
  forget(): void {
    this.last = null;
  }
}
