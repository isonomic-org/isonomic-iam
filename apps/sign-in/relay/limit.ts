// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

/** Counts calls by key in fixed windows. Every admission costs the relay a
 * transaction, and a wallet costs nothing to make, so calls are limited by
 * who sends them and in all. */
export class Limit {
  private readonly max: number;
  private readonly seconds: number;
  private readonly now: () => number;
  private window = -1;
  private readonly counts = new Map<string, number>();

  constructor(max: number, seconds: number, now: () => number) {
    this.max = max;
    this.seconds = seconds;
    this.now = now;
  }

  /** Counts one call by `key`, and says whether it is within the limit. */
  allow(key: string): boolean {
    const window = Math.floor(this.now() / this.seconds);
    if (window !== this.window) {
      this.window = window;
      this.counts.clear();
    }
    const n = (this.counts.get(key) ?? 0) + 1;
    if (n > this.max) return false;
    this.counts.set(key, n);
    return true;
  }
}
