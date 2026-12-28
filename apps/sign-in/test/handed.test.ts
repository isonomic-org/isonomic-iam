// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { SignedAdmission } from "../src/admission.ts";
import { Handed } from "../src/handed.ts";
import { DEADLINE_MARGIN_SECONDS } from "../src/relay.ts";

/** Only the deadline matters here. */
const signed = (deadline: number) =>
  ({ admission: { deadline: BigInt(deadline) } }) as unknown as SignedAdmission;

describe("what the page handed over", () => {
  it("is free again when the one it handed again is refused", () => {
    const h = new Handed();
    const first = signed(100);
    h.hand(first, false);
    h.hand(first, false);
    h.refused(first, 50);
    assert.equal(h.latest, null);
  });

  it("keeps a replaced admission until its deadline", () => {
    const h = new Handed();
    const first = signed(100);
    const second = signed(700);
    h.hand(first, false);
    h.hand(second, true);
    // The replacement refused: the first may be why.
    h.refused(first, 90);
    assert.equal(h.latest, first);
    // The replacement handed again and refused while the first may land.
    h.hand(second, false);
    h.refused(second, 99);
    assert.equal(h.latest, second);
    // Still within the margin for clocks that differ, it may.
    h.refused(second, 100 + DEADLINE_MARGIN_SECONDS);
    assert.equal(h.latest, second);
    // Past it, nothing else may land.
    h.refused(second, 101 + DEADLINE_MARGIN_SECONDS);
    assert.equal(h.latest, null);
  });

  it("tells whether the relay took the latest", () => {
    const h = new Handed();
    assert.equal(h.taken, false);
    h.hand(signed(100), false);
    h.took();
    assert.equal(h.taken, true);
    h.forget();
    assert.equal(h.latest, null);
  });
});
