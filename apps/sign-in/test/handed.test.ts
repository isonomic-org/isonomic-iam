// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { SignedAdmission } from "../src/admission.ts";
import { Handed } from "../src/handed.ts";

const signed = (deadline: number) =>
  ({ admission: { deadline: BigInt(deadline) } }) as unknown as SignedAdmission;

describe("what the page handed over", () => {
  it("is free again when the account still takes the refused one's number", () => {
    const h = new Handed();
    const first = signed(100);
    h.hand(first);
    h.hand(signed(700));
    h.refused(first, true);
    assert.equal(h.latest, null);
  });

  it("keeps the one before a refused one while the number is used", () => {
    const h = new Handed();
    const first = signed(100);
    h.hand(first);
    h.hand(signed(700));
    h.refused(first, false);
    assert.equal(h.latest, first);
    // A first admission refused is not in, whatever the account says.
    const fresh = new Handed();
    fresh.hand(first);
    fresh.refused(null, false);
    assert.equal(fresh.latest, null);
  });

  it("tells whether the relay took the latest", () => {
    const h = new Handed();
    assert.equal(h.taken, false);
    h.hand(signed(100));
    h.took();
    assert.equal(h.taken, true);
    h.forget();
    assert.equal(h.latest, null);
  });
});
