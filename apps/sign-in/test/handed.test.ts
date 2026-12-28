// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { SignedAdmission } from "../src/admission.ts";
import { Handed } from "../src/handed.ts";

const signed = (deadline: number) =>
  ({ admission: { deadline: BigInt(deadline) } }) as unknown as SignedAdmission;

describe("what the page handed over", () => {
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
