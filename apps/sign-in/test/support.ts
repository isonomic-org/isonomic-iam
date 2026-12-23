// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// A document for the page to render into, and a way to wait for it.

import { Window } from "happy-dom";

const window = new Window({ url: "https://sign-in.test/" });
Object.assign(globalThis, { document: window.document });

/** Retries `check` until it stops throwing, or rethrows after `timeout` ms. */
export async function waitFor(check: () => void, { timeout = 3000, interval = 5 } = {}): Promise<void> {
  const end = Date.now() + timeout;
  for (;;) {
    try {
      check();
      return;
    } catch (e) {
      if (Date.now() > end) throw e;
      await new Promise((r) => setTimeout(r, interval));
    }
  }
}
