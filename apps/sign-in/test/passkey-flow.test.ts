// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The optional passkey: offered after a sign-in, skipped or added, and used
// to sign in the next time.

import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import { TEXT } from "../src/messages.ts";
import { FakeComputer } from "./fakes/computer.ts";
import { waitFor } from "./support.ts";
import {
  alert,
  click,
  field,
  open,
  RETURN,
  signInByEmail,
  signInByWallet,
  step,
  until,
  w,
  walletAccount,
} from "./world.ts";

beforeEach(() => {
  w.passkeyDomain = "test";
});

const has = (action: string) => w.root.querySelector(`[data-action="${action}"]`) !== null;

async function approvedByEmail(): Promise<void> {
  await open();
  await signInByEmail();
  click("approve");
  await until("passkey");
}

/** Another computer asks, and its link is opened. */
async function openAnother(): Promise<void> {
  w.computer = new FakeComputer(w.privy.base, "Laptop");
  await w.computer.begin();
  await open();
}

describe("the offer", () => {
  it("comes once the computer is signed in, and Skip goes on to the app", async () => {
    await approvedByEmail();
    assert.equal((await w.computer.poll()).status, 200, "signed in before any answer");
    assert.deepEqual(w.opened, []);
    click("skip-passkey");
    await until("go-back");
    assert.deepEqual(w.opened, [RETURN]);
    assert.equal(w.device.held.length, 0);
    assert.equal(w.privy.passkeys.size, 0);
  });

  it("is not made when no domain is set or the person has a passkey", async () => {
    w.passkeyDomain = undefined;
    await open();
    assert.ok(!has("passkey"));
    await signInByEmail();
    click("approve");
    await until("go-back");

    w.passkeyDomain = "test";
    await openAnother();
    await signInByEmail();
    click("approve");
    await until("passkey");
    click("add-passkey");
    await until("go-back");
    await openAnother();
    await signInByEmail();
    click("approve");
    await until("go-back");
  });

  it("is not made after Deny", async () => {
    await open();
    await signInByEmail();
    click("deny");
    await until("denied");
    assert.equal(w.device.held.length, 0);
  });

  it("says what a passkey cannot do for a wallet", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    await open();
    await signInByWallet();
    click("approve");
    await until("passkey");
    assert.ok(w.root.textContent.includes(TEXT.passkeyWalletBody));
  });
});

describe("adding one", () => {
  it("binds it to the configured root domain and hands over its public key", async () => {
    await approvedByEmail();
    click("add-passkey");
    await until("go-back");
    const made = w.device.made[0]!;
    assert.equal(made.rp.id, "test");
    assert.equal(made.authenticatorSelection?.residentKey, "required");
    assert.equal(made.authenticatorSelection?.userVerification, "required");
    const [kept] = [...w.privy.passkeys.values()];
    assert.equal(kept?.user, "did:privy:email:ada@example.com");
    assert.match(String(kept?.publicKey), /^[A-Za-z0-9_-]{100,}$/);
  });

  it("makes none for another domain than ours", async () => {
    w.privy.wrongDomain = true;
    await approvedByEmail();
    click("add-passkey");
    await waitFor(() => assert.equal(alert(), TEXT.passkeyNotAdded));
    assert.equal(w.device.held.length, 0);
    click("skip-passkey");
    await until("go-back");
  });

  it("can be tried again or skipped after the prompt was closed", async () => {
    await approvedByEmail();
    w.device.cancelNext = true;
    click("add-passkey");
    await waitFor(() => assert.equal(alert(), TEXT.passkeyNotAdded));
    assert.equal(step(), "passkey");
    click("add-passkey");
    await until("go-back");
    assert.equal(w.privy.passkeys.size, 1);
  });

  it("makes no second one when the answer was lost", async () => {
    await approvedByEmail();
    w.privy.loseNextLink = true;
    click("add-passkey");
    await waitFor(() => assert.equal(alert(), TEXT.passkeyNotAdded));
    // The same one is sent again and refused, its challenge being used. The
    // next try finds that the device holds it already.
    click("add-passkey");
    await waitFor(() => assert.equal(w.root.getAttribute("aria-busy"), null));
    assert.equal(step(), "passkey");
    click("add-passkey");
    await until("go-back");
    assert.equal(w.device.held.length, 1);
    assert.equal(w.privy.passkeys.size, 1);
  });
});

describe("signing in with one", () => {
  it("signs in to an email account and still asks before approving", async () => {
    await approvedByEmail();
    click("add-passkey");
    await until("go-back");

    await openAnother();
    click("passkey");
    await until("confirm");
    assert.equal(field("email"), "ada@example.com");
    assert.equal((await w.computer.poll()).json.error, "authorization_pending");
    click("approve");
    await until("go-back");
    assert.equal((await w.computer.poll()).status, 200);
  });

  it("does not let a computer into a wallet account", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    await open();
    await signInByWallet();
    click("approve");
    await until("passkey");
    click("add-passkey");
    await until("go-back");

    await openAnother();
    click("passkey");
    await until("wallet-problem");
    assert.equal(alert(), TEXT.passkeyNeedsWallet);
    assert.ok(!has("approve"));
    assert.equal(w.privy.verifyCalls.length, 1);
  });

  for (const own of [true, false]) {
    it(`${own ? "refuses" : "allows"} an email person with ${own ? "their own" : "a Privy"} wallet`, async () => {
      const wallet = own ? { connector_type: "injected" } : { connector_type: "embedded" };
      w.privy.linked.set("did:privy:email:ada@example.com", [{ type: "wallet", ...wallet }]);
      await approvedByEmail();
      click("add-passkey");
      await until("go-back");
      await openAnother();
      click("passkey");
      await until(own ? "wallet-problem" : "confirm");
      assert.equal(has("approve"), !own);
    });
  }

  it("uses our domain when the service leaves it out", async () => {
    w.privy.noDomain = true;
    await approvedByEmail();
    click("add-passkey");
    await until("go-back");
    assert.equal(w.device.made[0]!.rp.id, "test");
    await openAnother();
    click("passkey");
    await until("confirm");
  });

  it("makes no account for a passkey Privy does not know", async () => {
    await approvedByEmail();
    click("add-passkey");
    await until("go-back");
    w.privy.passkeys.clear();
    await openAnother();
    click("passkey");
    await waitFor(() => assert.equal(alert(), TEXT.passkeyRefused));
    assert.equal(step(), "choose");
  });

  it("goes back to the choices when the person has none or closes the prompt", async () => {
    await open();
    click("passkey");
    await waitFor(() => assert.equal(alert(), TEXT.passkeyCancelled));
    assert.ok(has("email") && has("wallet"));
  });
});
