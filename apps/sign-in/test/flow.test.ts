// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// Both sign-ins end to end: a computer asks a fake Privy over HTTP for a
// device code, the page is opened with its link, a person signs in and
// clicks, and the computer's polling shows what happened.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { TEXT } from "../src/messages.ts";
import { FakeComputer } from "./fakes/computer.ts";
import { waitFor } from "./support.ts";
import {
  alert,
  click,
  field,
  fill,
  open,
  PAGE,
  RETURN,
  signInByEmail,
  signInByWallet,
  step,
  until,
  w,
  walletAccount,
} from "./world.ts";

describe("the page shows what is asking", () => {
  it("shows the computer, its code and its key before anyone signs in", async () => {
    await open();
    assert.equal(step(), "choose");
    assert.equal(field("computer"), "Studio Mac");
    assert.equal(field("user-code"), w.computer.userCode);
    assert.match(String(field("key")), /^([0-9a-f]{4} ){4}[0-9a-f]{4}$/);
    assert.ok(w.root.textContent.includes(TEXT.testConfig));
    assert.equal(w.privy.verifyCalls.length, 0);
  });
});

describe("email sign-in", () => {
  it("signs in, approves only on the click, and returns to the app", async () => {
    await open();
    await signInByEmail();
    assert.equal(field("email"), "ada@example.com");
    assert.equal(w.privy.verifyCalls.length, 0);
    assert.equal((await w.computer.poll()).json.error, "authorization_pending");

    click("approve");
    await until("go-back");
    assert.deepEqual(w.privy.verifyCalls, [
      { userCode: w.computer.userCode, action: "approve", user: "did:privy:email:ada@example.com" },
    ]);
    const token = await w.computer.poll();
    assert.equal(token.status, 200);
    assert.equal(token.json.access_token, "agent-did:privy:email:ada@example.com");
    assert.deepEqual(w.opened, [RETURN]);
    assert.equal(w.root.querySelector("a")?.getAttribute("href"), RETURN);
    assert.equal(w.relay.submitted.length, 0);
  });

  it("stays on the done screen when the app's link opens", async () => {
    w.visible = false;
    await open();
    await signInByEmail();
    click("approve");
    await waitFor(() => assert.equal(w.opened.length, 1));
    assert.equal(step(), "done");
  });

  it("asks again after a wrong email code", async () => {
    await open();
    click("email");
    await until("email");
    fill("email", "ada@example.com");
    await until("email-code");
    fill("code", "000000");
    await waitFor(() => assert.equal(alert(), TEXT.emailCodeWrong));
    assert.equal(step(), "email-code");
  });
});

describe("deny", () => {
  it("denies on the click and the computer is told", async () => {
    await open();
    await signInByEmail();
    click("deny");
    await until("denied");
    assert.deepEqual(
      w.privy.verifyCalls.map((c) => c.action),
      ["deny"],
    );
    assert.equal((await w.computer.poll()).json.error, "access_denied");
    assert.equal(w.opened.length, 0);
  });

  it("says the computer may be signed in when the approval's answer was lost", async () => {
    await open();
    await signInByEmail();
    w.privy.loseNextVerify = true;
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.unavailable));
    click("deny");
    await until("problem");
    assert.equal(alert(), TEXT.maybeSignedIn);
    assert.equal((await w.computer.poll()).status, 200);
  });

  for (const end of ["the request runs out", "the session ends"]) {
    it(`says the same when ${end} after that`, async () => {
      await open();
      await signInByEmail();
      w.privy.loseNextVerify = true;
      click("approve");
      await waitFor(() => assert.equal(alert(), TEXT.unavailable));
      if (end === "the request runs out") w.clock.now += 3600;
      else w.privy.endSessions();
      click("approve");
      await until("problem");
      assert.equal(alert(), TEXT.maybeSignedIn);
    });
  }

  it("asks the wallet for nothing when denying", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    await open();
    await signInByWallet();
    click("deny");
    await until("denied");
    assert.ok(!w.wallet.calls.includes("eth_signTypedData_v4"));
    assert.equal(w.relay.submitted.length, 0);
  });
});

describe("expired, wrong and swapped", () => {
  it("an expired request is refused before sign-in", async () => {
    await open(
      FakeComputer.link(w.computer.verificationUriComplete, await w.computer.request(w.clock.now - 1)),
    );
    assert.equal(step(), "problem");
    assert.equal(alert(), TEXT.request.expired);
  });

  it("a request that expires while the page is open asks the wallet for nothing", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    await open();
    await signInByWallet();
    w.clock.now += 600;
    click("approve");
    await until("problem");
    assert.equal(alert(), TEXT.request.expired);
    assert.ok(!w.wallet.calls.includes("eth_signTypedData_v4"));
    assert.equal(w.relay.submitted.length, 0);
    assert.equal(w.privy.verifyCalls.length, 0);
  });

  it("a request that expires while the wallet is open is not handed over", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    w.wallet.whileSigning = () => {
      w.clock.now += 600;
    };
    await open();
    await signInByWallet();
    click("approve");
    await until("problem");
    assert.equal(alert(), TEXT.request.expired);
    assert.equal(w.relay.submitted.length, 0);
    assert.equal(w.privy.verifyCalls.length, 0);
  });

  it("an email sign-in is not approved after the request expired", async () => {
    await open();
    await signInByEmail();
    w.clock.now += 600;
    click("approve");
    await until("problem");
    assert.equal(alert(), TEXT.request.expired);
    assert.equal(w.privy.verifyCalls.length, 0);
  });

  it("a code that expires at Privy is refused on approve", async () => {
    await open();
    await signInByEmail();
    w.privy.expire(w.computer.userCode);
    click("approve");
    await until("problem");
    assert.equal(alert(), TEXT.codeNotValid);
    assert.equal((await w.computer.poll()).json.error, "expired_token");
    assert.equal(w.opened.length, 0);
  });

  it("a wrong code is refused by Privy", async () => {
    // A request properly signed, but for a code Privy never gave out.
    const req = await w.computer.request(w.clock.now + 600, "NOPE-0000");
    await open(FakeComputer.link(`${PAGE}?user_code=NOPE-0000`, req));
    await signInByEmail();
    click("approve");
    await until("problem");
    assert.equal(alert(), TEXT.codeNotValid);
    assert.equal((await w.computer.poll()).json.error, "authorization_pending");
  });

  it("a link whose code does not match its request is refused", async () => {
    const req = await w.computer.request(w.clock.now + 600);
    await open(FakeComputer.link(`${PAGE}?user_code=OTHR-1234`, req));
    assert.equal(alert(), TEXT.request.code_mismatch);
  });

  it("a swapped device key is refused and nothing is approved", async () => {
    const other = new FakeComputer(w.privy.base, "Somebody else");
    await other.makeKey();
    const req = await w.computer.request(w.clock.now + 600);
    req.key = (await other.request(w.clock.now + 600, w.computer.userCode)).key;
    await open(FakeComputer.link(w.computer.verificationUriComplete, req));
    assert.equal(step(), "problem");
    assert.equal(alert(), TEXT.request.bad_proof);
    assert.equal(w.root.querySelector('[data-action="approve"]'), null);
    assert.equal(w.privy.verifyCalls.length, 0);
  });

  it("another computer's whole request on this code is refused", async () => {
    const other = new FakeComputer(w.privy.base, "Somebody else");
    await other.begin();
    await open(FakeComputer.link(w.computer.verificationUriComplete, await other.request(w.clock.now + 600)));
    assert.equal(alert(), TEXT.request.code_mismatch);
  });
});

describe("the return link", () => {
  it("carries no token", async () => {
    await open();
    await signInByEmail();
    click("approve");
    await waitFor(() => assert.equal(w.opened.length, 1));
    const link = w.opened[0]!;
    assert.equal(link, RETURN);
    assert.doesNotMatch(String(link), /tok-|agent-|token|user_code|dev-/);
  });
});
