// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// Both sign-ins end to end: a computer asks a fake Privy over HTTP for a
// device code, the page is opened with its link, a person signs in and
// clicks, and the computer's polling shows what happened.

import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { normalizeAddress } from "../src/address.ts";
import { recoverSigner } from "../src/admission.ts";
import { type Config, TEST_PRIVY_APP_ID } from "../src/config.ts";
import { TEXT } from "../src/messages.ts";
import { SignInPage } from "../src/page.ts";
import { HttpPrivy } from "../src/privy.ts";
import { Wallet } from "../src/wallet.ts";
import { FakeComputer } from "./fakes/computer.ts";
import { type Clock, FakePrivy } from "./fakes/privy-server.ts";
import { FakeRelay } from "./fakes/relay.ts";
import { FakeWallet } from "./fakes/wallet.ts";
import { waitFor } from "./support.ts";

const PAGE = "https://sign-in.test/";
const RETURN = "isonomic://sign-in/done";

interface World {
  clock: Clock;
  privy: FakePrivy;
  relay: FakeRelay;
  wallet: FakeWallet;
  computer: FakeComputer;
  root: HTMLElement;
  opened: string[];
  visible: boolean;
}

let w: World;

beforeEach(async () => {
  const clock = { now: 1_800_000_000 };
  const privy = new FakePrivy(clock, PAGE);
  await privy.start();
  const computer = new FakeComputer(privy.base, "Studio Mac");
  await computer.begin();
  const root = document.createElement("main");
  document.body.replaceChildren(root);
  w = {
    clock,
    privy,
    relay: new FakeRelay(),
    wallet: new FakeWallet(),
    computer,
    root,
    opened: [],
    visible: true,
  };
});

afterEach(async () => {
  await w.privy.stop();
});

async function open(url?: URL): Promise<void> {
  const link =
    url ?? FakeComputer.link(w.computer.verificationUriComplete, await w.computer.request(w.clock.now + 600));
  const config: Config = {
    privyAppId: TEST_PRIVY_APP_ID,
    privyBaseUrl: w.privy.base,
    domain: "sign-in.test",
    relayUrl: "http://relay.invalid",
    chainId: 31337,
    returnUrl: RETURN,
    admissionSeconds: 600,
  };
  await new SignInPage({
    root: w.root,
    url: link,
    config,
    privy: new HttpPrivy(config),
    wallet: new Wallet(w.wallet),
    relay: w.relay,
    now: () => w.clock.now,
    openLink: (href) => w.opened.push(href),
    pageVisible: () => w.visible,
    wait: async () => {},
  }).start();
}

const step = () => w.root.dataset.step;
const field = (name: string) => w.root.querySelector(`[data-field="${name}"]`)?.textContent;
const alert = () => w.root.querySelector('[role="alert"]')?.textContent;

async function until(s: string): Promise<void> {
  await waitFor(() => assert.equal(step(), s), { timeout: 3000, interval: 5 });
}

function click(action: string): void {
  const el = w.root.querySelector<HTMLElement>(`[data-action="${action}"]`);
  if (!el) throw new Error(`no ${action} on ${step()}`);
  el.click();
}

function fill(name: string, value: string): void {
  const input = w.root.querySelector<HTMLInputElement>(`input[name="${name}"]`)!;
  input.value = value;
  input.form!.requestSubmit();
}

async function signInByEmail(email = "ada@example.com"): Promise<void> {
  click("email");
  await until("email");
  fill("email", email);
  await until("email-code");
  fill("code", w.privy.emailCodes.get(email)!);
  await until("confirm");
}

async function signInByWallet(): Promise<void> {
  click("wallet");
  await until("confirm");
}

function walletAccount(account: string = w.wallet.address, nextSequence = 0n, label?: string) {
  const c = { account: normalizeAddress(account), wallet: w.wallet.address, nextSequence };
  return label ? { ...c, label } : c;
}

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

describe("wallet sign-in", () => {
  it("signs in, admits the key with one signature, and returns to the app", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount(w.wallet.address, 5n)]);
    await open();
    await signInByWallet();
    assert.equal(field("wallet")?.toLowerCase(), w.wallet.address);
    assert.equal(field("account")?.toLowerCase(), w.wallet.address);
    assert.deepEqual(w.wallet.calls, ["eth_requestAccounts", "personal_sign"]);
    assert.equal(w.privy.verifyCalls.length, 0);

    click("approve");
    await until("go-back");
    assert.equal(w.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
    const [signed] = w.relay.submitted;
    assert.equal(w.relay.submitted.length, 1);
    assert.deepEqual(signed!.admission.key.bytes, w.computer.publicKey);
    assert.equal(signed!.admission.account, w.wallet.address);
    assert.equal(signed!.admission.wallet, w.wallet.address);
    assert.equal(signed!.admission.sequence, 5n);
    assert.equal(signed!.admission.chainId, 31337n);
    assert.equal(signed!.admission.deadline, BigInt(w.clock.now + 600));
    assert.equal(recoverSigner(signed!.admission, signed!.signature), w.wallet.address);
    assert.deepEqual(
      w.privy.verifyCalls.map((c) => c.action),
      ["approve"],
    );
    assert.equal((await w.computer.poll()).status, 200);
    assert.deepEqual(w.opened, [RETURN]);
  });

  it("keeps account and wallet apart and lets the person pick among several", async () => {
    const a = "0x00000000000000000000000000000000000000a1";
    const b = "0x00000000000000000000000000000000000000b2";
    w.relay.byWallet.set(w.wallet.address, [walletAccount(a, 1n, "Home"), walletAccount(b, 7n, "Studio")]);
    await open();
    await signInByWallet();
    assert.equal(field("account")?.toLowerCase(), a);
    w.root.querySelector<HTMLInputElement>('input[data-index="1"]')!.click();
    await waitFor(() => assert.equal(field("account")?.toLowerCase(), b));
    assert.equal(field("wallet")?.toLowerCase(), w.wallet.address);
    click("approve");
    await until("go-back");
    const signed = w.relay.submitted[0]!;
    assert.equal(signed.admission.account, b);
    assert.equal(signed.admission.wallet, w.wallet.address);
    assert.equal(signed.admission.sequence, 7n);
    assert.equal((w.wallet.lastTypedData!.message as Record<string, string>).account, b);
  });

  it("approves nothing when the signature is cancelled", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    await open();
    await signInByWallet();
    w.wallet.declineTypedData = true;
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.walletCancelled));
    assert.equal(step(), "confirm");
    assert.equal(w.relay.submitted.length, 0);
    assert.equal(w.privy.verifyCalls.length, 0);
    assert.equal((await w.computer.poll()).json.error, "authorization_pending");

    // The person can still try again.
    w.wallet.declineTypedData = false;
    click("approve");
    await until("go-back");
    assert.equal(w.relay.submitted.length, 1);
  });

  it("does not ask for a second signature when only the approval failed", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    await open();
    await signInByWallet();
    w.privy.failNextVerify = true;
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.unavailable));
    assert.equal(w.relay.submitted.length, 1);
    click("approve");
    await until("go-back");
    assert.equal(w.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
    assert.equal(w.relay.submitted.length, 1);
    assert.equal((await w.computer.poll()).status, 200);
  });

  it("settles the account once the relay took the admission", async () => {
    const a = "0x00000000000000000000000000000000000000a1";
    const b = "0x00000000000000000000000000000000000000b2";
    w.relay.byWallet.set(w.wallet.address, [walletAccount(a, 1n), walletAccount(b, 7n)]);
    await open();
    await signInByWallet();
    w.privy.failNextVerify = true;
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.unavailable));
    // Picking the other account now would put the key in both.
    assert.equal(w.root.querySelector('input[name="account"]'), null);
    assert.equal(field("account")?.toLowerCase(), a);
    assert.ok(w.root.textContent.includes(TEXT.alreadyAdmitted));
    // Denying now cannot take the key back out, and the page says so.
    click("deny");
    await until("denied");
    assert.equal(field("key-warning"), TEXT.keyMayBeIn);
    assert.equal(w.relay.submitted.length, 1);
  });

  it("says the key may be in when the sign-in ends after the admission", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    await open();
    await signInByWallet();
    w.privy.expire(w.computer.userCode);
    click("approve");
    await until("problem");
    assert.equal(alert(), TEXT.codeNotValid);
    assert.equal(field("key-warning"), TEXT.keyMayBeIn);
  });

  it("hands over the same signature again when the relay's answer was lost", async () => {
    const other = "0x00000000000000000000000000000000000000b2";
    w.relay.byWallet.set(w.wallet.address, [walletAccount(), walletAccount(other, 7n)]);
    w.relay.loseNextAnswer = true;
    await open();
    await signInByWallet();
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.unavailable));
    assert.equal(w.root.querySelector('input[name="account"]'), null);
    assert.equal(w.privy.verifyCalls.length, 0);
    click("approve");
    await until("go-back");
    assert.equal(w.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
    assert.equal(w.relay.submitted.length, 1);
  });

  it("nothing can be pressed or changed while the wallet is asked", async () => {
    const other = "0x00000000000000000000000000000000000000b2";
    w.relay.byWallet.set(w.wallet.address, [walletAccount(), walletAccount(other, 7n)]);
    let seen: boolean[] = [];
    w.wallet.whileSigning = () => {
      seen = [...w.root.querySelectorAll("button, input")].map((e) => e.hasAttribute("disabled"));
    };
    await open();
    await signInByWallet();
    click("approve");
    await until("go-back");
    assert.equal(seen.length, 4); // two accounts, Approve and Deny
    assert.ok(seen.every((d) => d));
    assert.equal(w.root.hasAttribute("aria-busy"), false);
  });

  it("switches a wallet that is on another chain", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    w.wallet.chainId = "0x1";
    await open();
    await signInByWallet();
    click("approve");
    await until("go-back");
    assert.equal(w.wallet.chainId, "0x7a69");
  });

  it("names the network when the wallet cannot switch", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    w.wallet.chainId = "0x1";
    w.wallet.cannotSwitch = true;
    await open();
    await signInByWallet();
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.walletWrongChain));
    assert.equal(w.relay.submitted.length, 0);
  });

  it("asks the relay again without a new sign-in when it could not be reached", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    w.relay.failNextAccounts = true;
    await open();
    click("wallet");
    await until("wallet-problem");
    assert.equal(alert(), TEXT.unavailable);
    const asked = w.wallet.calls.length;
    click("retry");
    await until("confirm");
    assert.equal(w.wallet.calls.length, asked);
  });

  it("refuses a signature from another wallet", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    w.wallet.typedDataKey = new FakeWallet().secret;
    await open();
    await signInByWallet();
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.walletFailed));
    assert.equal(w.relay.submitted.length, 0);
    assert.equal(w.privy.verifyCalls.length, 0);
  });

  it("says so when the wallet has no account", async () => {
    await open();
    click("wallet");
    await until("wallet-problem");
    assert.equal(alert(), TEXT.noAccount);
  });

  it("says so when connecting is cancelled", async () => {
    w.wallet.declineConnect = true;
    await open();
    click("wallet");
    await until("wallet-problem");
    assert.equal(alert(), TEXT.walletCancelled);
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
