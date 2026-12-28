// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The wallet sign-in end to end, from the computer's device code to its token.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { recoverSigner } from "../src/admission.ts";
import { TEXT } from "../src/messages.ts";
import { FakeComputer } from "./fakes/computer.ts";
import { FakeWallet } from "./fakes/wallet.ts";
import { waitFor } from "./support.ts";
import {
  alert,
  CONTRACT,
  click,
  field,
  GENESIS,
  open,
  RETURN,
  signInByWallet,
  step,
  until,
  w,
  walletAccount,
} from "./world.ts";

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
    assert.equal(signed!.admission.contract, CONTRACT);
    assert.deepEqual(signed!.admission.encryptionKey, w.computer.encryptionKey);
    assert.deepEqual(signed!.admission.genesis, GENESIS);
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

  it("signs no account's first admission on the relay's word", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount(w.wallet.address, 0n)]);
    await open();
    click("wallet");
    await until("wallet-problem");
    assert.match(w.root.textContent!, /no Isonomic account/);
    assert.ok(!w.wallet.calls.includes("eth_signTypedData_v4"));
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

  it("stops, warning, once a lost admission's number is used", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    w.relay.loseNextAnswer = true;
    await open();
    await signInByWallet();
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.unavailable));
    // Within the relay's margin of the deadline, ten minutes on.
    w.clock.now += 550;
    click("approve");
    await until("problem");
    assert.equal(alert(), TEXT.request.expired);
    assert.equal(field("key-warning"), TEXT.keyMayBeIn);
    assert.equal(w.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
    assert.equal(w.privy.verifyCalls.length, 0);
  });

  it("hands nothing over again once too near the admission's deadline", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    w.relay.failNextSubmit = "unavailable";
    await open();
    await signInByWallet();
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.unavailable));
    // The account shows it is not in, but the request is near its end.
    w.clock.now += 550;
    click("approve");
    await until("problem");
    assert.equal(alert(), TEXT.request.expired);
    // It was handed over once and may still land: the person is told so.
    assert.equal(field("key-warning"), TEXT.keyMayBeIn);
    assert.equal(w.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
    assert.equal(w.privy.verifyCalls.length, 0);
  });

  it("keeps warning when a fresh admission is refused after a lost one", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    w.relay.failNextSubmit = "unavailable";
    await open(
      FakeComputer.link(w.computer.verificationUriComplete, await w.computer.request(w.clock.now + 1800)),
    );
    await signInByWallet();
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.unavailable));
    // Near the first one's deadline a new one is signed for the same
    // number, and the relay refuses it: the first landed meanwhile.
    w.clock.now += 550;
    w.relay.failNextSubmit = "refused";
    w.relay.onNextSubmit = () => {
      w.relay.byWallet.get(w.wallet.address)![0]!.nextSequence += 1n;
    };
    click("approve");
    await waitFor(() => assert.equal(w.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 2));
    // The page still says the key may be in, and no other account is offered.
    await waitFor(() => assert.ok(w.root.textContent.includes(TEXT.alreadyAdmitted)));
    assert.equal(w.root.querySelector('input[name="account"]'), null);
    assert.equal(w.privy.verifyCalls.length, 0);
  });

  it("keeps warning when a replacement is lost too and then refused", async () => {
    const other = "0x00000000000000000000000000000000000000b2";
    w.relay.byWallet.set(w.wallet.address, [walletAccount(), walletAccount(other, 7n)]);
    w.relay.failNextSubmit = "unavailable";
    await open(
      FakeComputer.link(w.computer.verificationUriComplete, await w.computer.request(w.clock.now + 1800)),
    );
    await signInByWallet();
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.unavailable));
    // Near the first's deadline a second is signed, and its answer is lost.
    w.clock.now += 550;
    w.relay.failNextSubmit = "unavailable";
    click("approve");
    await waitFor(() => assert.equal(w.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 2));
    await waitFor(() => assert.equal(alert(), TEXT.unavailable));
    // The second, handed again, is refused: the first landed.
    w.relay.byWallet.get(w.wallet.address)![0]!.nextSequence += 1n;
    w.relay.failNextSubmit = "refused";
    click("approve");
    await waitFor(() => assert.ok(w.root.textContent.includes(TEXT.alreadyAdmitted)));
    assert.equal(w.root.querySelector('input[name="account"]'), null);
    assert.equal(w.privy.verifyCalls.length, 0);
  });

  it("frees the account when the lost admission itself is refused", async () => {
    const other = "0x00000000000000000000000000000000000000b2";
    w.relay.byWallet.set(w.wallet.address, [walletAccount(), walletAccount(other, 7n)]);
    w.relay.failNextSubmit = "unavailable";
    await open();
    await signInByWallet();
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.unavailable));
    // Handed over again, it is refused: it is not in, so the page offers
    // the accounts again instead of handing the same one over and over.
    w.relay.failNextSubmit = "refused";
    click("approve");
    await waitFor(() => assert.notEqual(w.root.querySelector('input[name="account"]'), null));
    assert.equal(w.relay.submitted.length, 0);
  });

  it("says nothing of the key when a first admission arrives too late", async () => {
    w.relay.byWallet.set(w.wallet.address, [walletAccount()]);
    w.relay.failNextSubmit = "expired";
    await open();
    await signInByWallet();
    click("approve");
    await until("problem");
    assert.equal(alert(), TEXT.request.expired);
    assert.equal(field("key-warning"), undefined);
    assert.equal(w.relay.submitted.length, 0);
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

  it("signs with the account's new number after a refusal", async () => {
    const other = "0x00000000000000000000000000000000000000b2";
    w.relay.byWallet.set(w.wallet.address, [walletAccount(), walletAccount(other, 7n)]);
    await open();
    await signInByWallet();
    w.root.querySelector<HTMLInputElement>(`input[value="${other}"]`)!.click();
    // Another computer was let in meanwhile.
    w.relay.byWallet.set(w.wallet.address, [walletAccount(), walletAccount(other, 8n)]);
    click("approve");
    await waitFor(() => assert.equal(alert(), TEXT.relayRefused));
    assert.equal(w.relay.submitted.length, 0);
    click("approve");
    await until("go-back");
    assert.equal(w.relay.submitted[0]!.admission.sequence, 8n);
    assert.equal(w.relay.submitted[0]!.admission.account, other);
  });
});
