// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// One sign-in, set up anew for every test of the file that imports this: a
// fake Privy over HTTP, a computer asking, a wallet, a relay and the page.

import assert from "node:assert/strict";
import { afterEach, beforeEach } from "node:test";
import { normalizeAddress } from "../src/address.ts";
import { type Config, TEST_PRIVY_APP_ID } from "../src/config.ts";
import { SignInPage } from "../src/page.ts";
import { Passkeys } from "../src/passkey.ts";
import { HttpPrivy } from "../src/privy.ts";
import { Wallet } from "../src/wallet.ts";
import { FakeAuthenticator } from "./fakes/authenticator.ts";
import { FakeComputer } from "./fakes/computer.ts";
import { type Clock, FakePrivy } from "./fakes/privy-server.ts";
import { FakeRelay } from "./fakes/relay.ts";
import { FakeWallet } from "./fakes/wallet.ts";
import { waitFor } from "./support.ts";

export const PAGE = "https://sign-in.test/";
export const CONTRACT = normalizeAddress(`0x${"ad".repeat(20)}`);
export const RETURN = "isonomic://sign-in/done";

export interface World {
  clock: Clock;
  privy: FakePrivy;
  relay: FakeRelay;
  wallet: FakeWallet;
  computer: FakeComputer;
  /** The device's passkeys. Off unless a test turns it on. */
  device: FakeAuthenticator;
  passkeyDomain: string | undefined;
  root: HTMLElement;
  opened: string[];
  visible: boolean;
}

export let w: World;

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
    device: new FakeAuthenticator(),
    passkeyDomain: undefined,
    root,
    opened: [],
    visible: true,
  };
});

afterEach(async () => {
  await w.privy.stop();
});

export async function open(url?: URL): Promise<void> {
  const link =
    url ?? FakeComputer.link(w.computer.verificationUriComplete, await w.computer.request(w.clock.now + 600));
  const config: Config = {
    privyAppId: TEST_PRIVY_APP_ID,
    privyBaseUrl: w.privy.base,
    domain: "sign-in.test",
    relayUrl: "http://relay.invalid",
    chainId: 31337,
    admissionContract: CONTRACT,
    returnUrl: RETURN,
    admissionSeconds: 600,
    ...(w.passkeyDomain ? { passkeyDomain: w.passkeyDomain } : {}),
  };
  await new SignInPage({
    root: w.root,
    url: link,
    config,
    privy: new HttpPrivy(config),
    wallet: new Wallet(w.wallet),
    relay: w.relay,
    passkeys: new Passkeys(w.device, w.passkeyDomain, w.device),
    now: () => w.clock.now,
    openLink: (href) => w.opened.push(href),
    pageVisible: () => w.visible,
    wait: async () => {},
  }).start();
}

export const step = () => w.root.dataset.step;
export const field = (name: string) => w.root.querySelector(`[data-field="${name}"]`)?.textContent;
export const alert = () => w.root.querySelector('[role="alert"]')?.textContent;

export async function until(s: string): Promise<void> {
  await waitFor(() => assert.equal(step(), s), { timeout: 3000, interval: 5 });
}

export function click(action: string): void {
  const el = w.root.querySelector<HTMLElement>(`[data-action="${action}"]`);
  if (!el) throw new Error(`no ${action} on ${step()}`);
  el.click();
}

export function fill(name: string, value: string): void {
  const input = w.root.querySelector<HTMLInputElement>(`input[name="${name}"]`)!;
  input.value = value;
  input.form!.requestSubmit();
}

export async function signInByEmail(email = "ada@example.com"): Promise<void> {
  click("email");
  await until("email");
  fill("email", email);
  await until("email-code");
  fill("code", w.privy.emailCodes.get(email)!);
  await until("confirm");
}

export async function signInByWallet(): Promise<void> {
  click("wallet");
  await until("confirm");
}

/** The first entry's digest of every account here. */
export const GENESIS = new Uint8Array(32).fill(0x9e);

export function walletAccount(account: string = w.wallet.address, nextSequence = 0n, label?: string) {
  const c = { account: normalizeAddress(account), wallet: w.wallet.address, genesis: GENESIS, nextSequence };
  return label ? { ...c, label } : c;
}
