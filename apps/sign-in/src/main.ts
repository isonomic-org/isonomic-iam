// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

import { type Config, loadConfig } from "./config.ts";
import { SignInPage } from "./page.ts";
import { Passkeys, type Signals } from "./passkey.ts";
import { HttpPrivy } from "./privy.ts";
import { HttpRelay } from "./relay.ts";
import { type Eip1193Provider, Wallet } from "./wallet.ts";

async function main(): Promise<void> {
  const root = document.getElementById("app")!;
  let config: Config;
  try {
    config = await loadConfig(fetch.bind(globalThis), location.href);
  } catch {
    root.textContent = "This page is not set up. Try again later.";
    return;
  }
  const provider = (window as unknown as { ethereum?: Eip1193Provider }).ethereum;
  await new SignInPage({
    root,
    url: new URL(location.href),
    config,
    privy: new HttpPrivy(config),
    wallet: new Wallet(provider),
    passkeys: new Passkeys(
      "PublicKeyCredential" in window ? navigator.credentials : undefined,
      config.passkeyDomain,
      (window as unknown as { PublicKeyCredential?: Signals }).PublicKeyCredential,
    ),
    relay: new HttpRelay(config.relayUrl),
    now: () => Math.floor(Date.now() / 1000),
    openLink: (href) => location.assign(href),
    pageVisible: () => document.visibilityState === "visible",
    wait: (ms) => new Promise((r) => setTimeout(r, ms)),
  }).start();
}

void main();
