// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// Everything that differs between deployments. The page reads it at load
// from `config.json` next to `index.html`, so one build serves every
// environment.

import { type Address, isAddress, normalizeAddress } from "./address.ts";
import { DEADLINE_MARGIN_SECONDS } from "./relay.ts";

export interface Config {
  /** The Privy app id. */
  privyAppId: string;
  /** The Privy client id, if the app has one. */
  privyClientId?: string;
  /** Where Privy's API is. */
  privyBaseUrl: string;
  /** The host name the page is served from, as wallets show it. */
  domain: string;
  /** Where signed admissions are handed to. */
  relayUrl: string;
  /** The chain the accounts live on. */
  chainId: number;
  /** The contract on that chain that takes admissions. */
  admissionContract: Address;
  /** The link that brings the desktop app forward. It carries no token. */
  returnUrl: string;
  /** Seconds a signed admission stays valid. */
  admissionSeconds: number;
  /** The root domain passkeys are bound to: the page's own host or a parent
   * of it. Changing it later stops every passkey made before. Without it the
   * page offers no passkeys. */
  passkeyDomain?: string;
}

/** The app id in the checked-in `config.json`. It is not a real Privy app:
 * no live app id exists yet, and a deployment must replace it. */
export const TEST_PRIVY_APP_ID = "TEST-ONLY-not-a-real-privy-app-id";

export class ConfigError extends Error {}

export function parseConfig(raw: unknown): Config {
  if (typeof raw !== "object" || raw === null) throw new ConfigError("config is not an object");
  const r = raw as Record<string, unknown>;
  const str = (k: string): string => {
    const v = r[k];
    if (typeof v !== "string" || v.length === 0) throw new ConfigError(`config.${k} is missing`);
    return v;
  };
  const url = (k: string, schemes: string[]): string => {
    const v = str(k);
    let u: URL;
    try {
      u = new URL(v);
    } catch {
      throw new ConfigError(`config.${k} is not a URL`);
    }
    if (!schemes.includes(u.protocol)) throw new ConfigError(`config.${k} has scheme ${u.protocol}`);
    return v.replace(/\/+$/, "");
  };
  const int = (k: string): number => {
    const v = r[k];
    if (!Number.isSafeInteger(v) || (v as number) <= 0)
      throw new ConfigError(`config.${k} is not a positive integer`);
    return v as number;
  };
  const address = (k: string): Address => {
    const v = str(k);
    if (!isAddress(v)) throw new ConfigError(`config.${k} is not an address`);
    return normalizeAddress(v);
  };
  const web = ["https:", "http:"];
  const returnUrl = str("returnUrl");
  const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(returnUrl)?.[1]?.toLowerCase();
  if (!scheme || scheme === "javascript" || scheme === "data") {
    throw new ConfigError("config.returnUrl is not a link");
  }
  const config: Config = {
    privyAppId: str("privyAppId"),
    privyBaseUrl: url("privyBaseUrl", web),
    domain: str("domain"),
    relayUrl: url("relayUrl", web),
    chainId: int("chainId"),
    admissionContract: address("admissionContract"),
    returnUrl,
    admissionSeconds: int("admissionSeconds"),
  };
  if (config.admissionSeconds <= DEADLINE_MARGIN_SECONDS)
    throw new ConfigError(`config.admissionSeconds is not over ${DEADLINE_MARGIN_SECONDS}`);
  if (r.privyClientId !== undefined) config.privyClientId = str("privyClientId");
  if (r.passkeyDomain !== undefined) {
    const root = str("passkeyDomain");
    const host = config.domain.replace(/:\d+$/, "");
    if (host !== root && !host.endsWith(`.${root}`)) {
      throw new ConfigError("config.passkeyDomain is not the page's domain or a parent of it");
    }
    config.passkeyDomain = root;
  }
  return config;
}

export async function loadConfig(fetcher: typeof fetch, href: string): Promise<Config> {
  const res = await fetcher(new URL("config.json", href), { cache: "no-store" });
  if (!res.ok) throw new ConfigError(`config.json: HTTP ${res.status}`);
  return parseConfig(await res.json());
}

export function isTestConfig(c: Config): boolean {
  return c.privyAppId === TEST_PRIVY_APP_ID;
}
