// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// A deployment's settings over the checked-in `public/config.json`: a file
// in targets/ names its chain and contract, and where the page and the
// relay are served is given when the page is built, as it differs between
// hosts.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { type Config, ConfigError, parseConfig } from "./src/config.ts";

/** Where a build is served: the page's host, the relay, and the passkeys'
 * root domain if it offers passkeys. */
export interface Hosts {
  domain: string | undefined;
  relayUrl: string | undefined;
  passkeyDomain?: string | undefined;
}

/** The hosts a build is given, from SIGN_IN_DOMAIN, SIGN_IN_RELAY_URL and
 * SIGN_IN_PASSKEY_DOMAIN. */
export function hostsFrom(env: Record<string, string | undefined>): Hosts {
  return {
    domain: env.SIGN_IN_DOMAIN,
    relayUrl: env.SIGN_IN_RELAY_URL,
    passkeyDomain: env.SIGN_IN_PASSKEY_DOMAIN,
  };
}

/** `base` with the target `name`, served at `hosts`, checked as the page
 * checks it at load. A hosted target is never served from this computer. */
export function targetConfig(base: unknown, name: string, hosts: Hosts): Config {
  if (!/^[a-z0-9-]+$/.test(name)) throw new ConfigError(`target ${name} is not a name`);
  const { domain, relayUrl, passkeyDomain } = hosts;
  if (!domain || /^(localhost|127\.|\[::1\])/.test(domain))
    throw new ConfigError(`target ${name} needs SIGN_IN_DOMAIN, the page's own host`);
  if (!relayUrl) throw new ConfigError(`target ${name} needs SIGN_IN_RELAY_URL`);
  const target: unknown = JSON.parse(
    readFileSync(join(import.meta.dirname, "targets", `${name}.json`), "utf8"),
  );
  if (typeof target !== "object" || target === null) throw new ConfigError(`target ${name} is not an object`);
  const { passkeyDomain: _local, ...rest } = base as Record<string, unknown>;
  return parseConfig({ ...rest, ...target, domain, relayUrl, ...(passkeyDomain ? { passkeyDomain } : {}) });
}
