// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// A deployment's settings over the checked-in `public/config.json`: a file
// in targets/ names its chain and contract, and the relay's address is given
// when the page is built, as it differs between hosts.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { type Config, ConfigError, parseConfig } from "./src/config.ts";

/** `base` with the target `name` and the relay at `relayUrl`, checked as the
 * page checks it at load. */
export function targetConfig(base: unknown, name: string, relayUrl: string | undefined): Config {
  if (!/^[a-z0-9-]+$/.test(name)) throw new ConfigError(`target ${name} is not a name`);
  if (!relayUrl) throw new ConfigError(`target ${name} needs SIGN_IN_RELAY_URL`);
  const target: unknown = JSON.parse(
    readFileSync(join(import.meta.dirname, "targets", `${name}.json`), "utf8"),
  );
  if (typeof target !== "object" || target === null) throw new ConfigError(`target ${name} is not an object`);
  return parseConfig({ ...(base as object), ...target, relayUrl });
}
