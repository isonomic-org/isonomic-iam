// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// Builds the static page into dist/: the files in public/, the compiled
// modules, and the two runtime libraries under vendor/, which the import
// map in index.html points to. No bundler: the browser loads the modules.

import { spawnSync } from "node:child_process";
import { cpSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { hostsFrom, targetConfig } from "./targets.ts";

rmSync("dist", { recursive: true, force: true });
const tsc = spawnSync(process.execPath, ["node_modules/typescript/bin/tsc", "-p", "tsconfig.build.json"], {
  stdio: "inherit",
});
if (tsc.status !== 0) process.exit(tsc.status ?? 1);
cpSync("public", "dist", { recursive: true });
// SIGN_IN_TARGET=test-chain, with SIGN_IN_DOMAIN and SIGN_IN_RELAY_URL (and
// SIGN_IN_PASSKEY_DOMAIN for passkeys), builds for that chain.
const target = process.env.SIGN_IN_TARGET;
if (target) {
  const base = JSON.parse(readFileSync("public/config.json", "utf8"));
  const config = targetConfig(base, target, hostsFrom(process.env));
  writeFileSync(join("dist", "config.json"), `${JSON.stringify(config, null, 2)}\n`);
}
for (const lib of ["@noble/curves", "@noble/hashes"]) {
  const from = join("node_modules", lib);
  cpSync(from, join("dist", "vendor", lib), {
    recursive: true,
    filter: (src) =>
      !src.includes(`${join(from, "src")}`) &&
      !src.endsWith(".d.ts") &&
      !src.endsWith(".map") &&
      !src.endsWith(".md"),
  });
}
for (const f of ["index.html", "main.js", "config.json", "vendor/@noble/curves/secp256k1.js"]) {
  if (!existsSync(join("dist", f))) {
    console.error(`build: dist/${f} is missing`);
    process.exit(1);
  }
}
console.log("built dist/");
