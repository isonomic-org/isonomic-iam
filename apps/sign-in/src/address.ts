// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex } from "@noble/hashes/utils.js";

/** An Ethereum address in lower-case 0x hex. Account and wallet addresses
 * are both of this type but are always kept in separate fields. */
export type Address = string & { readonly __address: unique symbol };

export function normalizeAddress(text: string): Address {
  if (!/^0x[0-9a-fA-F]{40}$/.test(text)) throw new Error("not an address");
  return text.toLowerCase() as Address;
}

export function isAddress(text: unknown): text is string {
  return typeof text === "string" && /^0x[0-9a-fA-F]{40}$/.test(text);
}

/** EIP-55 mixed-case form, for showing. */
export function checksumAddress(a: Address): string {
  const hex = a.slice(2);
  const hash = bytesToHex(keccak_256(new TextEncoder().encode(hex)));
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    out += parseInt(hash[i]!, 16) >= 8 ? hex[i]!.toUpperCase() : hex[i]!;
  }
  return out;
}
