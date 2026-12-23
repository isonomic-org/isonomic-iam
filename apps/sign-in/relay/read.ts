// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// Reads what the page or the app hands over. The relay pays to put it on the
// chain, so only what the wallet was shown is read: the typed data has to be
// exactly the one `typedData` builds from its values, nothing added.

import { isDeepStrictEqual } from "node:util";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hexToBytes } from "@noble/hashes/utils.js";
import { type Address, normalizeAddress } from "../src/address.ts";
import { type Admission, type SignedAdmission, typedData } from "../src/admission.ts";
import type { DeviceKey } from "../src/request.ts";

const MAX_UINT64 = (1n << 64n) - 1n;

/** The signed admission in `body`, or null when it is not one. */
export function readSubmission(body: unknown): SignedAdmission | null {
  try {
    const { typed_data: typed, signature } = record(body);
    const { domain, message } = record(typed);
    const d = record(domain);
    const m = record(message);
    const admission: Admission = {
      account: address(m.account),
      wallet: address(m.wallet),
      genesis: bytes(m.genesis, 32),
      key: deviceKey(bytes(m.key)),
      encryptionKey: bytes(m.encryptionKey),
      sequence: number(m.sequence),
      deadline: number(m.deadline),
      chainId: number(d.chainId),
      contract: address(d.verifyingContract),
    };
    if (!isDeepStrictEqual(typed, JSON.parse(JSON.stringify(typedData(admission))))) return null;
    return { admission, signature: canonical(String(signature)) };
  } catch {
    return null;
  }
}

/** The signature in lower case and ending in 27 or 28, which is all the chain
 * takes. Some wallets end it in 0 or 1. */
function canonical(signature: string): string {
  const hex = signature.toLowerCase();
  const v = bytes(hex, 65)[64]!;
  return v < 2 ? hex.slice(0, 130) + (27 + v).toString(16) : hex;
}

/** Whether the signature has the one form the key log takes: `s` in the lower
 * half. The chain must not take what the log then refuses. */
export function hasOneForm(signature: string): boolean {
  // Two characters of 0x, 64 of `r`, 64 of `s` and two of `v`.
  const s = BigInt(`0x${signature.slice(66, 130)}`);
  return s > 0n && s <= secp256k1.Point.Fn.ORDER / 2n;
}

/** Whether the encryption key is of the kind computers make, as the key log
 * wants it: the byte 2, then an uncompressed P-256 point that is not the
 * device key. */
export function hasEncryptionKey({ key, encryptionKey: enc }: Admission): boolean {
  const same = Buffer.from(enc.subarray(1)).equals(Buffer.from(key.bytes));
  return enc.length === 66 && enc[0] === 2 && enc[1] === 4 && !same;
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("not an object");
  return value as Record<string, unknown>;
}

function address(value: unknown): Address {
  return normalizeAddress(String(value));
}

function bytes(value: unknown, length?: number): Uint8Array {
  if (typeof value !== "string" || !/^0x([0-9a-f]{2})+$/.test(value)) throw new Error("not hex");
  const out = hexToBytes(value.slice(2));
  if (length !== undefined && out.length !== length) throw new Error("length");
  return out;
}

function number(value: unknown): bigint {
  if (typeof value !== "string" || !/^(0|[1-9]\d{0,19})$/.test(value)) throw new Error("not a number");
  const n = BigInt(value);
  if (n > MAX_UINT64) throw new Error("too large");
  return n;
}

function deviceKey(tagged: Uint8Array): DeviceKey {
  const key = tagged.slice(1);
  if (tagged[0] === 1 && key.length === 32) return { alg: "ed25519", bytes: key };
  if (tagged[0] === 2 && key.length === 65) return { alg: "p256", bytes: key };
  throw new Error("not a device key");
}
