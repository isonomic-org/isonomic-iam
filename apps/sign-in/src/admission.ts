// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// NOT FROZEN. The admission a wallet signs to let a new computer's keys into
// an account. The account contract and the account's key log check the same
// signature. The type and the domain are the contract's, version 2 of the
// account format, and may change until it is deployed. Everything that knows the layout lives in this
// module; nothing else builds or reads it.

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { type Address, normalizeAddress } from "./address.ts";
import { type DeviceKey, keyBytesTagged } from "./request.ts";

/** Marks the layout as a draft wherever it is shown or sent. */
export const ADMISSION_FROZEN = false;
export const ADMISSION_DOMAIN_NAME = "IsonomicAccountAdmissions";
export const ADMISSION_DOMAIN_VERSION = "2";
export const ADMISSION_PRIMARY_TYPE = "Admission";

/** What one admission says, before it is signed. */
export interface Admission {
  /** The account the key joins. Not the wallet, even where they are equal. */
  account: Address;
  /** The wallet that signs. */
  wallet: Address;
  /** The hash of the account's first record: which identity the wallet
   * means. 32 bytes. */
  genesis: Uint8Array;
  /** The new computer's public device key. */
  key: DeviceKey;
  /** The key others seal keys to for this computer: a scheme byte, then the
   * key. */
  encryptionKey: Uint8Array;
  /** The account's next admission number, so a signature is used once. */
  sequence: bigint;
  /** Unix seconds after which the signature admits nothing. */
  deadline: bigint;
  /** The chain the account lives on. */
  chainId: bigint;
  /** The contract on that chain that takes the admission. */
  contract: Address;
}

/** An admission and the wallet's signature over it. */
export interface SignedAdmission {
  admission: Admission;
  /** 65 bytes, `r || s || v`, in the form of `contractForm`, in 0x hex. */
  signature: string;
}

type Field = { name: string; type: string };
type Types = Record<string, Field[]>;

const TYPES: Types = {
  EIP712Domain: [
    { name: "name", type: "string" },
    { name: "version", type: "string" },
    { name: "chainId", type: "uint256" },
    { name: "verifyingContract", type: "address" },
  ],
  [ADMISSION_PRIMARY_TYPE]: [
    { name: "account", type: "address" },
    { name: "wallet", type: "address" },
    { name: "genesis", type: "bytes32" },
    { name: "key", type: "bytes" },
    { name: "encryptionKey", type: "bytes" },
    { name: "sequence", type: "uint64" },
    { name: "deadline", type: "uint64" },
  ],
};

/** The JSON a wallet is given with `eth_signTypedData_v4`. */
export function typedData(a: Admission) {
  return {
    types: TYPES,
    primaryType: ADMISSION_PRIMARY_TYPE,
    domain: {
      name: ADMISSION_DOMAIN_NAME,
      version: ADMISSION_DOMAIN_VERSION,
      chainId: a.chainId.toString(),
      verifyingContract: a.contract,
    },
    message: {
      account: a.account,
      wallet: a.wallet,
      genesis: `0x${bytesToHex(a.genesis)}`,
      key: `0x${bytesToHex(keyBytesTagged(a.key))}`,
      encryptionKey: `0x${bytesToHex(a.encryptionKey)}`,
      sequence: a.sequence.toString(),
      deadline: a.deadline.toString(),
    },
  };
}

/** The 32 bytes the wallet signs, by EIP-712. */
export function admissionHash(a: Admission): Uint8Array {
  const t = typedData(a);
  return eip712Hash(t.types, t.primaryType, t.domain, t.message);
}

/** The wallet that made `signature` over `a`, or null if none can have. */
export function recoverSigner(a: Admission, signature: string): Address | null {
  try {
    return recoverAddress(admissionHash(a), signature);
  } catch {
    return null;
  }
}

/** The signature in the one form the contract takes, by the same signer: a
 * low `s`, and 27 or 28 at the end. Some wallets give the other `s`, or 0
 * or 1. */
export function contractForm(signature: string): string {
  const sig = hexToBytes(strip0x(signature));
  if (sig.length !== 65) throw new Error("signature length");
  let odd = sig[64]! >= 27 ? sig[64]! - 27 : sig[64]!;
  const { r, s } = secp256k1.Signature.fromBytes(sig.subarray(0, 64));
  const n = secp256k1.Point.CURVE().n;
  const high = s > n / 2n;
  if (high) odd ^= 1;
  const low = new secp256k1.Signature(r, high ? n - s : s).toBytes("compact");
  return `0x${bytesToHex(low)}${(27 + odd).toString(16)}`;
}

/** Recovers the address behind a 65-byte `r || s || v` signature over a hash. */
export function recoverAddress(hash: Uint8Array, signature: string): Address {
  const sig = hexToBytes(strip0x(signature));
  if (sig.length !== 65) throw new Error("signature length");
  let v = sig[64]!;
  if (v >= 27) v -= 27;
  if (v !== 0 && v !== 1) throw new Error("signature recovery byte");
  const recovered = new Uint8Array(65);
  recovered[0] = v;
  recovered.set(sig.subarray(0, 64), 1);
  const pub = secp256k1.recoverPublicKey(recovered, hash, { prehash: false });
  return addressOfPublicKey(pub);
}

/** The Ethereum address of a secp256k1 public key, compressed or not. */
export function addressOfPublicKey(pub: Uint8Array): Address {
  const full = secp256k1.Point.fromBytes(pub).toBytes(false);
  const digest = keccak_256(full.subarray(1));
  return normalizeAddress(`0x${bytesToHex(digest.subarray(12))}`);
}

// --- EIP-712, for structs of atomic types, strings, bytes and structs ---

export function eip712Hash(
  types: Types,
  primaryType: string,
  domain: Record<string, unknown>,
  message: Record<string, unknown>,
): Uint8Array {
  const out = new Uint8Array(66);
  out[0] = 0x19;
  out[1] = 0x01;
  out.set(hashStruct(types, "EIP712Domain", domain), 2);
  out.set(hashStruct(types, primaryType, message), 34);
  return keccak_256(out);
}

function hashStruct(types: Types, name: string, value: Record<string, unknown>): Uint8Array {
  const fields = types[name];
  if (!fields) throw new Error(`unknown type ${name}`);
  const parts = [typeHash(types, name)];
  for (const f of fields) parts.push(encodeValue(types, f.type, value[f.name]));
  return keccak_256(concat(parts));
}

function typeHash(types: Types, name: string): Uint8Array {
  const deps = [...dependencies(types, name, new Set())].filter((d) => d !== name).sort();
  const text = [name, ...deps]
    .map((n) => `${n}(${types[n]!.map((f) => `${f.type} ${f.name}`).join(",")})`)
    .join("");
  return keccak_256(new TextEncoder().encode(text));
}

function dependencies(types: Types, name: string, seen: Set<string>): Set<string> {
  if (seen.has(name) || !types[name]) return seen;
  seen.add(name);
  for (const f of types[name]) dependencies(types, f.type, seen);
  return seen;
}

function encodeValue(types: Types, type: string, value: unknown): Uint8Array {
  if (types[type]) return hashStruct(types, type, value as Record<string, unknown>);
  if (type === "string") return keccak_256(new TextEncoder().encode(String(value)));
  if (type === "bytes") return keccak_256(hexToBytes(strip0x(String(value))));
  if (type === "address") return leftPad(hexToBytes(strip0x(normalizeAddress(String(value)))));
  if (type === "bool") return uint(value ? 1n : 0n, 256);
  const m = /^uint(\d+)$/.exec(type);
  if (m) return uint(BigInt(value as string | number | bigint), Number(m[1]));
  const b = /^bytes(\d+)$/.exec(type);
  if (b) {
    const bytes = hexToBytes(strip0x(String(value)));
    if (bytes.length !== Number(b[1])) throw new Error(`${type} length`);
    const out = new Uint8Array(32);
    out.set(bytes);
    return out;
  }
  throw new Error(`unsupported type ${type}`);
}

function uint(n: bigint, bits: number): Uint8Array {
  if (n < 0n || n >= 1n << BigInt(bits)) throw new Error(`uint${bits} out of range`);
  return hexToBytes(n.toString(16).padStart(64, "0"));
}

function leftPad(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(32);
  out.set(bytes, 32 - bytes.length);
  return out;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

function strip0x(s: string): string {
  return s.startsWith("0x") || s.startsWith("0X") ? s.slice(2) : s;
}
