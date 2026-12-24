// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The request a new computer sends with its link: its name, its public
// device key and encryption key, and the user code it was given, signed by that same key.
//
// The link is `<page>?user_code=ABCD-1234#request=<base64url JSON>`. The
// request is in the fragment, which the browser never sends to a server,
// and it holds nothing secret: public keys, a name, an expiry and a
// signature. The signature covers the user code, so a key cannot be moved
// to another computer's code, and another key cannot be put in this one's
// request, without the private key that only that computer holds.

export type KeyAlg = "ed25519" | "p256";

export interface DeviceKey {
  alg: KeyAlg;
  bytes: Uint8Array;
}

export interface SignInRequest {
  userCode: string;
  computer: string;
  key: DeviceKey;
  /** The key others seal keys to for this computer: the byte 2, then an
   * uncompressed P-256 point. Made for this alone. */
  encryptionKey: Uint8Array;
  /** Unix seconds. */
  expires: number;
}

export type RequestProblem =
  | "missing" // no request in the link
  | "malformed" // not a request this page can read
  | "code_mismatch" // the request is for another user code
  | "expired" // past its expiry
  | "unsupported" // the browser has no check for this kind of key
  | "bad_proof"; // the key did not sign this request

export class RequestError extends Error {
  readonly problem: RequestProblem;
  constructor(problem: RequestProblem) {
    super(problem);
    this.problem = problem;
  }
}

/** The domain the device key signs the request under. */
export const REQUEST_DOMAIN = "sign-in-request";
const FRAME_PREFIX = "isonomic-id/v1/";
const KEY_LEN: Record<KeyAlg, number> = { ed25519: 32, p256: 65 };
const ALG_TAG: Record<KeyAlg, number> = { ed25519: 1, p256: 2 };
const MAX_NAME = 64;

/** The bytes a key signs: prefix, domain, a zero byte, then the message,
 * as `frame` in `id-core`. */
export function frame(domain: string, msg: Uint8Array): Uint8Array {
  const head = new TextEncoder().encode(FRAME_PREFIX + domain);
  const out = new Uint8Array(head.length + 1 + msg.length);
  out.set(head);
  out.set(msg, head.length + 1);
  return out;
}

/** The text the device key signs, one field a line. */
export function requestMessage(r: SignInRequest): Uint8Array {
  const lines = [
    "v=2",
    `user_code=${r.userCode}`,
    `computer=${r.computer}`,
    `alg=${r.key.alg}`,
    `key=${toHex(r.key.bytes)}`,
    `enc=${toHex(r.encryptionKey)}`,
    `expires=${r.expires}`,
  ];
  return new TextEncoder().encode(lines.join("\n"));
}

/** The key as the admission carries it: a scheme byte, then the key. */
export function keyBytesTagged(key: DeviceKey): Uint8Array {
  const out = new Uint8Array(1 + key.bytes.length);
  out[0] = ALG_TAG[key.alg];
  out.set(key.bytes, 1);
  return out;
}

/** The key's fingerprint, as `PublicKey::fingerprint` in `id-core`. */
export async function fingerprint(key: DeviceKey): Promise<string> {
  const framed = frame("key", keyBytesTagged(key));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", framed as BufferSource));
  return toHex(digest);
}

/** The first 20 hex digits of the fingerprint in groups of four, as the
 * computer shows it. */
export function shortFingerprint(fp: string): string {
  return (fp.slice(0, 20).match(/.{4}/g) ?? []).join(" ");
}

/** Reads and checks the request in `url` against its `user_code`. */
export async function readRequest(url: URL, nowSeconds: number): Promise<SignInRequest> {
  const userCode = url.searchParams.get("user_code") ?? "";
  const encoded = new URLSearchParams(url.hash.replace(/^#/, "")).get("request");
  if (!encoded) throw new RequestError("missing");
  let raw: Record<string, unknown>;
  let proof: Uint8Array;
  let req: SignInRequest;
  try {
    raw = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(fromBase64Url(encoded)));
    const alg = raw.alg;
    if (raw.v !== 2 || (alg !== "ed25519" && alg !== "p256")) throw new Error();
    const bytes = fromBase64Url(String(raw.key));
    if (bytes.length !== KEY_LEN[alg]) throw new Error();
    const encryptionKey = fromBase64Url(String(raw.enc));
    if (!looksLikeEncryptionKey(encryptionKey, bytes)) throw new Error();
    const computer = String(raw.computer ?? "");
    if (!computer || computer.length > MAX_NAME || /\p{Cc}/u.test(computer)) throw new Error();
    if (typeof raw.user_code !== "string" || !Number.isSafeInteger(raw.expires)) throw new Error();
    proof = fromBase64Url(String(raw.proof));
    const expires = raw.expires as number;
    req = { userCode: raw.user_code, computer, key: { alg, bytes }, encryptionKey, expires };
  } catch {
    throw new RequestError("malformed");
  }
  if (!userCode || req.userCode !== userCode) throw new RequestError("code_mismatch");
  if (!(await verifyProof(req, proof))) throw new RequestError("bad_proof");
  if (!(await isOnCurve(req.encryptionKey.slice(1)))) throw new RequestError("malformed");
  if (req.expires <= nowSeconds) throw new RequestError("expired");
  return req;
}

/** Whether `enc` is of the one kind computers make, and not the device key. */
function looksLikeEncryptionKey(enc: Uint8Array, deviceKey: Uint8Array): boolean {
  return enc.length === 66 && enc[0] === 2 && enc[1] === 4 && toHex(enc.subarray(1)) !== toHex(deviceKey);
}

/** Whether `point` is on the P-256 curve. Nobody could seal anything to
 * another, and the account's contract keeps what it is given for good. */
async function isOnCurve(point: Uint8Array): Promise<boolean> {
  const ecdh = { name: "ECDH", namedCurve: "P-256" };
  try {
    await crypto.subtle.importKey("raw", point as BufferSource, ecdh, false, []);
    return true;
  } catch (e) {
    return refusedBy(e);
  }
}

/** False when a check failed. Throws when the browser does not know the
 * scheme, which says nothing about the link. */
function refusedBy(e: unknown): false {
  if ((e as { name?: unknown } | null)?.name === "NotSupportedError") throw new RequestError("unsupported");
  return false;
}

async function verifyProof(req: SignInRequest, proof: Uint8Array): Promise<boolean> {
  const data = frame(REQUEST_DOMAIN, requestMessage(req)) as BufferSource;
  const raw = req.key.bytes as BufferSource;
  try {
    if (req.key.alg === "ed25519") {
      const k = await crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
      return await crypto.subtle.verify({ name: "Ed25519" }, k, proof as BufferSource, data);
    }
    const k = await crypto.subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-256" }, false, [
      "verify",
    ]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, k, proof as BufferSource, data);
  } catch (e) {
    return refusedBy(e);
  }
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function toBase64Url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("not base64url");
  const s = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}
