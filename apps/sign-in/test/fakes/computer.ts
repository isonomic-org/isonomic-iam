// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The desktop app's side, as far as the page sees it: it asks Privy for a
// device code, makes the link with its signed request, and polls.

import { TEST_PRIVY_APP_ID } from "../../src/config.ts";
import {
  frame,
  type KeyAlg,
  REQUEST_DOMAIN,
  requestMessage,
  type SignInRequest,
  toBase64Url,
} from "../../src/request.ts";

export class FakeComputer {
  userCode = "";
  deviceCode = "";
  verificationUriComplete = "";
  publicKey = new Uint8Array();
  encryptionKey = new Uint8Array();
  private keys: CryptoKeyPair | null = null;

  readonly privyBase: string;
  readonly name: string;
  readonly alg: KeyAlg;
  constructor(privyBase: string, name: string, alg: KeyAlg = "p256") {
    this.privyBase = privyBase;
    this.name = name;
    this.alg = alg;
  }

  private async post(
    path: string,
    body: unknown,
  ): Promise<{ status: number; json: Record<string, unknown> }> {
    const res = await fetch(this.privyBase + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "privy-app-id": TEST_PRIVY_APP_ID },
      body: JSON.stringify(body),
    });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  }

  /** Makes the device key and the encryption key, as the computer does on
   * first run. */
  async makeKey(): Promise<void> {
    const params = this.alg === "p256" ? { name: "ECDSA", namedCurve: "P-256" } : { name: "Ed25519" };
    this.keys = (await crypto.subtle.generateKey(params, false, ["sign", "verify"])) as CryptoKeyPair;
    this.publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", this.keys.publicKey));
    const ecdh = { name: "ECDH", namedCurve: "P-256" };
    const sealed = (await crypto.subtle.generateKey(ecdh, false, ["deriveBits"])) as CryptoKeyPair;
    const point = new Uint8Array(await crypto.subtle.exportKey("raw", sealed.publicKey));
    this.encryptionKey = new Uint8Array([2, ...point]);
  }

  /** Asks Privy for a device code. */
  async begin(): Promise<void> {
    await this.makeKey();
    const { json } = await this.post("/api/oauth/v2/device_authorization", {});
    this.userCode = String(json.user_code);
    this.deviceCode = String(json.device_code);
    this.verificationUriComplete = String(json.verification_uri_complete);
  }

  /** The request this computer signs, as JSON for the link. */
  async request(expires: number, userCode = this.userCode): Promise<Record<string, unknown>> {
    const req: SignInRequest = {
      userCode,
      computer: this.name,
      key: { alg: this.alg, bytes: this.publicKey },
      encryptionKey: this.encryptionKey,
      expires,
    };
    const params = this.alg === "p256" ? { name: "ECDSA", hash: "SHA-256" } : { name: "Ed25519" };
    const data = frame(REQUEST_DOMAIN, requestMessage(req)) as BufferSource;
    const proof = new Uint8Array(await crypto.subtle.sign(params, this.keys!.privateKey, data));
    return {
      v: 2,
      user_code: userCode,
      computer: this.name,
      alg: this.alg,
      key: toBase64Url(this.publicKey),
      enc: toBase64Url(this.encryptionKey),
      expires,
      proof: toBase64Url(proof),
    };
  }

  /** The link the app opens. */
  static link(uriComplete: string, request: Record<string, unknown>): URL {
    const json = new TextEncoder().encode(JSON.stringify(request));
    return new URL(`${uriComplete}#request=${toBase64Url(json)}`);
  }

  async poll(): Promise<{ status: number; json: Record<string, unknown> }> {
    return this.post("/api/oauth/v2/token", { grant_type: "device_code", device_code: this.deviceCode });
  }
}
