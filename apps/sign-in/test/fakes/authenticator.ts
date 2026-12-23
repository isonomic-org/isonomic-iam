// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// A device's passkeys: real P-256 keys behind the browser's credentials
// interface, bound to the domain they were made for.

import { createHash, generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import type { Credentials, Signals } from "../../src/passkey.ts";

interface Held {
  id: Buffer;
  rpId: string;
  user: Buffer;
  key: KeyObject;
}

const buffer = (b: Uint8Array): ArrayBuffer => Uint8Array.from(b).buffer;
const bytes = (s: BufferSource): Buffer => Buffer.from(s as Uint8Array);

export class FakeAuthenticator implements Credentials, Signals {
  readonly held: Held[] = [];
  /** The options of every passkey made. */
  readonly made: PublicKeyCredentialCreationOptions[] = [];
  /** The person closes the next prompt. */
  cancelNext = false;

  async create(o?: CredentialCreationOptions): Promise<Credential> {
    const p = o!.publicKey!;
    this.prompt();
    const taken = (p.excludeCredentials ?? []).some((c) => this.held.some((h) => h.id.equals(bytes(c.id))));
    if (taken) throw named("InvalidStateError");
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const id = Buffer.from(`passkey-${this.held.length + 1}`);
    this.held.push({ id, rpId: p.rp.id!, user: bytes(p.user.id), key: privateKey });
    this.made.push(p);
    const spki = publicKey.export({ format: "der", type: "spki" });
    return credential(id, {
      clientDataJSON: clientData("webauthn.create", p.challenge),
      attestationObject: buffer(Buffer.from("attestation")),
      getPublicKey: () => buffer(spki),
      getPublicKeyAlgorithm: () => -7,
      getTransports: () => ["internal"],
    });
  }

  async get(o?: CredentialRequestOptions): Promise<Credential> {
    const p = o!.publicKey!;
    this.prompt();
    const held = this.held.find((h) => h.rpId === p.rpId);
    if (!held) throw named("NotAllowedError");
    const client = clientData("webauthn.get", p.challenge);
    // The domain's hash, then flags: present and verified, then a counter.
    const auth = Buffer.concat([
      createHash("sha256").update(held.rpId).digest(),
      Buffer.from([5, 0, 0, 0, 0]),
    ]);
    const signed = Buffer.concat([auth, createHash("sha256").update(Buffer.from(client)).digest()]);
    return credential(held.id, {
      clientDataJSON: client,
      authenticatorData: buffer(auth),
      signature: buffer(sign("sha256", signed, held.key)),
      userHandle: buffer(held.user),
    });
  }

  async signalUnknownCredential(o: { rpId: string; credentialId: string }): Promise<void> {
    const at = this.held.findIndex((h) => h.rpId === o.rpId && h.id.toString("base64url") === o.credentialId);
    if (at >= 0) this.held.splice(at, 1);
  }

  private prompt(): void {
    if (!this.cancelNext) return;
    this.cancelNext = false;
    throw named("NotAllowedError");
  }
}

function clientData(type: string, challenge: BufferSource): ArrayBuffer {
  const data = { type, challenge: bytes(challenge).toString("base64url"), origin: "https://sign-in.test" };
  return buffer(Buffer.from(JSON.stringify(data)));
}

function credential(id: Buffer, response: unknown): Credential {
  const c = { type: "public-key", id: id.toString("base64url"), rawId: buffer(id), response };
  return c as unknown as Credential;
}

function named(name: string): Error {
  return Object.assign(new Error(name), { name });
}
