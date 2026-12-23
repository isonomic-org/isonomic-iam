// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// A passkey in the browser (WebAuthn): making one after a sign-in, and
// signing in with it later. A passkey is always bound to the domain in the
// configuration, never to whatever a server answers: that domain is what
// lets it outlive the sign-in service.

import { fromBase64Url, toBase64Url } from "./request.ts";

export type PasskeyProblem =
  | "cancelled" // the person closed the browser's prompt, or it ran out
  | "exists" // this device already holds a passkey for the account
  | "wrong_domain" // the service asked for another domain than ours
  | "failed"; // anything else

export class PasskeyError extends Error {
  readonly problem: PasskeyProblem;
  constructor(problem: PasskeyProblem) {
    super(problem);
    this.problem = problem;
  }
}

/** The options for making a passkey, as Privy sends them. */
export interface CreateOptions {
  challenge: string;
  rp: { id?: string; name: string };
  user: { id: string; name: string; display_name: string };
  pub_key_cred_params: { type: "public-key"; alg: number }[];
  exclude_credentials?: { id: string }[];
  timeout?: number;
}

/** The options for signing in with one. */
export interface GetOptions {
  challenge: string;
  rp_id?: string;
  allow_credentials?: { id: string }[];
  timeout?: number;
}

/** What the browser answered, in the form Privy takes. */
export interface PasskeyAnswer {
  type: "public-key";
  id: string;
  raw_id: string;
  authenticator_attachment?: string;
  client_extension_results: Record<string, never>;
  response: Record<string, unknown>;
}

export type Credentials = Pick<CredentialsContainer, "create" | "get">;

export class Passkeys {
  private readonly credentials: Credentials | undefined;
  /** The domain every passkey is bound to. */
  readonly domain: string | undefined;
  constructor(credentials: Credentials | undefined, domain: string | undefined) {
    this.credentials = credentials;
    this.domain = domain;
  }

  /** The browser can make passkeys and a domain is set for them. */
  get available(): boolean {
    return this.credentials !== undefined && this.domain !== undefined;
  }

  /** Makes a passkey. It is one the device can find by itself, and it asks
   * for the person's fingerprint, face or passcode each time. */
  async create(o: CreateOptions): Promise<PasskeyAnswer> {
    const rpId = this.checked(o.rp.id);
    const made = await this.ask((c) =>
      c.create({
        publicKey: {
          challenge: fromBase64Url(o.challenge),
          rp: { id: rpId, name: o.rp.name },
          user: {
            id: fromBase64Url(o.user.id),
            name: o.user.name,
            displayName: o.user.display_name,
          },
          pubKeyCredParams: o.pub_key_cred_params,
          excludeCredentials: descriptors(o.exclude_credentials),
          authenticatorSelection: {
            residentKey: "required",
            requireResidentKey: true,
            userVerification: "required",
          },
          attestation: "none",
          ...(o.timeout ? { timeout: o.timeout } : {}),
        },
      }),
    );
    const r = made.response as AuthenticatorAttestationResponse;
    const key = r.getPublicKey?.();
    return answer(made, {
      client_data_json: b64(r.clientDataJSON),
      attestation_object: b64(r.attestationObject),
      ...(r.getTransports ? { transports: r.getTransports() } : {}),
      ...(key ? { public_key: b64(key), public_key_algorithm: r.getPublicKeyAlgorithm() } : {}),
    });
  }

  /** Asks for a passkey the person already has. */
  async get(o: GetOptions): Promise<PasskeyAnswer> {
    const rpId = this.checked(o.rp_id);
    const got = await this.ask((c) =>
      c.get({
        publicKey: {
          challenge: fromBase64Url(o.challenge),
          rpId,
          allowCredentials: descriptors(o.allow_credentials),
          userVerification: "required",
          ...(o.timeout ? { timeout: o.timeout } : {}),
        },
      }),
    );
    const r = got.response as AuthenticatorAssertionResponse;
    return answer(got, {
      client_data_json: b64(r.clientDataJSON),
      authenticator_data: b64(r.authenticatorData),
      signature: b64(r.signature),
      ...(r.userHandle ? { user_handle: b64(r.userHandle) } : {}),
    });
  }

  /** Our domain, whether the service left it out or named it. */
  private checked(asked: string | undefined): string {
    if (!this.domain || (asked !== undefined && asked !== this.domain)) {
      throw new PasskeyError("wrong_domain");
    }
    return this.domain;
  }

  private async ask(f: (c: Credentials) => Promise<Credential | null>): Promise<PublicKeyCredential> {
    if (!this.credentials) throw new PasskeyError("failed");
    let c: Credential | null;
    try {
      c = await f(this.credentials);
    } catch (e) {
      const name = (e as { name?: unknown } | null)?.name;
      if (name === "NotAllowedError" || name === "AbortError") throw new PasskeyError("cancelled");
      if (name === "InvalidStateError") throw new PasskeyError("exists");
      throw new PasskeyError("failed");
    }
    if (c?.type !== "public-key") throw new PasskeyError("failed");
    return c as PublicKeyCredential;
  }
}

function descriptors(list: { id: string }[] | undefined): PublicKeyCredentialDescriptor[] {
  return (list ?? []).map((c) => ({ type: "public-key", id: fromBase64Url(c.id) }));
}

function b64(v: ArrayBuffer): string {
  return toBase64Url(new Uint8Array(v));
}

function answer(c: PublicKeyCredential, response: Record<string, unknown>): PasskeyAnswer {
  return {
    type: "public-key",
    id: c.id,
    raw_id: b64(c.rawId),
    ...(c.authenticatorAttachment ? { authenticator_attachment: c.authenticatorAttachment } : {}),
    client_extension_results: {},
    response,
  };
}
