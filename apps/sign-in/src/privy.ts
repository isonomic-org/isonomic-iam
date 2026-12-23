// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// Signing in to Privy and answering a computer's device authorization.
//
// The computer asks Privy for a device code and polls for its token; this
// page only signs the person in and calls `device_verify` with the user
// code, once the person has clicked Approve or Deny. The person's access
// token is kept in memory for this page and never stored or put in a link.

import type { Config } from "./config.ts";
import type { CreateOptions, GetOptions, PasskeyAnswer } from "./passkey.ts";

export interface PrivySession {
  userId: string;
  accessToken: string;
  /** The person's email address, if they sign in with one. */
  email?: string;
  /** A wallet of the person's own is linked, one Privy holds no key for. */
  ownWallet: boolean;
  /** The person already has a passkey. */
  hasPasskey: boolean;
}

export type VerifyAction = "approve" | "deny";

export type PrivyProblem =
  | "code_not_valid" // device_verify refused the user code: wrong, used or expired
  | "email_code_wrong" // the email code did not sign in
  | "wallet_refused" // the wallet's sign-in message was not accepted
  | "passkey_refused" // the passkey was not accepted, or could not be added
  | "signed_out" // the access token was not accepted
  | "unavailable"; // anything else: network, server

export class PrivyError extends Error {
  readonly problem: PrivyProblem;
  readonly status: number | undefined;
  constructor(problem: PrivyProblem, status?: number) {
    super(status === undefined ? problem : `${problem} (HTTP ${status})`);
    this.problem = problem;
    this.status = status;
  }
}

export interface PrivyAuth {
  sendEmailCode(email: string): Promise<void>;
  loginWithEmailCode(email: string, code: string): Promise<PrivySession>;
  /** A nonce for a sign-in-with-Ethereum message. */
  siweNonce(address: string): Promise<string>;
  loginWithSiwe(message: string, signature: string, chainId: number): Promise<PrivySession>;
  /** What the browser needs to make a passkey for the signed-in person. */
  passkeyLinkOptions(session: PrivySession): Promise<CreateOptions>;
  /** Adds the passkey to the signed-in person. */
  linkPasskey(session: PrivySession, answer: PasskeyAnswer): Promise<void>;
  /** What the browser needs to sign in with a passkey. */
  passkeyLoginOptions(): Promise<GetOptions>;
  /** Signs in a person who has the passkey. It never makes a new one. */
  loginWithPasskey(challenge: string, answer: PasskeyAnswer): Promise<PrivySession>;
  deviceVerify(session: PrivySession, userCode: string, action: VerifyAction): Promise<void>;
}

type PrivyConfig = Pick<Config, "privyAppId" | "privyClientId" | "privyBaseUrl" | "passkeyDomain">;

/** Privy over HTTP. */
export class HttpPrivy implements PrivyAuth {
  private readonly config: PrivyConfig;
  private readonly fetcher: typeof fetch;
  constructor(config: PrivyConfig, fetcher: typeof fetch = (...a) => fetch(...a)) {
    this.config = config;
    this.fetcher = fetcher;
  }

  async sendEmailCode(email: string): Promise<void> {
    await this.post("/api/v1/passwordless/init", { email }, undefined, "unavailable");
  }

  async loginWithEmailCode(email: string, code: string): Promise<PrivySession> {
    const body = { email, code, mode: "login-or-sign-up" };
    return session(await this.post("/api/v1/passwordless/authenticate", body, undefined, "email_code_wrong"));
  }

  async siweNonce(address: string): Promise<string> {
    const r = await this.post("/api/v1/siwe/init", { address }, undefined, "unavailable");
    if (typeof r.nonce !== "string") throw new PrivyError("unavailable");
    return r.nonce;
  }

  async loginWithSiwe(message: string, signature: string, chainId: number): Promise<PrivySession> {
    const body = {
      message,
      signature,
      chainId: `eip155:${chainId}`,
      walletClientType: null,
      connectorType: "injected",
      mode: "login-or-sign-up",
    };
    return session(await this.post("/api/v1/siwe/authenticate", body, undefined, "wallet_refused"));
  }

  async passkeyLinkOptions(s: PrivySession): Promise<CreateOptions> {
    const r = await this.post("/api/v1/passkeys/link/init", this.party(), s, "passkey_refused");
    const o = r.options as CreateOptions | undefined;
    if (typeof o?.challenge !== "string" || !o.rp || !o.user || !Array.isArray(o.pub_key_cred_params)) {
      throw new PrivyError("unavailable");
    }
    return o;
  }

  async linkPasskey(s: PrivySession, answer: PasskeyAnswer): Promise<void> {
    const body = { ...this.party(), authenticator_response: answer };
    await this.post("/api/v1/passkeys/link", body, s, "passkey_refused");
  }

  async passkeyLoginOptions(): Promise<GetOptions> {
    const r = await this.post(
      "/api/v1/passkeys/authenticate/init",
      this.party(),
      undefined,
      "passkey_refused",
    );
    const o = r.options as GetOptions | undefined;
    if (typeof o?.challenge !== "string") throw new PrivyError("unavailable");
    return o;
  }

  async loginWithPasskey(challenge: string, answer: PasskeyAnswer): Promise<PrivySession> {
    const body = { ...this.party(), challenge, authenticator_response: answer };
    const r = await this.post("/api/v1/passkeys/authenticate", body, undefined, "passkey_refused");
    return session(r);
  }

  /** The domain asked for, on every passkey call. */
  private party(): { relying_party: string } {
    return { relying_party: `https://${this.config.passkeyDomain}` };
  }

  async deviceVerify(s: PrivySession, userCode: string, action: VerifyAction): Promise<void> {
    await this.post("/api/oauth/v2/device_verify", { user_code: userCode, action }, s, "code_not_valid");
  }

  private async post(
    path: string,
    body: unknown,
    s: PrivySession | undefined,
    on4xx: PrivyProblem,
  ): Promise<Record<string, unknown>> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "privy-app-id": this.config.privyAppId,
    };
    if (this.config.privyClientId) headers["privy-client-id"] = this.config.privyClientId;
    if (s) headers.Authorization = `Bearer ${s.accessToken}`;
    let res: Response;
    try {
      res = await this.fetcher(this.config.privyBaseUrl + path, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        credentials: "omit",
      });
    } catch {
      throw new PrivyError("unavailable");
    }
    if (res.status === 401) throw new PrivyError("signed_out", 401);
    // Only these say something about what was sent. A rate limit or a
    // timeout does not make a good code bad.
    if ([400, 404, 409, 410, 422].includes(res.status)) throw new PrivyError(on4xx, res.status);
    if (!res.ok) throw new PrivyError("unavailable", res.status);
    // The connection can drop while the answer is read: that is a lost
    // answer like any other.
    const text = await res.text().catch(() => {
      throw new PrivyError("unavailable", res.status);
    });
    if (!text) return {};
    try {
      const v: unknown = JSON.parse(text);
      return typeof v === "object" && v !== null ? (v as Record<string, unknown>) : {};
    } catch {
      throw new PrivyError("unavailable", res.status);
    }
  }
}

function session(r: Record<string, unknown>): PrivySession {
  const user = r.user as Record<string, unknown> | undefined;
  const token = r.privy_access_token ?? r.token;
  if (typeof user?.id !== "string" || typeof token !== "string") throw new PrivyError("unavailable");
  const linked = (Array.isArray(user.linked_accounts) ? user.linked_accounts : []) as Record<
    string,
    unknown
  >[];
  const email = linked.find((a) => a?.type === "email")?.address;
  return {
    userId: user.id,
    accessToken: token,
    ...(typeof email === "string" ? { email } : {}),
    // Privy's own wallets say so. A smart wallet is a type of its own and
    // stands on one of the wallets listed here.
    ownWallet: linked.some((a) => a?.type === "wallet" && a.connector_type !== "embedded"),
    hasPasskey: linked.some((a) => a?.type === "passkey"),
  };
}
