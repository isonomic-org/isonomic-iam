// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// A fake Privy over real HTTP: device authorization and token polling for
// the computer, email codes and sign-in with Ethereum for the page, and
// device_verify. It checks what the real one is documented to check.

import { createHash, createPublicKey, verify } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { recoverAddress } from "../../src/admission.ts";
import { TEST_PRIVY_APP_ID } from "../../src/config.ts";
import type { PasskeyAnswer } from "../../src/passkey.ts";

/** Checks a passkey's signature as WebAuthn says: over the authenticator's
 * data and the hash of the client's. */
function assertionHolds(a: PasskeyAnswer, publicKey: string): boolean {
  const part = (k: string) => Buffer.from(String(a.response[k]), "base64url");
  const key = createPublicKey({ key: Buffer.from(publicKey, "base64url"), format: "der", type: "spki" });
  const signed = Buffer.concat([
    part("authenticator_data"),
    createHash("sha256").update(part("client_data_json")).digest(),
  ]);
  return verify("sha256", signed, key, part("signature"));
}

type DeviceStatus = "pending" | "approved" | "denied";

interface DeviceGrant {
  deviceCode: string;
  userCode: string;
  expiresAt: number;
  status: DeviceStatus;
  approver?: string;
}

export interface Clock {
  now: number;
}

export class FakePrivy {
  readonly grants = new Map<string, DeviceGrant>(); // by user code
  readonly emailCodes = new Map<string, string>();
  readonly verifyCalls: { userCode: string; action: string; user: string }[] = [];
  /** Answers the next device_verify with a server error. */
  failNextVerify = false;
  /** Does what the next device_verify asks, but answers with an error. */
  loseNextVerify = false;
  /** Passkeys by credential id, with the user each belongs to. */
  readonly passkeys = new Map<string, { user: string; publicKey: string }>();
  /** Another domain answered in place of the one asked for. */
  wrongDomain = false;
  /** Leaves the domain out of its answers. */
  noDomain = false;
  /** Accounts linked to a user besides the one they signed in with. */
  readonly linked = new Map<string, Record<string, unknown>[]>();
  /** Adds the next passkey, but answers with an error. */
  loseNextLink = false;
  /** Refuses the next passkey. */
  refuseNextLink = false;
  private readonly challenges = new Set<string>();
  private readonly tokens = new Map<string, string>(); // token -> user id
  private readonly nonces = new Set<string>();
  private server: Server | null = null;
  private n = 0;
  base = "";

  readonly clock: Clock;
  readonly pageUrl: string;
  constructor(clock: Clock, pageUrl: string) {
    this.clock = clock;
    this.pageUrl = pageUrl;
  }

  /** Signs everyone out: no token given so far is good any more. */
  endSessions(): void {
    this.tokens.clear();
  }

  async start(): Promise<void> {
    this.server = createServer((req, res) => void this.handle(req, res));
    await new Promise<void>((r) => this.server!.listen(0, "127.0.0.1", r));
    this.base = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }

  async stop(): Promise<void> {
    await new Promise<void>((r) => this.server?.close(() => r()));
  }

  /** Makes a grant's code expire now. */
  expire(userCode: string): void {
    this.grants.get(userCode)!.expiresAt = this.clock.now;
  }

  private next(prefix: string): string {
    this.n += 1;
    return `${prefix}${this.n.toString().padStart(4, "0")}`;
  }

  private challenge(): string {
    const c = Buffer.from(this.next("challenge")).toString("base64url");
    this.challenges.add(c);
    return c;
  }

  private rpId(body: Record<string, unknown>): string | undefined {
    if (this.noDomain) return undefined;
    return this.wrongDomain ? "elsewhere.test" : new URL(String(body.relying_party)).hostname;
  }

  /** Each challenge is good for one answer. */
  private spend(a: PasskeyAnswer): boolean {
    const data = JSON.parse(Buffer.from(String(a.response.client_data_json), "base64url").toString());
    return this.challenges.delete(data.challenge);
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (req.method !== "POST") return send(405, { error: "method" });
    if (req.headers["privy-app-id"] !== TEST_PRIVY_APP_ID) return send(403, { error: "app" });
    let body: Record<string, unknown>;
    try {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
    } catch {
      return send(400, { error: "invalid_request" });
    }
    const auth = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
    const user = auth ? this.tokens.get(auth) : undefined;
    const login = (userId: string) => {
      const token = this.next("tok-");
      this.tokens.set(token, userId);
      send(200, {
        user: {
          id: userId,
          linked_accounts: [
            userId.startsWith("did:privy:email:")
              ? { type: "email", address: userId.slice("did:privy:email:".length) }
              : { type: "wallet", address: userId.slice("did:privy:wallet:".length) },
            ...(this.linked.get(userId) ?? []),
            ...[...this.passkeys]
              .filter(([, p]) => p.user === userId)
              .map(([id, p]) => ({ type: "passkey", credential_id: id, public_key: p.publicKey })),
          ],
        },
        token,
        privy_access_token: token,
        refresh_token: "r",
        identity_token: "i",
      });
    };

    switch (req.url) {
      case "/api/oauth/v2/device_authorization": {
        const userCode = this.next("WXYZ-");
        const grant: DeviceGrant = {
          deviceCode: this.next("dev-"),
          userCode,
          expiresAt: this.clock.now + 600,
          status: "pending",
        };
        this.grants.set(userCode, grant);
        return send(200, {
          device_code: grant.deviceCode,
          user_code: userCode,
          verification_uri: this.pageUrl,
          verification_uri_complete: `${this.pageUrl}?user_code=${userCode}`,
          expires_in: 600,
          interval: 5,
        });
      }
      case "/api/oauth/v2/token": {
        const g = [...this.grants.values()].find((x) => x.deviceCode === body.device_code);
        if (body.grant_type !== "device_code" || !g) return send(400, { error: "invalid_grant" });
        if (g.expiresAt <= this.clock.now) return send(400, { error: "expired_token" });
        if (g.status === "denied") return send(400, { error: "access_denied" });
        if (g.status === "pending") return send(400, { error: "authorization_pending" });
        return send(200, {
          access_token: `agent-${g.approver}`,
          token_type: "Bearer",
          expires_in: 900,
          refresh_token: "rt",
        });
      }
      case "/api/v1/passwordless/init": {
        if (typeof body.email !== "string") return send(400, { error: "email" });
        this.emailCodes.set(body.email, String(100000 + this.n++));
        return send(200, { success: true });
      }
      case "/api/v1/passwordless/authenticate": {
        const expected = this.emailCodes.get(String(body.email));
        if (!expected || body.code !== expected) return send(422, { error: "invalid_code" });
        this.emailCodes.delete(String(body.email));
        return login(`did:privy:email:${String(body.email)}`);
      }
      case "/api/v1/siwe/init": {
        const nonce = this.next("nonce");
        this.nonces.add(nonce);
        return send(200, { nonce, address: body.address });
      }
      case "/api/v1/siwe/authenticate": {
        const message = String(body.message);
        const nonce = /\nNonce: (\S+)\n/.exec(message)?.[1];
        const address = message.split("\n")[1]?.toLowerCase();
        if (!nonce || !this.nonces.delete(nonce) || !address) return send(400, { error: "nonce" });
        let signer: string;
        try {
          signer = recoverAddress(personalHash(message), String(body.signature));
        } catch {
          return send(400, { error: "signature" });
        }
        if (signer !== address) return send(400, { error: "signature" });
        return login(`did:privy:wallet:${address}`);
      }
      case "/api/v1/passkeys/link/init": {
        if (!user) return send(401, { error: "unauthorized" });
        const mine = [...this.passkeys].filter(([, p]) => p.user === user);
        return send(200, {
          options: {
            challenge: this.challenge(),
            rp: { id: this.rpId(body), name: "Isonomic" },
            user: { id: Buffer.from(user).toString("base64url"), name: user, display_name: user },
            pub_key_cred_params: [{ type: "public-key", alg: -7 }],
            exclude_credentials: mine.map(([id]) => ({ type: "public-key", id })),
            timeout: 60000,
          },
        });
      }
      case "/api/v1/passkeys/link": {
        if (!user) return send(401, { error: "unauthorized" });
        const a = body.authenticator_response as PasskeyAnswer;
        if (!this.spend(a) || this.refuseNextLink) {
          this.refuseNextLink = false;
          return send(400, { error: "challenge" });
        }
        this.passkeys.set(a.id, { user, publicKey: String(a.response.public_key) });
        if (this.loseNextLink) {
          this.loseNextLink = false;
          return send(503, { error: "unavailable" });
        }
        return send(200, { success: true });
      }
      case "/api/v1/passkeys/authenticate/init":
        return send(200, { options: { challenge: this.challenge(), rp_id: this.rpId(body) } });
      case "/api/v1/passkeys/authenticate": {
        const a = body.authenticator_response as PasskeyAnswer;
        const held = this.passkeys.get(a.id);
        if (!held || !this.spend(a) || !assertionHolds(a, held.publicKey)) {
          return send(422, { error: "passkey" });
        }
        return login(held.user);
      }
      case "/api/oauth/v2/device_verify": {
        if (!user) return send(401, { error: "unauthorized" });
        if (this.failNextVerify) {
          this.failNextVerify = false;
          return send(503, { error: "unavailable" });
        }
        const g = this.grants.get(String(body.user_code));
        const action = body.action;
        this.verifyCalls.push({ userCode: String(body.user_code), action: String(action), user });
        if (action !== "approve" && action !== "deny") return send(400, { error: "invalid_request" });
        if (g?.status !== "pending" || g.expiresAt <= this.clock.now) {
          return send(400, { error: "invalid_user_code" });
        }
        g.status = action === "approve" ? "approved" : "denied";
        g.approver = user;
        if (this.loseNextVerify) {
          this.loseNextVerify = false;
          return send(503, { error: "unavailable" });
        }
        return send(200, { success: true });
      }
      default:
        return send(404, { error: "not_found" });
    }
  }
}

export function personalHash(message: string): Uint8Array {
  const bytes = new TextEncoder().encode(message);
  const head = new TextEncoder().encode(`\x19Ethereum Signed Message:\n${bytes.length}`);
  const all = new Uint8Array(head.length + bytes.length);
  all.set(head);
  all.set(bytes, head.length);
  return keccak_256(all);
}
