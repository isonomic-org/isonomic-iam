// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The relay's two calls over HTTP, as `HttpRelay` in `src/relay.ts` makes
// them. It writes down nothing about who asked for what and sets no cookie.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { bytesToHex } from "@noble/hashes/utils.js";
import { isAddress, normalizeAddress } from "../src/address.ts";
import type { Admissions, Outcome } from "./admissions.ts";
import { ChainError } from "./chain.ts";
import { Limit } from "./limit.ts";
import { readSubmission } from "./read.ts";

export interface ServerConfig {
  /** The origins of the pages that may call from a browser. */
  origins: string[];
  /** Unix seconds. */
  now: () => number;
  /** Calls one client may make in a minute. */
  callsPerMinute: number;
  /** Who is calling. Behind a proxy this has to come from the proxy; the
   * default is the other end of the connection. */
  client?: (req: IncomingMessage) => string;
}

const MAX_BODY = 8192;

/** A 4xx other than 408 and 429 tells the page the admission was not taken
 * and will not be. Anything less certain is 429 or 503. */
const STATUS: Record<Outcome, number> = {
  taken: 200,
  wrong_contract: 400,
  bad_signature: 400,
  bad_encryption_key: 400,
  expired: 410,
  refused: 409,
  busy: 429,
  unavailable: 503,
};

export function relayServer(admissions: Admissions, config: ServerConfig): Server {
  const calls = new Limit(config.callsPerMinute, 60, config.now);
  const client = config.client ?? ((req) => req.socket.remoteAddress ?? "");

  async function answer(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const [path, query] = (req.url ?? "/").split("?", 2);
    const allowed = path === "/v1/accounts" ? "GET" : path === "/v1/admissions" ? "POST" : null;
    if (!allowed) return send(res, 404, { error: "not_found" });
    if (req.method === "OPTIONS") {
      res.setHeader("Access-Control-Allow-Methods", allowed);
      res.setHeader("Access-Control-Allow-Headers", "Content-Type");
      res.setHeader("Access-Control-Max-Age", "600");
      return send(res, 204);
    }
    if (req.method !== allowed) {
      res.setHeader("Allow", allowed);
      return send(res, 405, { error: "method_not_allowed" });
    }
    if (!calls.allow(client(req))) return send(res, 429, { error: "too_many" });

    if (allowed === "GET") {
      const wallet = new URLSearchParams(query).get("wallet");
      if (!isAddress(wallet)) return send(res, 400, { error: "bad_wallet" });
      const accounts = await admissions.accounts(normalizeAddress(wallet));
      return send(res, 200, {
        accounts: accounts.map((a) => ({
          account: a.account,
          wallet: a.wallet,
          genesis: `0x${bytesToHex(a.genesis)}`,
          next_sequence: a.nextSequence.toString(),
        })),
      });
    }

    // A browser asks first before it sends this type to another origin.
    if (!/^application\/json\s*(;|$)/i.test(req.headers["content-type"] ?? "")) {
      return send(res, 415, { error: "not_json" });
    }
    const body = await readBody(req);
    if (body === null) {
      res.setHeader("Connection", "close");
      return send(res, 413, { error: "too_large" });
    }
    const signed = readSubmission(parse(body));
    if (!signed) return send(res, 400, { error: "malformed" });
    const outcome = await admissions.submit(signed);
    return send(res, STATUS[outcome], outcome === "taken" ? { taken: true } : { error: outcome });
  }

  return createServer((req, res) => {
    const origin = req.headers.origin;
    res.setHeader("Vary", "Origin");
    res.setHeader("Cache-Control", "no-store");
    if (origin !== undefined && config.origins.includes(origin)) {
      res.setHeader("Access-Control-Allow-Origin", origin);
    }
    answer(req, res).catch((e) => {
      if (!(e instanceof ChainError)) console.error("relay: a call failed", e);
      if (res.headersSent) res.destroy();
      else send(res, 503, { error: "unavailable" });
    });
  });
}

function send(res: ServerResponse, status: number, body?: unknown): void {
  res.statusCode = status;
  if (body === undefined) {
    res.end();
    return;
  }
  res.setHeader("Content-Type", "application/json");
  res.end(JSON.stringify(body));
}

/** The body, or null when it is longer than any admission. */
async function readBody(req: IncomingMessage): Promise<string | null> {
  const parts: Buffer[] = [];
  let length = 0;
  for await (const part of req as AsyncIterable<Buffer>) {
    length += part.length;
    if (length > MAX_BODY) return null;
    parts.push(part);
  }
  return Buffer.concat(parts).toString("utf8");
}

function parse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}
