// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// A wallet in the browser, through the standard provider interface
// (EIP-1193), and the sign-in-with-Ethereum message (EIP-4361).

import { type Address, checksumAddress, isAddress, normalizeAddress } from "./address.ts";
import { type Admission, typedData } from "./admission.ts";

export interface Eip1193Provider {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
}

export type WalletProblem =
  | "none" // no wallet in this browser
  | "cancelled" // the person declined in the wallet
  | "wrong_chain" // the wallet is on another chain and did not switch
  | "failed"; // the wallet answered with something else

export class WalletError extends Error {
  readonly problem: WalletProblem;
  constructor(problem: WalletProblem) {
    super(problem);
    this.problem = problem;
  }
}

export class Wallet {
  private readonly provider: Eip1193Provider | undefined;
  constructor(provider: Eip1193Provider | undefined) {
    this.provider = provider;
  }

  get present(): boolean {
    return this.provider !== undefined;
  }

  /** Asks the wallet to connect and returns the address it chose. */
  async connect(): Promise<Address> {
    const accounts = await this.call("eth_requestAccounts", []);
    if (!Array.isArray(accounts) || !isAddress(accounts[0])) throw new WalletError("failed");
    return normalizeAddress(accounts[0]);
  }

  async personalSign(address: Address, message: string): Promise<string> {
    const hex = `0x${Array.from(new TextEncoder().encode(message), (b) => b.toString(16).padStart(2, "0")).join("")}`;
    return this.signature(await this.call("personal_sign", [hex, address]));
  }

  /** Asks for the one signature that admits the key. Wallets refuse typed
   * data for a chain they are not on, so it is asked to switch first. */
  async signAdmission(a: Admission): Promise<string> {
    await this.switchChain(a.chainId);
    const data = JSON.stringify(typedData(a));
    return this.signature(await this.call("eth_signTypedData_v4", [a.wallet, data]));
  }

  private async switchChain(chainId: bigint): Promise<void> {
    if (!this.provider) throw new WalletError("none");
    const wanted = `0x${chainId.toString(16)}`;
    const now = await this.call("eth_chainId", []);
    if (typeof now === "string" && BigInt(now) === chainId) return;
    try {
      await this.provider.request({ method: "wallet_switchEthereumChain", params: [{ chainId: wanted }] });
    } catch (e) {
      if ((e as { code?: unknown } | null)?.code === 4001) throw new WalletError("cancelled");
      throw new WalletError("wrong_chain");
    }
  }

  private signature(v: unknown): string {
    if (typeof v !== "string" || !/^0x[0-9a-fA-F]{130}$/.test(v)) throw new WalletError("failed");
    return v;
  }

  private async call(method: string, params: unknown[]): Promise<unknown> {
    if (!this.provider) throw new WalletError("none");
    try {
      return await this.provider.request({ method, params });
    } catch (e) {
      const code = (e as { code?: unknown } | null)?.code;
      // 4001: the person rejected the request (EIP-1193).
      if (code === 4001) throw new WalletError("cancelled");
      throw new WalletError("failed");
    }
  }
}

export interface SiweFields {
  domain: string;
  address: Address;
  uri: string;
  chainId: number;
  nonce: string;
  issuedAt: string;
}

export const SIWE_STATEMENT = "Sign in to Isonomic. This does not send a transaction or cost any fees.";

export function siweMessage(f: SiweFields): string {
  return [
    `${f.domain} wants you to sign in with your Ethereum account:`,
    checksumAddress(f.address),
    "",
    SIWE_STATEMENT,
    "",
    `URI: ${f.uri}`,
    "Version: 1",
    `Chain ID: ${f.chainId}`,
    `Nonce: ${f.nonce}`,
    `Issued At: ${f.issuedAt}`,
  ].join("\n");
}
