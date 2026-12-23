// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// A wallet in the browser, with a real secp256k1 key, that can be told to
// decline or to sign with another key.

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import type { Address } from "../../src/address.ts";
import { addressOfPublicKey, eip712Hash } from "../../src/admission.ts";
import type { Eip1193Provider } from "../../src/wallet.ts";
import { personalHash } from "./privy-server.ts";

export class FakeWallet implements Eip1193Provider {
  readonly address: Address;
  readonly calls: string[] = [];
  /** Declines the next typed-data signature, as a person pressing Cancel. */
  declineTypedData = false;
  declineConnect = false;
  /** Runs while the person is looking at the typed data. */
  whileSigning: () => void | Promise<void> = () => {};
  chainId = "0x7a69";
  /** Does not know any other chain. */
  cannotSwitch = false;
  /** Signs typed data with this key instead of its own. */
  typedDataKey: Uint8Array | null = null;
  lastTypedData: Record<string, unknown> | null = null;

  readonly secret: Uint8Array;
  constructor(secret: Uint8Array = secp256k1.utils.randomSecretKey()) {
    this.secret = secret;
    this.address = addressOfPublicKey(secp256k1.getPublicKey(secret));
  }

  async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
    this.calls.push(method);
    switch (method) {
      case "eth_requestAccounts":
        if (this.declineConnect) throw { code: 4001, message: "User rejected the request." };
        return [this.address];
      case "eth_chainId":
        return this.chainId;
      case "wallet_switchEthereumChain":
        if (this.cannotSwitch) throw { code: 4902, message: "Unrecognized chain ID." };
        this.chainId = (params[0] as { chainId: string }).chainId;
        return null;
      case "personal_sign": {
        const msg = new TextDecoder().decode(hexToBytes(String(params[0]).slice(2)));
        return sign(personalHash(msg), this.secret);
      }
      case "eth_signTypedData_v4": {
        if (String(params[0]).toLowerCase() !== this.address) throw { code: 4100, message: "Unauthorized" };
        if (this.declineTypedData) throw { code: 4001, message: "User rejected the request." };
        const t = JSON.parse(String(params[1]));
        this.lastTypedData = t;
        // As real wallets do: typed data for another chain is refused.
        if (BigInt(t.domain.chainId) !== BigInt(this.chainId))
          throw { code: -32603, message: "Chain mismatch" };
        await this.whileSigning();
        return sign(
          eip712Hash(t.types, t.primaryType, t.domain, t.message),
          this.typedDataKey ?? this.secret,
        );
      }
      default:
        throw { code: 4200, message: "Unsupported method" };
    }
  }
}

function sign(hash: Uint8Array, secret: Uint8Array): string {
  const rec = secp256k1.sign(hash, secret, { prehash: false, format: "recovered" });
  return `0x${bytesToHex(rec.subarray(1))}${(27 + rec[0]!).toString(16)}`;
}
