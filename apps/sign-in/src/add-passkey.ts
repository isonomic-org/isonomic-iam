// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// Adding a passkey to the person signed in: made on the device, then handed
// to Privy. What the person is told says only what is known: once an answer
// was lost, the passkey may be there whatever happens after.

import { TEXT } from "./messages.ts";
import { type PasskeyAnswer, PasskeyError, type Passkeys } from "./passkey.ts";
import { type PrivyAuth, PrivyError, type PrivySession } from "./privy.ts";

/** How a try ended: there is one to use, it can be tried again, or the
 * sign-in on this page is over and no try can work. */
export type Added = { end: "added" } | { end: "again" | "over"; text: string };

export class AddPasskey {
  /** One the device made whose way to Privy was lost. */
  private sent: PasskeyAnswer | null = null;
  /** An answer was lost, and nothing since has said what became of it. */
  private unknown = false;

  private readonly privy: PrivyAuth;
  private readonly passkeys: Passkeys;
  constructor(privy: PrivyAuth, passkeys: Passkeys) {
    this.privy = privy;
    this.passkeys = passkeys;
  }

  async add(session: PrivySession): Promise<Added> {
    try {
      if (!(await this.sendAgain(session))) await this.makeOne(session);
      return { end: "added" };
    } catch (e) {
      // The device holds one for this person already, so there is one to use.
      if (e instanceof PasskeyError && e.problem === "exists") return { end: "added" };
      if (e instanceof PrivyError && e.problem === "signed_out") {
        return { end: "over", text: this.unknown ? TEXT.passkeyOverUnknown : TEXT.passkeyOver };
      }
      if (this.unknown) return { end: "again", text: TEXT.passkeyUnknown };
      return { end: "again", text: e instanceof Unusable ? TEXT.passkeyUnusable : TEXT.passkeyNotAdded };
    }
  }

  /** After a lost answer the same passkey is sent again. If that is refused,
   * it was taken the first time or is no longer good. False when a new one
   * has to be asked for: the device then refuses to make a second one. */
  private async sendAgain(session: PrivySession): Promise<boolean> {
    if (!this.sent) return false;
    try {
      await this.privy.linkPasskey(session, this.sent);
      return true;
    } catch (e) {
      if (!(e instanceof PrivyError && e.problem === "passkey_refused")) throw e;
      this.sent = null;
      return false;
    }
  }

  private async makeOne(session: PrivySession): Promise<void> {
    const made = await this.passkeys.create(await this.privy.passkeyLinkOptions(session));
    try {
      await this.privy.linkPasskey(session, made);
    } catch (e) {
      if (e instanceof PrivyError && e.problem === "unavailable") {
        this.sent = made;
        this.unknown = true;
        throw e;
      }
      // Privy did not take it, so it can never sign in: the device is told
      // to put it away.
      await this.passkeys.forget(made);
      if (e instanceof PrivyError && e.problem === "passkey_refused") throw new Unusable();
      throw e;
    }
  }
}

/** The device made a passkey and Privy refused it. */
class Unusable extends Error {}
