// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The sign-in page: one request from one computer, one person signing in,
// one explicit Approve or Deny, then back to the app.

import { AddPasskey } from "./add-passkey.ts";
import { type Address, checksumAddress } from "./address.ts";
import { type Admission, contractForm, recoverSigner, type SignedAdmission } from "./admission.ts";
import { type Config, isTestConfig } from "./config.ts";
import { h } from "./dom.ts";
import { TEXT } from "./messages.ts";
import { PasskeyError, type Passkeys } from "./passkey.ts";
import { type PrivyAuth, PrivyError, type PrivySession, type VerifyAction } from "./privy.ts";
import { type AccountChoice, DEADLINE_MARGIN_SECONDS, type Relay, RelayError } from "./relay.ts";
import { fingerprint, RequestError, readRequest, type SignInRequest, shortFingerprint } from "./request.ts";
import { siweMessage, type Wallet, WalletError } from "./wallet.ts";

export interface PageDeps {
  root: HTMLElement;
  url: URL;
  config: Config;
  privy: PrivyAuth;
  wallet: Wallet;
  relay: Relay;
  passkeys: Passkeys;
  /** Unix seconds. */
  now: () => number;
  /** Opens the app's link. */
  openLink: (href: string) => void;
  /** Whether the page is still in front, to tell if the link opened. */
  pageVisible: () => boolean;
  /** Waits, so the link has time to open. */
  wait: (ms: number) => Promise<void>;
}

/** How the person signed in. Account and wallet are separate even where
 * they are equal. */
type SignedIn =
  | { method: "email"; session: PrivySession; email: string }
  | {
      method: "wallet";
      session: PrivySession;
      wallet: Address;
      choices: AccountChoice[];
      chosen: AccountChoice;
    };

export const LINK_WAIT_MS = 1500;

export class SignInPage {
  private request: SignInRequest | null = null;
  private fp = "";
  private busy = false;
  /** The admission handed to the relay, and whether the relay said it took it.
   * From then on the account is settled: the key may be in it already. */
  private handed: { signed: SignedAdmission; taken: boolean } | null = null;
  /** An approval was sent to Privy and its answer was lost. */
  private approveUnknown = false;
  private readonly adding: AddPasskey;

  private readonly d: PageDeps;
  constructor(deps: PageDeps) {
    this.d = deps;
    this.adding = new AddPasskey(deps.privy, deps.passkeys);
  }

  async start(): Promise<void> {
    try {
      this.request = await readRequest(this.d.url, this.d.now());
    } catch (e) {
      const problem = e instanceof RequestError ? e.problem : "malformed";
      return this.problem(TEXT.request[problem]);
    }
    this.fp = shortFingerprint(await fingerprint(this.request.key));
    this.chooseMethod();
  }

  // --- screens ---

  private show(step: string, ...children: (Node | string | null | false | undefined)[]): void {
    this.d.root.dataset.step = step;
    this.d.root.replaceChildren(...children.filter((c): c is Node | string => !!c));
  }

  private problem(text: string): void {
    this.show("problem", h("h1", {}, TEXT.problemTitle), h("p", { role: "alert" }, text), this.keyWarning());
  }

  /** Said wherever a sign-in ends without the computer signed in, once the
   * key may be in the account: only the app can take it out again. */
  private keyWarning(): HTMLElement | null {
    return this.handed && h("p", { "data-field": "key-warning" }, TEXT.keyMayBeIn);
  }

  private asking(): HTMLElement {
    const r = this.request!;
    return h(
      "section",
      { class: "asking", "aria-label": TEXT.askingLabel },
      h("p", {}, TEXT.computerAsks),
      h(
        "dl",
        {},
        h("dt", {}, TEXT.computer),
        h("dd", { "data-field": "computer" }, r.computer),
        h("dt", {}, TEXT.code),
        h("dd", { "data-field": "user-code", class: "code" }, r.userCode),
        h("dt", {}, TEXT.key),
        h("dd", { "data-field": "key", class: "code" }, this.fp),
      ),
      h("p", { class: "hint" }, TEXT.compare),
    );
  }

  private chooseMethod(error?: string): void {
    this.show(
      "choose",
      h("h1", {}, TEXT.title),
      this.asking(),
      error && h("p", { role: "alert" }, error),
      isTestConfig(this.d.config) && h("p", { class: "warn" }, TEXT.testConfig),
      h(
        "button",
        { type: "button", "data-action": "email", onclick: () => this.emailStart() },
        TEXT.useEmail,
      ),
      h(
        "button",
        { type: "button", "data-action": "wallet", onclick: () => void this.walletStart() },
        TEXT.useWallet,
      ),
      this.d.passkeys.available &&
        h(
          "button",
          {
            type: "button",
            class: "quiet",
            "data-action": "passkey",
            onclick: () => void this.passkeyLogin(),
          },
          TEXT.usePasskey,
        ),
    );
  }

  private emailStart(error?: string): void {
    const input = h("input", {
      type: "email",
      name: "email",
      autocomplete: "email",
      required: true,
    }) as HTMLInputElement;
    const form = h(
      "form",
      {
        onsubmit: (e) => {
          e.preventDefault();
          void this.sendEmailCode(input.value.trim());
        },
      },
      h("label", {}, TEXT.emailLabel, input),
      h("button", { type: "submit", "data-action": "send-code" }, TEXT.sendCode),
    );
    this.show(
      "email",
      h("h1", {}, TEXT.title),
      this.asking(),
      error && h("p", { role: "alert" }, error),
      form,
      this.back(),
    );
  }

  private emailCode(email: string, error?: string): void {
    const input = h("input", {
      name: "code",
      inputmode: "numeric",
      autocomplete: "one-time-code",
      required: true,
    }) as HTMLInputElement;
    const form = h(
      "form",
      {
        onsubmit: (e) => {
          e.preventDefault();
          void this.emailLogin(email, input.value.trim());
        },
      },
      h("label", {}, TEXT.codeLabel(email), input),
      h("button", { type: "submit", "data-action": "sign-in" }, TEXT.signIn),
    );
    this.show(
      "email-code",
      h("h1", {}, TEXT.title),
      this.asking(),
      error && h("p", { role: "alert" }, error),
      form,
      this.back(),
    );
  }

  private back(): HTMLElement {
    return h(
      "button",
      { type: "button", class: "quiet", "data-action": "back", onclick: () => this.chooseMethod() },
      TEXT.back,
    );
  }

  private confirm(who: SignedIn, error?: string): void {
    const rows: HTMLElement[] = [];
    if (who.method === "email") {
      rows.push(h("dt", {}, TEXT.signedInAs), h("dd", { "data-field": "email" }, who.email));
    } else {
      rows.push(
        h("dt", {}, TEXT.wallet),
        h("dd", { "data-field": "wallet", class: "code" }, checksumAddress(who.wallet)),
        h("dt", {}, TEXT.account),
        h("dd", { "data-field": "account", class: "code" }, checksumAddress(who.chosen.account)),
      );
    }
    const picker =
      who.method === "wallet" && who.choices.length > 1 && !this.handed
        ? h(
            "fieldset",
            {},
            h("legend", {}, TEXT.whichAccount),
            ...who.choices.map((c, i) =>
              h(
                "label",
                {},
                h("input", {
                  type: "radio",
                  name: "account",
                  value: c.account,
                  checked: c === who.chosen,
                  "data-index": String(i),
                  onchange: () => this.confirm({ ...who, chosen: c }),
                }),
                c.label ? `${c.label} ` : "",
                h("span", { class: "code" }, checksumAddress(c.account)),
              ),
            ),
          )
        : null;
    this.show(
      "confirm",
      h("h1", {}, TEXT.confirmTitle),
      this.asking(),
      h("dl", {}, ...rows),
      picker,
      who.method === "wallet" &&
        h("p", { class: "hint" }, this.handed ? TEXT.alreadyAdmitted : TEXT.walletWillSign),
      error && h("p", { role: "alert" }, error),
      h(
        "button",
        { type: "button", "data-action": "approve", onclick: () => void this.approve(who) },
        TEXT.approve,
      ),
      h(
        "button",
        {
          type: "button",
          class: "quiet",
          "data-action": "deny",
          onclick: () => void this.verify(who, "deny"),
        },
        TEXT.deny,
      ),
    );
  }

  /** Offered once the computer is signed in, so nothing here can undo that.
   * Only to someone who has none yet and could sign in here with one. */
  private offerPasskey(session: PrivySession, error?: string): void {
    const button = (action: string, text: string, f: () => Promise<void>, cls = "") =>
      h(
        "button",
        { type: "button", class: cls, "data-action": action, onclick: () => void this.once(f) },
        text,
      );
    this.show(
      "passkey",
      h("h1", {}, TEXT.passkeyTitle),
      h("p", {}, TEXT.passkeyBody),
      error && h("p", { role: "alert" }, error),
      button("add-passkey", TEXT.passkeyAdd, () => this.addPasskey(session)),
      button("skip-passkey", TEXT.passkeySkip, () => this.finished(), "quiet"),
    );
  }

  /** The computer is signed in: back to the app. `note` says what else the
   * person should know. */
  private async finished(note?: string): Promise<void> {
    const said = () => note && h("p", { role: "alert" }, note);
    this.show("done", h("h1", {}, TEXT.doneTitle), said(), h("p", {}, TEXT.doneBody));
    this.d.openLink(this.d.config.returnUrl);
    await this.d.wait(LINK_WAIT_MS);
    if (!this.d.pageVisible()) return;
    this.show(
      "go-back",
      h("h1", {}, TEXT.doneTitle),
      said(),
      h("p", {}, TEXT.goBack),
      h("a", { href: this.d.config.returnUrl, "data-action": "open-app" }, TEXT.openApp),
    );
  }

  // --- steps ---

  private async once(f: () => Promise<void>): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    // Nothing on the page can be changed or pressed until the step is over, so
    // a click is never dropped unseen and what is shown is what is signed.
    // Every step ends by drawing the page again.
    this.d.root.setAttribute("aria-busy", "true");
    for (const el of this.d.root.querySelectorAll("button, input")) el.setAttribute("disabled", "");
    try {
      await f();
    } finally {
      this.busy = false;
      this.d.root.removeAttribute("aria-busy");
    }
  }

  private sendEmailCode(email: string): Promise<void> {
    return this.once(async () => {
      try {
        await this.d.privy.sendEmailCode(email);
        this.emailCode(email);
      } catch {
        this.emailStart(TEXT.unavailable);
      }
    });
  }

  private emailLogin(email: string, code: string): Promise<void> {
    return this.once(async () => {
      try {
        const session = await this.d.privy.loginWithEmailCode(email, code);
        this.confirm({ method: "email", session, email });
      } catch (e) {
        const wrong = e instanceof PrivyError && e.problem === "email_code_wrong";
        this.emailCode(email, wrong ? TEXT.emailCodeWrong : TEXT.unavailable);
      }
    });
  }

  private passkeyLogin(): Promise<void> {
    return this.once(async () => {
      try {
        const options = await this.d.privy.passkeyLoginOptions();
        const answer = await this.d.passkeys.get(options);
        const session = await this.d.privy.loginWithPasskey(options.challenge, answer);
        if (!session.email || !passkeyWorks(session)) return this.walletProblem(TEXT.passkeyNeedsWallet);
        this.confirm({ method: "email", session, email: session.email });
      } catch (e) {
        if (e instanceof PasskeyError && e.problem === "cancelled") {
          return this.chooseMethod(TEXT.passkeyCancelled);
        }
        const refused = e instanceof PrivyError && e.problem === "passkey_refused";
        this.chooseMethod(refused ? TEXT.passkeyRefused : TEXT.unavailable);
      }
    });
  }

  private async addPasskey(session: PrivySession): Promise<void> {
    const r = await this.adding.add(session);
    if (r.end === "again") return this.offerPasskey(session, r.text);
    await this.finished(r.end === "over" ? r.text : undefined);
  }

  private walletStart(): Promise<void> {
    return this.once(async () => {
      if (!this.d.wallet.present) return this.walletProblem(TEXT.noWallet);
      try {
        const wallet = await this.d.wallet.connect();
        const nonce = await this.d.privy.siweNonce(wallet);
        const message = siweMessage({
          domain: this.d.config.domain,
          address: wallet,
          uri: `https://${this.d.config.domain}`,
          chainId: this.d.config.chainId,
          nonce,
          issuedAt: new Date(this.d.now() * 1000).toISOString(),
        });
        const signature = await this.d.wallet.personalSign(wallet, message);
        const session = await this.d.privy.loginWithSiwe(message, signature, this.d.config.chainId);
        await this.chooseAccount(session, wallet);
      } catch (e) {
        this.walletProblem(walletText(e));
      }
    });
  }

  /** Asks the relay which accounts the wallet can admit keys to. If the relay
   * cannot be reached, it can be asked again without a new sign-in. After a
   * refusal, `refused` is the account it was for: it stays chosen, and the
   * page says so. */
  private async chooseAccount(session: PrivySession, wallet: Address, refused?: Address): Promise<void> {
    let all: AccountChoice[];
    try {
      all = await this.d.relay.accounts(wallet);
    } catch {
      return this.walletProblem(TEXT.unavailable, () =>
        this.once(() => this.chooseAccount(session, wallet, refused)),
      );
    }
    // An account's first admission fixes its identity for good, and the
    // relay's word is not enough for that: only accounts already opened are
    // offered. For those the contract refuses any other identity.
    const choices = all.filter((c) => c.wallet === wallet && c.nextSequence > 0n);
    if (choices.length === 0) return this.walletProblem(TEXT.noAccount);
    const chosen = choices.find((c) => c.account === refused) ?? choices[0]!;
    this.confirm({ method: "wallet", session, wallet, choices, chosen }, refused && TEXT.relayRefused);
  }

  private walletProblem(text: string, retry?: () => Promise<void>): void {
    this.show(
      "wallet-problem",
      h("h1", {}, TEXT.title),
      this.asking(),
      h("p", { role: "alert" }, text),
      retry &&
        h("button", { type: "button", "data-action": "retry", onclick: () => void retry() }, TEXT.retry),
      this.back(),
    );
  }

  private approve(who: SignedIn): Promise<void> {
    return this.once(async () => {
      // The page may have been open a while: nothing is signed for a request
      // that has expired since.
      if (this.expired()) return this.ended(TEXT.request.expired);
      if (who.method === "wallet" && !this.handed?.taken) {
        try {
          if (!(await this.admit(who))) return this.ended(TEXT.request.expired);
        } catch (e) {
          // The account may have moved on since it was read, so what was
          // signed was out of date: read it again before the next try.
          if (e instanceof RelayError && e.problem === "refused") {
            return this.chooseAccount(who.session, who.wallet, who.chosen.account);
          }
          return this.confirm(who, walletText(e));
        }
      }
      await this.verifyNow(who, "approve");
    });
  }

  /** The sign-in is over with no approval confirmed. One whose answer was
   * lost may have gone through, so the person looks at the computer. */
  private ended(text: string): void {
    this.problem(this.approveUnknown ? TEXT.maybeSignedIn : text);
  }

  private expired(): boolean {
    return this.request!.expires <= this.d.now();
  }

  /** Gets the wallet's signature admitting the computer's key, checks who
   * signed, and hands it to the relay. After a lost answer the same one is
   * handed again or, once near its deadline, taken as in if the account
   * moved past its number, else one is signed afresh for that number, so
   * only one lands. False when too near the request's end to hand over. */
  private async admit(who: Extract<SignedIn, { method: "wallet" }>): Promise<boolean> {
    const late = (deadline: bigint) => deadline < BigInt(this.d.now() + DEADLINE_MARGIN_SECONDS);
    const lost = this.handed;
    const stale = !!lost && late(lost.signed.admission.deadline);
    if (stale && (await this.numberUsed(who, lost.signed.admission))) {
      lost.taken = true;
      return true;
    }
    if ((!lost || stale) && late(this.deadline())) return false;
    const signed = lost && !stale ? lost.signed : await this.sign(who);
    if (this.expired() || late(signed.admission.deadline)) return false;
    this.handed = { signed, taken: false };
    try {
      await this.d.relay.submit(signed);
    } catch (e) {
      // A refusal is an answer: the key is not in, and the account is free.
      if (e instanceof RelayError && e.problem === "refused") this.handed = null;
      // Too late: one not handed over before is not in.
      if (e instanceof RelayError && e.problem === "expired") {
        if (!lost) this.handed = null;
        return false;
      }
      throw e;
    }
    this.handed.taken = true;
    return true;
  }

  /** Whether the account is past `a`'s number: it, or another, is in. */
  private async numberUsed(who: Extract<SignedIn, { method: "wallet" }>, a: Admission): Promise<boolean> {
    const now = await this.d.relay.accounts(who.wallet);
    return now.find((c) => c.account === a.account)?.nextSequence !== a.sequence;
  }

  private deadline(): bigint {
    return BigInt(Math.min(this.d.now() + this.d.config.admissionSeconds, this.request!.expires));
  }

  private async sign(who: Extract<SignedIn, { method: "wallet" }>): Promise<SignedAdmission> {
    const r = this.request!;
    const admission: Admission = {
      account: who.chosen.account,
      wallet: who.wallet,
      genesis: who.chosen.genesis,
      key: r.key,
      encryptionKey: r.encryptionKey,
      sequence: who.chosen.nextSequence,
      deadline: this.deadline(),
      chainId: BigInt(this.d.config.chainId),
      contract: this.d.config.admissionContract,
    };
    const signature = await this.d.wallet.signAdmission(admission);
    if (recoverSigner(admission, signature) !== who.wallet) throw new WalletError("failed");
    try {
      return { admission, signature: contractForm(signature) };
    } catch {
      throw new WalletError("failed");
    }
  }

  private verify(who: SignedIn, action: VerifyAction): Promise<void> {
    return this.once(() => this.verifyNow(who, action));
  }

  private async verifyNow(who: SignedIn, action: VerifyAction): Promise<void> {
    try {
      await this.d.privy.deviceVerify(who.session, this.request!.userCode, action);
    } catch (e) {
      const problem = e instanceof PrivyError ? e.problem : "unavailable";
      if (problem === "code_not_valid") return this.ended(TEXT.codeNotValid);
      if (problem === "signed_out") return this.ended(TEXT.signedOut);
      if (action === "approve") this.approveUnknown = true;
      return this.confirm(who, TEXT.unavailable);
    }
    if (action === "deny") {
      return this.show(
        "denied",
        h("h1", {}, TEXT.deniedTitle),
        h("p", {}, TEXT.deniedBody),
        this.keyWarning(),
      );
    }
    if (this.d.passkeys.available && passkeyWorks(who.session) && !who.session.hasPasskey) {
      return this.offerPasskey(who.session);
    }
    await this.finished();
  }
}

/** Whether a passkey can let a computer in for this person. It signs nothing
 * for a wallet, and with one linked it does not say which account is meant:
 * so only with an email and no wallet of the person's own. */
function passkeyWorks(s: PrivySession): boolean {
  return s.email !== undefined && !s.ownWallet;
}

function walletText(e: unknown): string {
  if (e instanceof WalletError) {
    if (e.problem === "cancelled") return TEXT.walletCancelled;
    if (e.problem === "none") return TEXT.noWallet;
    if (e.problem === "wrong_chain") return TEXT.walletWrongChain;
    return TEXT.walletFailed;
  }
  if (e instanceof PrivyError && e.problem === "wallet_refused") return TEXT.walletRefused;
  return TEXT.unavailable;
}
