// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The sign-in page: one request from one computer, one person signing in,
// one explicit Approve or Deny, then back to the app.

import { type Address, checksumAddress } from "./address.ts";
import { type Admission, recoverSigner } from "./admission.ts";
import { type Config, isTestConfig } from "./config.ts";
import { h } from "./dom.ts";
import { TEXT } from "./messages.ts";
import { type PrivyAuth, PrivyError, type PrivySession, type VerifyAction } from "./privy.ts";
import { type AccountChoice, type Relay, RelayError } from "./relay.ts";
import { fingerprint, RequestError, readRequest, type SignInRequest, shortFingerprint } from "./request.ts";
import { siweMessage, type Wallet, WalletError } from "./wallet.ts";

export interface PageDeps {
  root: HTMLElement;
  url: URL;
  config: Config;
  privy: PrivyAuth;
  wallet: Wallet;
  relay: Relay;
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
  /** The admission the relay has taken. From then on the account is settled. */
  private admitted: Admission | null = null;

  private readonly d: PageDeps;
  constructor(deps: PageDeps) {
    this.d = deps;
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
    this.show("problem", h("h1", {}, TEXT.problemTitle), h("p", { role: "alert" }, text));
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

  private chooseMethod(): void {
    this.show(
      "choose",
      h("h1", {}, TEXT.title),
      this.asking(),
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
      who.method === "wallet" && who.choices.length > 1 && !this.admitted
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
        h("p", { class: "hint" }, this.admitted ? TEXT.alreadyAdmitted : TEXT.walletWillSign),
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

  private async finished(): Promise<void> {
    this.show("done", h("h1", {}, TEXT.doneTitle), h("p", {}, TEXT.doneBody));
    this.d.openLink(this.d.config.returnUrl);
    await this.d.wait(LINK_WAIT_MS);
    if (!this.d.pageVisible()) return;
    this.show(
      "go-back",
      h("h1", {}, TEXT.doneTitle),
      h("p", {}, TEXT.goBack),
      h("a", { href: this.d.config.returnUrl, "data-action": "open-app" }, TEXT.openApp),
    );
  }

  // --- steps ---

  private async once(f: () => Promise<void>): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    try {
      await f();
    } finally {
      this.busy = false;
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
   * cannot be reached, it can be asked again without a new sign-in. */
  private async chooseAccount(session: PrivySession, wallet: Address): Promise<void> {
    let all: AccountChoice[];
    try {
      all = await this.d.relay.accounts(wallet);
    } catch {
      return this.walletProblem(TEXT.unavailable, () => this.once(() => this.chooseAccount(session, wallet)));
    }
    const choices = all.filter((c) => c.wallet === wallet);
    if (choices.length === 0) return this.walletProblem(TEXT.noAccount);
    this.confirm({ method: "wallet", session, wallet, choices, chosen: choices[0]! });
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
      if (this.expired()) return this.problem(TEXT.request.expired);
      // An admission the relay already took is not asked for again when
      // only the approval failed.
      if (who.method === "wallet" && !this.took(who)) {
        try {
          const admission = await this.admit(who);
          // The wallet may have been slow to answer.
          if (!admission) return this.problem(TEXT.request.expired);
          this.admitted = admission;
        } catch (e) {
          return this.confirm(who, walletText(e));
        }
      }
      await this.verifyNow(who, "approve");
    });
  }

  private expired(): boolean {
    return this.request!.expires <= this.d.now();
  }

  /** Whether the relay has taken this very admission: the same account, wallet
   * and number. */
  private took(who: Extract<SignedIn, { method: "wallet" }>): boolean {
    const a = this.admitted;
    return (
      a !== null &&
      a.account === who.chosen.account &&
      a.wallet === who.wallet &&
      a.sequence === who.chosen.nextSequence
    );
  }

  /** Asks the wallet for the one signature that admits the computer's key,
   * checks who signed it, and hands it to the relay. Null, with nothing
   * handed over, when the request expired while the wallet was asked. */
  private async admit(who: Extract<SignedIn, { method: "wallet" }>): Promise<Admission | null> {
    const r = this.request!;
    const deadline = Math.min(this.d.now() + this.d.config.admissionSeconds, r.expires);
    const admission: Admission = {
      account: who.chosen.account,
      wallet: who.wallet,
      key: r.key,
      sequence: who.chosen.nextSequence,
      deadline: BigInt(deadline),
      chainId: BigInt(this.d.config.chainId),
    };
    const signature = await this.d.wallet.signAdmission(admission);
    if (recoverSigner(admission, signature) !== who.wallet) throw new WalletError("failed");
    if (this.expired()) return null;
    await this.d.relay.submit({ admission, signature });
    return admission;
  }

  private verify(who: SignedIn, action: VerifyAction): Promise<void> {
    return this.once(() => this.verifyNow(who, action));
  }

  private async verifyNow(who: SignedIn, action: VerifyAction): Promise<void> {
    try {
      await this.d.privy.deviceVerify(who.session, this.request!.userCode, action);
    } catch (e) {
      if (e instanceof PrivyError && e.problem === "code_not_valid") return this.problem(TEXT.codeNotValid);
      if (e instanceof PrivyError && e.problem === "signed_out") return this.problem(TEXT.signedOut);
      return this.confirm(who, TEXT.unavailable);
    }
    if (action === "deny") {
      return this.show(
        "denied",
        h("h1", {}, TEXT.deniedTitle),
        h("p", {}, this.admitted ? TEXT.deniedAfterAdmission : TEXT.deniedBody),
      );
    }
    await this.finished();
  }
}

function walletText(e: unknown): string {
  if (e instanceof WalletError) {
    if (e.problem === "cancelled") return TEXT.walletCancelled;
    if (e.problem === "none") return TEXT.noWallet;
    return TEXT.walletFailed;
  }
  if (e instanceof PrivyError && e.problem === "wallet_refused") return TEXT.walletRefused;
  if (e instanceof RelayError && e.problem === "refused") return TEXT.relayRefused;
  return TEXT.unavailable;
}
