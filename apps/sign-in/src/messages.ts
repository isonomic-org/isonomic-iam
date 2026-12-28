// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

import type { RequestProblem } from "./request.ts";

/** Every text the page shows. */
export const TEXT = {
  title: "Sign in to Isonomic",
  askingLabel: "The computer asking",
  computerAsks: "A computer is asking to sign in to your Isonomic account.",
  computer: "Computer",
  code: "Code",
  key: "Computer key",
  compare:
    "Check that the computer shows this same code and key. If it does not, or you did not start a sign-in, close this page.",
  testConfig: "Test setup: this page is not connected to a live sign-in service.",
  useEmail: "Sign in with email",
  useWallet: "Connect a wallet",
  usePasskey: "Sign in with a passkey",
  passkeyCancelled: "No passkey was used. Try again, or sign in another way.",
  passkeyRefused: "That passkey was not accepted. Sign in another way.",
  passkeyNeedsWallet:
    "A wallet is linked to this passkey's sign-in, and a passkey cannot sign for a wallet. Go back and connect the wallet, or use email for an email account.",
  passkeyTitle: "Add a passkey?",
  passkeyBody:
    "The computer is signed in. A passkey lets you sign in on this page next time with your fingerprint, face or passcode instead of an email code. You can skip this.",
  passkeyAdd: "Add a passkey",
  passkeySkip: "Skip",
  passkeyUnknown: "The passkey may have been added, but the answer was lost. Try again to check, or skip.",
  passkeyNotAdded: "No passkey was added. Try again, or skip.",
  passkeyUnusable:
    "The passkey was not accepted. If your device still shows one for this page, you can delete it. Try again, or skip.",
  passkeyOver:
    "Your sign-in on this page has ended, so no passkey was added. If your device shows a new one for this page, you can delete it.",
  passkeyOverUnknown:
    "Your sign-in on this page has ended. The passkey may have been added: try it the next time you sign in here.",
  emailLabel: "Email address",
  sendCode: "Send code",
  codeLabel: (email: string) => `The code sent to ${email}`,
  signIn: "Sign in",
  back: "Back",
  retry: "Try again",
  signedInAs: "Signed in as",
  wallet: "Wallet",
  account: "Account",
  whichAccount: "Which account should the computer join?",
  walletWillSign:
    "Approving asks your wallet for one signature that lets this computer's key into the account.",
  alreadyAdmitted: "Your wallet has already signed for this account. Approving finishes the sign-in.",
  confirmTitle: "Let this computer in?",
  approve: "Approve",
  deny: "Deny",
  doneTitle: "The computer is signed in",
  doneBody: "Opening the Isonomic app…",
  goBack: "Go back to the Isonomic app on your computer. It has signed in, and you can close this page.",
  openApp: "Open the app",
  deniedTitle: "Sign-in denied",
  deniedBody: "The computer was not let in. You can close this page.",
  keyMayBeIn:
    "Your wallet had already signed, so this computer's key may be in your account. If you do not want it there, remove the computer in the Isonomic app.",
  lostAdmission:
    "The wallet's signature was handed over before and may have let this computer in, so it is not signed again. Start the sign-in again on the computer.",
  problemTitle: "This sign-in cannot go on",
  maybeSignedIn:
    "The computer may already be signed in. Check the app on the computer. If you do not want it signed in, remove it in the Isonomic app.",
  codeNotValid: "This code has expired or is not valid. Start the sign-in again on the computer.",
  signedOut: "Your sign-in here has ended. Open the link from the computer again.",
  emailCodeWrong: "That code did not work. Check the email and try again.",
  noWallet: "No wallet was found in this browser.",
  noAccount: "This wallet has no Isonomic account to join.",
  walletCancelled: "The wallet did not sign. Nothing was approved.",
  walletWrongChain:
    "Your wallet is on another network and could not switch. Choose the network of your Isonomic account in the wallet and try again.",
  walletFailed: "The wallet's answer could not be used. Nothing was approved.",
  walletRefused: "The wallet's sign-in was not accepted.",
  relayRefused: "The signed approval was refused. Nothing was approved.",
  unavailable: "Something went wrong on the way. Try again in a moment.",
  request: {
    missing: "This link is not complete. Open it again from the app on the computer.",
    malformed: "This link is not complete. Open it again from the app on the computer.",
    code_mismatch: "This link's code does not match its request. Start the sign-in again on the computer.",
    expired: "This sign-in request has expired. Start the sign-in again on the computer.",
    unsupported:
      "This browser cannot check the computer's key. Update it, or open the link in another browser.",
    bad_proof:
      "This link was changed: the computer's key does not match its request. Start the sign-in again on the computer.",
  } satisfies Record<RequestProblem, string>,
};
