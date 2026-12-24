// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// Connects a wallet and passes on what it says. The app on this computer
// makes what the wallet signs, and checks the signature and the chain.

const TEXT = {
  choose: "Connect the wallet you want to sign in with.",
  none: "There is no wallet in this browser. Open this page in the browser that has yours, or install one and load the page again.",
  connecting: "Your wallet asks you to connect.",
  reading: "Looking up your account…",
  first: "This wallet has no Isonomic account yet. Your wallet asks for one signature, which starts one with this computer. It moves no money and costs nothing.",
  next: "Your wallet asks for one signature, which lets this computer into your account at once. It moves no money and costs nothing.",
  sending: "Signed. Waiting for the chain…",
  done: "This computer is signed in. You can close this page and go back to the app.",
  cancelled: "The sign-in was cancelled. You can close this page.",
  declined: "Your wallet did not go on. You can try again.",
  wrong_chain: "Your wallet did not change to the test chain. You can try again.",
  not_signed: "That signature was not made by the wallet you connected. You can try again.",
  other_wallet: "You signed with another wallet before, and the chain has not answered yet. Connect that one again, or cancel.",
  refused: "The chain did not take the signature. You can try again.",
  account: "This computer cannot join this wallet's account as the chain has it now. Try again, or start again in the app.",
  keeps_own_keys: "This wallet's account manages its computers itself, which this test build cannot do. Use another wallet.",
  not_known: "Your wallet signed, and the chain has not answered. The computer may be in your account already. Connect the same wallet again to find out.",
  failed: "The test chain could not do this. You can try again. It says:",
  chain: "The test chain on this computer does not answer. Check that it runs, then try again.",
  again: "That did not work. You can try again.",
  over: "This sign-in is over. Start again in the app.",
  unknown: "Your wallet signed, and the chain has not answered. The computer may be in your account already. Look in the app before you try again.",
  gone: "The app does not answer. If it does not show you as signed in, start again there.",
};

const at = (id) => document.getElementById(id);
const wallets = at("wallets");
const cancel = at("cancel");

function say(word, why) {
  if (over) return;
  const said = at("said");
  said.textContent = [TEXT[word] ?? TEXT.again, why].filter(Boolean).join(" ");
  said.dataset.said = word;
}

/** A word that TEXT has, as an error. */
class Problem extends Error {
  why;
}

/** Asks the app. */
async function app(step, body = {}) {
  let response;
  try {
    response = await fetch(step, { method: "POST", body: JSON.stringify(body) });
  } catch {
    throw new Problem("gone");
  }
  const answer = await response.json().catch(() => ({ error: "again" }));
  if (answer.error === "sending") {
    // A signature is on its way, maybe from before this page was loaded.
    say("sending");
    await new Promise((later) => setTimeout(later, 500));
    return app(step, body);
  }
  if (answer.error) throw Object.assign(new Problem(answer.error), { why: answer.why });
  return answer;
}

/** Asks the wallet, but nothing more once the person cancelled. */
async function request(provider, method, params) {
  if (over || cancelling) throw new Problem("over");
  return provider.request({ method, params });
}

/** The same, with the word for a no. */
async function ask(provider, method, params, problem = "declined") {
  try {
    return await request(provider, method, params);
  } catch (e) {
    throw e instanceof Problem ? e : new Problem(problem);
  }
}

/** Wallets sign for the chain they are on only, and few know this one. */
async function changeChain(provider, chain) {
  const on = async () => BigInt(await ask(provider, "eth_chainId", [])) === BigInt(chain.id);
  if (await on()) return;
  const change = () => request(provider, "wallet_switchEthereumChain", [{ chainId: chain.id }]);
  try {
    await change();
  } catch (e) {
    // 4001: the person said no.
    if (e?.code === 4001) throw new Problem("wrong_chain");
    const added = {
      chainId: chain.id,
      chainName: "Isonomic test chain on this computer",
      rpcUrls: [chain.node],
      nativeCurrency: { name: "Test ENAR", symbol: "tENAR", decimals: 18 },
    };
    await ask(provider, "wallet_addEthereumChain", [added], "wrong_chain");
    // Adding it changes to it in some wallets only.
    if (!(await on())) await change().catch(() => {});
  }
  if (!(await on())) throw new Problem("wrong_chain");
}

/** Once true, a wallet that answers late changes nothing here. */
let over = false;
let cancelling = false;

function end(word) {
  if (over) return;
  say(word);
  over = true;
  wallets.replaceChildren();
  cancel.hidden = true;
}

async function signIn(provider) {
  say("connecting");
  const [wallet] = await ask(provider, "eth_requestAccounts", []);
  at("wallet").hidden = false;
  at("wallet").querySelector("code").textContent = wallet;
  say("reading");
  const next = await app("wallet", { wallet });
  if (next.signed_in) return;
  say(next.first ? "first" : "next");
  await changeChain(provider, next.chain);
  const signature = await ask(provider, "eth_signTypedData_v4", [wallet, next.typed_data]);
  // From here on it is the chain's to say.
  cancel.disabled = true;
  say("sending");
  await app("signature", { signature, request: next.request });
}

let busy = false;

async function start(provider) {
  if (busy || cancelling) return;
  busy = true;
  // Cancel stays: a wallet can leave a question open for good.
  const buttons = [...wallets.children];
  for (const button of buttons) button.disabled = true;
  try {
    await signIn(provider);
    end("done");
  } catch (e) {
    const word = e instanceof Problem ? e.message : "again";
    // What became of a cancelled one is told below.
    if (cancelling) return;
    if (word === "over" || word === "unknown") end(word);
    else say(word, e.why);
  } finally {
    busy = false;
    for (const button of [...buttons, cancel]) button.disabled = cancelling;
  }
}

function offer(name, provider) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = name;
  button.addEventListener("click", () => start(provider));
  wallets.append(button);
}

cancel.addEventListener("click", async () => {
  cancel.disabled = true;
  cancelling = true;
  try {
    end((await app("cancel")).signed_in ? "done" : "cancelled");
  } catch (e) {
    end(e.message);
  }
});

async function main() {
  // Every wallet says its name when asked (EIP-6963). An older one only
  // leaves itself in the page.
  const found = new Set();
  const known = new Set();
  window.addEventListener("eip6963:announceProvider", ({ detail }) => {
    if (!detail?.provider || found.has(detail.info?.uuid)) return;
    found.add(detail.info?.uuid);
    known.add(detail.provider);
    offer(`Connect ${detail.info?.name ?? "wallet"}`, detail.provider);
    if (!busy) say("choose");
  });
  const { computer } = await app("about");
  at("computer").textContent = computer;
  cancel.hidden = false;
  window.dispatchEvent(new Event("eip6963:requestProvider"));
  await new Promise((later) => setTimeout(later, 300));
  if (window.ethereum && !known.has(window.ethereum)) {
    offer(found.size === 0 ? "Connect wallet" : "Connect another wallet", window.ethereum);
  }
  if (!busy) say(wallets.children.length > 0 ? "choose" : "none");
}

main().catch((e) => end(e instanceof Problem ? e.message : "again"));
