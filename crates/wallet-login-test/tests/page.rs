// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the page and the app say to each other, with a chain made up here
//! that takes admissions the way the contract does.

use id_core::{KeyAlg, PublicKey};
use id_eth::admission::{Admission, Contract, Key};
use id_eth::wallet::{key_change_topic, log_topics, Answers, Log, WalletAccount, WalletError};
use id_eth::{Address, EthKey};
use id_keys::{KeyStore, MemoryKeyStore};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use wallet_login_test::{typed_data, Chain, ChainError, NewComputer, Outcome, SignIn};

const CONTRACT: Contract = Contract {
    chain_id: 901,
    address: [9; 20],
};

#[derive(Default)]
struct Made {
    taken: Mutex<Vec<(Admission, Vec<u8>)>>,
    /// Takes an admission and loses the answer.
    forgets: AtomicBool,
    /// Says no once.
    fails: AtomicBool,
    /// Breaks off instead of an answer.
    breaks: AtomicBool,
    /// Somebody brought a good signature.
    asked: AtomicBool,
    /// Loses what it is sent.
    loses: AtomicBool,
    /// The wallet's address holds its computers itself.
    keeps_own_keys: AtomicBool,
}

#[derive(Clone, Default)]
struct MadeUp(Arc<Made>);

fn word(n: u64) -> [u8; 32] {
    let mut out = [0; 32];
    out[24..].copy_from_slice(&n.to_be_bytes());
    out
}

fn log((admission, signature): &(Admission, Vec<u8>)) -> Log {
    let id = Key::Public(admission.device_key.clone()).id();
    let [event, account] = log_topics(&admission.account);
    let long = |bytes: &[u8]| {
        let mut out = [&word(bytes.len() as u64)[..], bytes].concat();
        out.resize(out.len().next_multiple_of(32), 0);
        out
    };
    let key = long(&admission.device_key_bytes());
    let seal = long(&admission.encryption_key);
    let head = [
        word(admission.sequence),
        admission.genesis,
        word(192),
        word(192 + key.len() as u64),
        word(admission.deadline),
        word(192 + (key.len() + seal.len()) as u64),
    ];
    Log {
        topics: vec![event, account, account, id],
        data: [head.concat(), key, seal, long(signature)].concat(),
    }
}

impl Chain for MadeUp {
    fn contract(&self) -> Contract {
        CONTRACT
    }

    fn node(&self) -> String {
        "http://127.0.0.1:9545".into()
    }

    fn account(&self, wallet: &Address) -> Result<WalletAccount, ChainError> {
        let taken = self.0.taken.lock().expect("a lock");
        let of = taken.iter().filter(|(a, _)| a.wallet == *wallet);
        let logs: Vec<Log> = of.map(log).collect();
        let set_up = Log {
            topics: vec![key_change_topic()],
            data: Vec::new(),
        };
        let own = usize::from(self.0.keeps_own_keys.load(Ordering::SeqCst));
        let answers = Answers {
            key_changes: &[set_up][..own],
            next_sequence: &word(logs.len() as u64),
            logs: &logs,
        };
        Ok(WalletAccount::read(*wallet, &CONTRACT, &answers)?)
    }

    fn admit(&self, admission: &Admission, signature: &[u8]) -> Result<WalletAccount, ChainError> {
        if !admission.is_signed(&CONTRACT, signature) {
            return Err(WalletError::NotSigned.into());
        }
        if self.0.fails.swap(false, Ordering::SeqCst) {
            return Err(ChainError::Failed("no money".into()));
        }
        assert!(!self.0.breaks.load(Ordering::SeqCst), "it breaks off");
        self.0.asked.store(true, Ordering::SeqCst);
        if self.0.loses.load(Ordering::SeqCst) {
            return Err(ChainError::NotKnown("lost".into()));
        }
        let took = (admission.clone(), signature.to_vec());
        self.0.taken.lock().expect("a lock").push(took);
        if self.0.forgets.swap(false, Ordering::SeqCst) {
            return Err(ChainError::NotKnown("lost".into()));
        }
        self.account(&admission.wallet)
    }
}

fn new_key() -> PublicKey {
    let store = MemoryKeyStore::new();
    let key = store.generate(KeyAlg::P256, "key").expect("a key");
    store.public_key(&key).expect("its public half")
}

fn computer(name: &str) -> NewComputer {
    NewComputer {
        name: name.into(),
        device_key: new_key(),
        encryption_key: [&[2], &new_key().bytes[..]].concat(),
        rotation_key: new_key(),
        nonce: [7; 16],
    }
}

/// Sends one request as it is, and gives the whole answer.
fn raw(host: &str, request: &str) -> String {
    let mut stream = TcpStream::connect(host).expect("the page's server");
    stream.write_all(request.as_bytes()).expect("sent");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("an answer");
    answer
}

/// The page, as a browser with a wallet has it open.
struct Page {
    host: String,
    path: String,
    wallet: EthKey,
    /// The number of what it was last asked to sign.
    request: AtomicU64,
}

impl Page {
    fn open(sign_in: &SignIn, wallet: &[u8; 32]) -> Self {
        let page = sign_in.page();
        let (host, path) = page["http://".len()..].split_once('/').expect("a path");
        Page {
            host: host.into(),
            path: format!("/{path}"),
            wallet: EthKey::from_seed(wallet),
            request: AtomicU64::new(0),
        }
    }

    fn post(&self, step: &str, body: &Value) -> Value {
        let (host, path, body) = (&self.host, &self.path, body.to_string());
        let answer = raw(
            host,
            &format!(
                "POST {path}{step} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        let (_, body) = answer.split_once("\r\n\r\n").expect("a body");
        serde_json::from_str(body).expect("JSON")
    }

    /// Connects the wallet: what the app says to that.
    fn connect(&self) -> Value {
        let address = self.wallet.address();
        let hex: String = address.iter().map(|b| format!("{b:02X}")).collect();
        let said = self.post("wallet", &json!({"wallet": format!("0x{hex}")}));
        if let Some(request) = said["request"].as_u64() {
            self.request.store(request, Ordering::SeqCst);
        }
        said
    }

    /// The signature of `by` over what the app asked for.
    fn sign(&self, by: &EthKey, computer: &NewComputer, asked: &Value) -> Vec<u8> {
        let text = asked["typed_data"].as_str().expect("typed data");
        let data: Value = serde_json::from_str(text).expect("JSON");
        let number = |name: &str| {
            let text = data["message"][name].as_str().expect("a number");
            text.parse::<u64>().expect("a number")
        };
        let address = self.wallet.address();
        let first = computer.record(&address).genesis(Some(&address));
        let mut admission = Admission {
            account: address,
            wallet: address,
            genesis: first.expect("a good record"),
            device_key: computer.device_key.clone(),
            encryption_key: computer.encryption_key.clone(),
            sequence: number("sequence"),
            deadline: number("deadline"),
        };
        if asked["first"] == false {
            let genesis = data["message"]["genesis"].as_str().expect("a hash");
            for (i, byte) in admission.genesis.iter_mut().enumerate() {
                let hex = &genesis[2 + 2 * i..][..2];
                *byte = u8::from_str_radix(hex, 16).expect("hex");
            }
        }
        // What the wallet is shown is exactly what is signed here.
        assert_eq!(data, typed_data(&admission, &CONTRACT));
        by.sign_admission(&admission, &CONTRACT)
    }

    fn bring(&self, signature: &[u8]) -> Value {
        let hex: String = signature.iter().map(|b| format!("{b:02x}")).collect();
        let request = self.request.load(Ordering::SeqCst);
        let body = json!({"signature": format!("0x{hex}"), "request": request});
        self.post("signature", &body)
    }
}

fn computers(outcome: Outcome) -> usize {
    match outcome {
        Outcome::SignedIn { account, .. } => account.computers().len(),
        other => panic!("{other:?}"),
    }
}

const SOON: Duration = Duration::from_secs(20);
const NOW: Duration = Duration::ZERO;

#[test]
fn a_wallet_signs_in_a_first_and_a_second_computer() {
    let chain = MadeUp::default();
    let first = computer("Studio \"Mac\" <1>");
    let sign_in = SignIn::start(chain.clone(), first.clone()).expect("a port");
    let page = Page::open(&sign_in, &[1; 32]);
    let about = page.post("about", &json!({}));
    assert_eq!(about, json!({"computer": "Studio \"Mac\" <1>"}));
    let asked = page.connect();
    assert_eq!(asked["first"], true);
    assert_eq!(
        asked["chain"],
        json!({"id": "0x385", "node": "http://127.0.0.1:9545"})
    );
    assert!(!sign_in.is_over());

    // Another wallet's signature does not count, and each is asked for anew.
    let stranger = page.sign(&EthKey::from_seed(&[2; 32]), &first, &asked);
    assert_eq!(page.bring(&stranger), json!({"error": "not_signed"}));
    let good = page.sign(&page.wallet, &first, &asked);
    assert_eq!(page.bring(&good), json!({"error": "again"}));
    // A contract's wallet can sign at length.
    page.connect();
    assert_eq!(page.bring(&[1; 9000]), json!({"error": "not_signed"}));
    let asked = page.connect();
    // This wallet counts the last byte from 0.
    let mut good = page.sign(&page.wallet, &first, &asked);
    good[64] -= 27;
    assert_eq!(page.bring(&good), json!({"signed_in": true}));
    // The page may have been loaded again meanwhile.
    assert_eq!(page.connect(), json!({"signed_in": true}));
    assert_eq!(page.post("cancel", &json!({})), json!({"signed_in": true}));
    assert_eq!(page.bring(&good), json!({"signed_in": true}));
    let outcome = sign_in.wait(SOON);
    let Outcome::SignedIn { wallet, account } = &outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(*wallet, page.wallet.address());
    assert_eq!(
        account.genesis(),
        first.record(wallet).genesis(Some(wallet)).ok()
    );

    // The second computer never saw the first record.
    let second = computer("Laptop");
    let sign_in = SignIn::start(chain, second.clone()).expect("a port");
    let page = Page::open(&sign_in, &[1; 32]);
    // Opened twice, only what was asked for last counts.
    let earlier = Page::open(&sign_in, &[1; 32]);
    let first_asked = earlier.connect();
    let asked = page.connect();
    assert_eq!(asked["first"], false);
    let signature = earlier.sign(&page.wallet, &second, &first_asked);
    assert_eq!(earlier.bring(&signature), json!({"error": "again"}));
    let signature = page.sign(&page.wallet, &second, &asked);
    assert_eq!(page.bring(&signature), json!({"signed_in": true}));
    assert_eq!(computers(sign_in.wait(SOON)), 2);
}

#[test]
fn a_lost_answer_does_not_ask_for_a_second_signature() {
    let chain = MadeUp::default();
    chain.0.forgets.store(true, Ordering::SeqCst);
    let computer = computer("Mac");
    let sign_in = SignIn::start(chain, computer.clone()).expect("a port");
    let page = Page::open(&sign_in, &[1; 32]);
    let asked = page.connect();
    let signature = page.sign(&page.wallet, &computer, &asked);
    assert_eq!(page.bring(&signature), json!({"error": "not_known"}));
    assert!(!sign_in.is_over());
    assert_eq!(page.connect(), json!({"signed_in": true}));
    assert_eq!(computers(sign_in.wait(SOON)), 1);
}

/// Once a signature is on its way, neither the page nor the app can end the
/// sign-in as if there were none.
#[test]
fn a_signature_that_was_sent_is_never_called_cancelled() {
    let sent = |chain: &MadeUp| {
        let computer = computer("Mac");
        let sign_in = SignIn::start(chain.clone(), computer.clone()).expect("a port");
        let page = Page::open(&sign_in, &[1; 32]);
        let asked = page.connect();
        let signature = page.sign(&page.wallet, &computer, &asked);
        (sign_in, page, signature)
    };
    let wallet = EthKey::from_seed(&[1; 32]).address();
    let cancel = json!({});

    // The answer is lost, but the chain has it.
    let chain = MadeUp::default();
    chain.0.forgets.store(true, Ordering::SeqCst);
    let (sign_in, page, signature) = sent(&chain);
    page.bring(&signature);
    assert_eq!(page.post("cancel", &cancel), json!({"signed_in": true}));
    assert_eq!(computers(sign_in.wait(NOW)), 1);

    // Nothing was sent, so another wallet can go on.
    let chain = MadeUp::default();
    chain.0.fails.store(true, Ordering::SeqCst);
    let (sign_in, page, signature) = sent(&chain);
    let no = json!({"error": "failed", "why": "no money"});
    assert_eq!(page.bring(&signature), no);
    let other = Page::open(&sign_in, &[2; 32]);
    assert_eq!(other.connect()["first"], true);
    assert_eq!(sign_in.wait(NOW), Outcome::Cancelled);

    // Nobody can say, on the page or when the time is up.
    for ends_on_page in [true, false] {
        let chain = MadeUp::default();
        chain.0.loses.store(true, Ordering::SeqCst);
        let (sign_in, page, signature) = sent(&chain);
        assert_eq!(page.bring(&signature), json!({"error": "not_known"}));
        // Two wallets can never both have let the computer in unseen.
        let other = Page::open(&sign_in, &[2; 32]);
        assert_eq!(other.connect(), json!({"error": "other_wallet"}));
        if ends_on_page {
            let unknown = json!({"error": "unknown"});
            assert_eq!(page.post("cancel", &cancel), unknown);
            // Also to a page that is loaded again.
            assert_eq!(page.post("cancel", &cancel), unknown);
            assert_eq!(page.connect(), unknown);
        }
        assert_eq!(sign_in.wait(NOW), Outcome::Unknown { wallet });
    }

    // Asking the chain broke off.
    let chain = MadeUp::default();
    chain.0.breaks.store(true, Ordering::SeqCst);
    let (sign_in, page, signature) = sent(&chain);
    assert_eq!(page.bring(&signature), json!({"error": "not_known"}));
    assert_eq!(sign_in.wait(NOW), Outcome::Unknown { wallet });

    // A chain that takes long to read holds nobody up.
    let chain = MadeUp::default();
    let sign_in = SignIn::start(chain.clone(), computer("Mac")).expect("a port");
    let page = Page::open(&sign_in, &[1; 32]);
    let held = chain.0.taken.lock().expect("a lock");
    std::thread::scope(|scope| {
        let connecting = scope.spawn(|| page.connect());
        std::thread::sleep(Duration::from_millis(100));
        assert!(!sign_in.is_over());
        assert_eq!(page.post("cancel", &cancel), json!({}));
        assert_eq!(sign_in.wait(SOON), Outcome::Cancelled);
        drop(held);
        let answer = connecting.join().expect("an answer");
        assert_eq!(answer, json!({"error": "over"}));
    });

    // The time is up while the chain is still at it.
    let chain = MadeUp::default();
    let (sign_in, page, signature) = sent(&chain);
    let held = chain.0.taken.lock().expect("a lock");
    std::thread::scope(|scope| {
        let bring = scope.spawn(|| page.bring(&signature));
        while !chain.0.asked.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        let sending = json!({"error": "sending"});
        assert_eq!(page.post("cancel", &cancel), sending);
        assert_eq!(page.connect(), sending);
        let waiting = scope.spawn(|| sign_in.wait(NOW));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!waiting.is_finished());
        drop(held);
        assert_eq!(computers(waiting.join().expect("an end")), 1);
        assert_eq!(bring.join().expect("an answer"), json!({"signed_in": true}));
    });
}

#[test]
fn a_computer_with_another_encryption_key_is_not_signed_in() {
    let chain = MadeUp::default();
    let mut computer = computer("Mac");
    let sign_in = SignIn::start(chain.clone(), computer.clone()).expect("a port");
    let page = Page::open(&sign_in, &[1; 32]);
    let asked = page.connect();
    page.bring(&page.sign(&page.wallet, &computer, &asked));
    computer.encryption_key[5] ^= 1;
    let sign_in = SignIn::start(chain, computer).expect("a port");
    let page = Page::open(&sign_in, &[1; 32]);
    assert_eq!(page.connect(), json!({"error": "account"}));
    assert_eq!(sign_in.wait(NOW), Outcome::Cancelled);
}

#[test]
fn a_sign_in_ends_without_one() {
    let chain = MadeUp::default();
    let sign_in = SignIn::start(chain.clone(), computer("Mac")).expect("a port");
    let page = Page::open(&sign_in, &[1; 32]);
    chain.0.keeps_own_keys.store(true, Ordering::SeqCst);
    assert_eq!(page.connect(), json!({"error": "keeps_own_keys"}));
    for body in [json!({}), json!({"wallet": "0x12"}), json!([1])] {
        assert_eq!(page.post("wallet", &body), json!({"error": "again"}));
    }
    assert_eq!(page.bring(&[0; 65]), json!({"error": "again"}));
    page.post("cancel", &json!({}));
    assert_eq!(page.connect(), json!({"error": "over"}));
    assert_eq!(sign_in.wait(SOON), Outcome::Cancelled);

    // From then on nobody answers.
    let gone = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(20));
        TcpStream::connect(&page.host).is_err()
    });
    assert!(gone);
}

/// Another site in the same browser can reach this port. It knows neither
/// the page's address nor can it send this page's name as its own.
#[test]
fn nobody_else_can_use_the_page() {
    let sign_in = SignIn::start(MadeUp::default(), computer("Mac")).expect("a port");
    let page = Page::open(&sign_in, &[1; 32]);
    let (host, path) = (&page.host, &page.path);
    let status = |request: String| {
        let answer = raw(host, &request);
        answer.split(' ').nth(1).map(String::from)
    };
    let is = |request: String, expected: &str| {
        assert_eq!(
            status(request.clone()).as_deref(),
            Some(expected),
            "{request}"
        );
    };
    for file in ["", "page.js", "page.css"] {
        is(
            format!("GET {path}{file} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
            "200",
        );
    }
    is(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"), "404");
    let guess = format!("/{}/", "0".repeat(40));
    is(
        format!("GET {guess} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        "404",
    );
    is(
        format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        "404",
    );
    is(
        format!("GET {path}other HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        "403",
    );
    let cancel =
        |headers: &str| format!("POST {path}cancel HTTP/1.1\r\nHost: {host}\r\n{headers}\r\n");
    is(cancel(""), "403");
    is(cancel("Origin: null\r\n"), "403");
    is(cancel("Origin: http://example.com\r\n"), "403");
    is(format!("GET {path}\r\n\r\n"), "400");
    let own = format!("Origin: http://{host}\r\n");
    is(cancel(&format!("{own}Content-Length: 70000\r\n")), "400");
    is(
        cancel(&format!("{own}Transfer-Encoding: chunked\r\n")),
        "400",
    );
    assert!(!sign_in.is_over());
    is(cancel(&own), "200");
    assert_eq!(sign_in.wait(NOW), Outcome::Cancelled);
}
