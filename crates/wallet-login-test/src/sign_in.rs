// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! One sign-in by a wallet in the browser.
//!
//! An app shows no wallet itself: wallets live in the browser. So it opens a
//! page there that only this computer serves and that ends with the sign-in.
//! The page connects the wallet and passes on what the wallet says. It
//! decides nothing: the app reads the account from the chain, makes what the
//! wallet signs, and checks the signature and the chain afterwards.

use crate::http::{self, Request};
use crate::rpc::{fixed, hex, unhex};
use crate::{ChainError, LocalChain};
use id_core::PublicKey;
use id_eth::admission::{Admission, Commit, Contract, GenesisRecord, Key, Kind};
use id_eth::admission::{DOMAIN_NAME, DOMAIN_VERSION};
use id_eth::wallet::{WalletAccount, WalletError};
use id_eth::{Address, EthKey};
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HTML: &str = include_str!("../page/index.html");
const SCRIPT: &str = include_str!("../page/page.js");
const STYLE: &str = include_str!("../page/page.css");
/// How long the chain takes a signature, in seconds.
const VALID: u64 = 600;

/// How many requests are answered at a time.
const MAX_REQUESTS: usize = 64;

/// The chain as a sign-in needs it. [`LocalChain`] is one.
pub trait Chain: Send + Sync + 'static {
    /// The contract that takes admissions.
    fn contract(&self) -> Contract;
    /// Where a wallet that does not know the chain reaches it.
    fn node(&self) -> String;
    /// As [`LocalChain::account`].
    ///
    /// # Errors
    ///
    /// [`ChainError`].
    fn account(&self, wallet: &Address) -> Result<WalletAccount, ChainError>;
    /// As [`LocalChain::admit`]. Only [`ChainError::NotKnown`] says that the
    /// chain may have the signature.
    ///
    /// # Errors
    ///
    /// [`ChainError`].
    fn admit(&self, admission: &Admission, signature: &[u8]) -> Result<WalletAccount, ChainError>;
}

impl Chain for LocalChain {
    fn contract(&self) -> Contract {
        *LocalChain::contract(self)
    }

    fn node(&self) -> String {
        LocalChain::node(self)
    }

    fn account(&self, wallet: &Address) -> Result<WalletAccount, ChainError> {
        LocalChain::account(self, wallet)
    }

    fn admit(&self, admission: &Admission, signature: &[u8]) -> Result<WalletAccount, ChainError> {
        LocalChain::admit(self, admission, signature)
    }
}

/// The computer that signs in: the public halves of keys it made and keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewComputer {
    /// What the page calls it.
    pub name: String,
    pub device_key: PublicKey,
    /// What others seal to: a scheme byte, then the key.
    pub encryption_key: Vec<u8>,
    /// The key that changes this computer's keys later.
    pub rotation_key: PublicKey,
    /// Random, and new for each computer.
    pub nonce: [u8; 16],
}

impl NewComputer {
    /// The first record of the account that `wallet` starts with this
    /// computer. The wallet can never have another one, so keep this
    /// `NewComputer` from before the sign-in on: it gives the record again.
    #[must_use]
    pub fn record(&self, wallet: &Address) -> GenesisRecord {
        let signer = Key::Public(self.device_key.clone());
        let device = Commit::Device {
            fingerprint: Key::Public(self.rotation_key.clone()).id(),
            device: signer.id(),
        };
        let login = Commit::Login(Key::Wallet(*wallet).id());
        GenesisRecord {
            kind: Kind::Person,
            signer,
            next: vec![device, login],
            nonce: self.nonce,
        }
    }
}

/// How a sign-in ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The computer is in the account at this wallet's address.
    SignedIn {
        wallet: Address,
        account: WalletAccount,
    },
    /// Nobody signed in: the person said no on the page, or the time was up.
    /// This says nothing of an earlier sign-in with the same keys. If one
    /// ended as [`Outcome::Unknown`], look that account up before you drop
    /// them.
    Cancelled,
    /// The wallet signed, and whether the chain took it is not known. If it
    /// did, the computer is in the account at this wallet's address, so keep
    /// its keys and its [`NewComputer`] and look the account up later, with
    /// [`LocalChain::account`], also before another sign-in.
    Unknown { wallet: Address },
}

/// How far a sign-in is.
#[derive(Default)]
struct State {
    /// Counts the wallets connected, so that only the last one is asked.
    attempt: u64,
    /// What the wallet was last asked to sign.
    asked: Option<Admission>,
    /// A signature is on its way to the chain, or is being looked for there.
    /// Until that is over, nothing ends the sign-in. The lock is free
    /// meanwhile, as the chain can take long.
    sending: bool,
    /// The wallet whose signature the chain may have. No other is asked then.
    sent: Option<Address>,
    outcome: Option<Outcome>,
}

struct Session {
    chain: Box<dyn Chain>,
    computer: NewComputer,
    host: String,
    /// The part of the page's address nobody else knows.
    secret: String,
    state: Mutex<State>,
    /// Told when something in `state` is over.
    changed: Condvar,
    /// The [`SignIn`] was dropped.
    closed: AtomicBool,
}

/// A sign-in that is going on. Dropping it ends it, but a signature that was
/// sent by then still counts, and only [`SignIn::wait`] tells of it. So end
/// every sign-in with that, and drop no keys before it has answered.
pub struct SignIn {
    session: Arc<Session>,
    address: SocketAddr,
}

impl SignIn {
    /// Starts a sign-in for `computer`. The app then opens
    /// [`SignIn::page`] in the person's browser.
    ///
    /// # Errors
    ///
    /// When this computer has no port left to listen on.
    pub fn start(chain: impl Chain, computer: NewComputer) -> std::io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        let session = Arc::new(Session {
            chain: Box::new(chain),
            computer,
            host: address.to_string(),
            // The address of a new key: 20 bytes nobody can guess.
            secret: hex(&EthKey::generate().address())[2..].to_string(),
            state: Mutex::default(),
            changed: Condvar::new(),
            closed: AtomicBool::new(false),
        });
        let served = Arc::clone(&session);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if served.closed.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                };
                // Every request going on holds the session too.
                if Arc::strong_count(&served) < MAX_REQUESTS {
                    let session = Arc::clone(&served);
                    let serve = move || session.serve(&stream);
                    let _ = std::thread::Builder::new().spawn(serve);
                }
            }
        });
        Ok(SignIn { session, address })
    }

    /// The page to open. Only who knows this address can use it, so do not
    /// write it anywhere.
    #[must_use]
    pub fn page(&self) -> String {
        format!("http://{}/{}/", self.session.host, self.session.secret)
    }

    /// Whether the person is done.
    #[must_use]
    pub fn is_over(&self) -> bool {
        self.session.state().outcome.is_some()
    }

    /// Waits until the person is done, and ends the sign-in after `limit` if
    /// they are not. A signature that is on its way to the chain by then is
    /// still waited for, for a minute or so.
    #[must_use]
    pub fn wait(self, limit: Duration) -> Outcome {
        let changed = &self.session.changed;
        let going_on = |state: &mut State| state.outcome.is_none();
        let waited = changed.wait_timeout_while(self.session.state(), limit, going_on);
        let (state, _) = waited.unwrap_or_else(PoisonError::into_inner);
        let state = changed.wait_while(state, |state| state.sending);
        self.session
            .stop(state.unwrap_or_else(PoisonError::into_inner))
    }
}

impl Drop for SignIn {
    fn drop(&mut self) {
        let mut state = self.session.state();
        state.outcome.get_or_insert(Outcome::Cancelled);
        drop(state);
        self.session.closed.store(true, Ordering::SeqCst);
        // Wakes the listener, so that it sees this.
        let _ = TcpStream::connect(self.address);
    }
}

impl Session {
    /// No step leaves this half changed.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether this computer is in the account, with the keys it has.
    fn is_in(&self, account: &WalletAccount) -> bool {
        let known = account.computer(&self.computer.device_key);
        known.is_some_and(|c| c.encryption_key == self.computer.encryption_key)
    }

    /// Ends the sign-in, if it has not ended yet, without another signature.
    fn stop<'a>(&'a self, mut state: MutexGuard<'a, State>) -> Outcome {
        let found = match state.sent.filter(|_| state.outcome.is_none()) {
            None => Outcome::Cancelled,
            Some(wallet) => {
                state.sending = true;
                drop(state);
                let account = calm(|| self.chain.account(&wallet));
                state = self.state();
                state.sending = false;
                match account {
                    Ok(account) if self.is_in(&account) => Outcome::SignedIn { wallet, account },
                    // The chain can still take it.
                    _ => Outcome::Unknown { wallet },
                }
            }
        };
        let outcome = state.outcome.get_or_insert(found).clone();
        self.changed.notify_all();
        outcome
    }

    fn serve(&self, stream: &TcpStream) {
        let Some(request) = http::read(stream) else {
            return http::answer(stream, "400 Bad Request", "text/plain", b"");
        };
        let path = request.path.strip_prefix('/').unwrap_or_default();
        let path = path.strip_prefix(self.secret.as_str());
        let path = path.and_then(|path| path.strip_prefix('/'));
        // Another name for this computer is another site's.
        let Some(path) = path.filter(|_| request.host == self.host) else {
            return http::answer(stream, "404 Not Found", "text/plain", b"");
        };
        let file = |kind, text: &str| http::answer(stream, "200 OK", kind, text.as_bytes());
        match (request.method.as_str(), path) {
            ("GET", "") => file("text/html; charset=utf-8", HTML),
            ("GET", "page.js") => file("text/javascript; charset=utf-8", SCRIPT),
            ("GET", "page.css") => file("text/css; charset=utf-8", STYLE),
            ("POST", _) if self.is_from_page(&request) => {
                let body = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
                let said = match path {
                    "about" => json!({"computer": self.computer.name}),
                    "wallet" => self.wallet(&body).unwrap_or_else(|e| problem(&e)),
                    "signature" => self.signature(&body).unwrap_or_else(|e| problem(&e)),
                    "cancel" => self.cancel().unwrap_or_else(|e| problem(&e)),
                    _ => return http::answer(stream, "404 Not Found", "text/plain", b""),
                };
                file("application/json", &said.to_string());
            }
            _ => http::answer(stream, "403 Forbidden", "text/plain", b""),
        }
    }

    fn is_from_page(&self, request: &Request) -> bool {
        let own = format!("http://{}", self.host);
        request.origin.as_ref() == Some(&own)
    }

    /// The step's state, while the sign-in goes on and nothing is on its way.
    fn going_on(&self) -> Result<MutexGuard<'_, State>, Problem> {
        let state = self.state();
        match state.outcome {
            None => {}
            Some(Outcome::SignedIn { .. }) => return Err(Problem::Done),
            Some(Outcome::Unknown { .. }) => return Err(Problem::Unknown),
            Some(Outcome::Cancelled) => return Err(Problem::Over),
        }
        if state.sending {
            return Err(Problem::Sending);
        }
        Ok(state)
    }

    fn cancel(&self) -> Result<Value, Problem> {
        Ok(match self.stop(self.going_on()?) {
            Outcome::SignedIn { .. } => json!({"signed_in": true}),
            Outcome::Cancelled => json!({}),
            Outcome::Unknown { .. } => return Err(Problem::Unknown),
        })
    }

    /// What the wallet the person connected has to sign.
    fn wallet(&self, body: &Value) -> Result<Value, Problem> {
        let mut state = self.going_on()?;
        state.asked = None;
        state.attempt += 1;
        let attempt = state.attempt;
        let wallet: Address = fixed(&body["wallet"]).map_err(|_| Problem::Nonsense)?;
        if state.sent.is_some_and(|sent| sent != wallet) {
            return Err(Problem::OtherWallet);
        }
        drop(state);
        let account = self.chain.account(&wallet)?;
        let mut state = self.going_on()?;
        if state.attempt != attempt {
            return Err(Problem::NotAsked);
        }
        if self.is_in(&account) {
            // An answer from the chain was lost, and it had taken it.
            state.outcome = Some(Outcome::SignedIn { wallet, account });
            self.changed.notify_all();
            return Ok(json!({"signed_in": true}));
        }
        let NewComputer {
            device_key,
            encryption_key,
            ..
        } = &self.computer;
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let deadline = now.map_err(|_| Problem::Clock)?.as_secs() + VALID;
        let next = account.admit(device_key.clone(), encryption_key.clone(), deadline)?;
        let first = next.is_none();
        let admission = match next {
            Some(admission) => admission,
            None => {
                let record = self.computer.record(&wallet);
                account.start(&record, encryption_key.clone(), deadline)?
            }
        };
        let contract = self.chain.contract();
        let said = json!({
            "first": first,
            "request": attempt,
            "typed_data": typed_data(&admission, &contract).to_string(),
            "chain": {"id": format!("{:#x}", contract.chain_id), "node": self.chain.node()},
        });
        state.asked = Some(admission);
        Ok(said)
    }

    /// The wallet's signature: brings it to the chain, and ends the sign-in
    /// when the computer is in.
    fn signature(&self, body: &Value) -> Result<Value, Problem> {
        let mut state = self.going_on()?;
        // Another tab may have asked a wallet since.
        if body["request"].as_u64() != Some(state.attempt) {
            return Err(Problem::NotAsked);
        }
        let admission = state.asked.take().ok_or(Problem::NotAsked)?;
        let mut signature = unhex(&body["signature"]).map_err(|_| Problem::Nonsense)?;
        // Some wallets count the last byte from 0. The contract does not.
        if let (65, Some(last @ (0 | 1))) = (signature.len(), signature.last_mut()) {
            *last += 27;
        }
        let wallet = admission.wallet;
        let earlier = state.sent.replace(wallet);
        state.sending = true;
        drop(state);
        let answer = calm(|| self.chain.admit(&admission, &signature));
        let mut state = self.state();
        state.sending = false;
        self.changed.notify_all();
        match answer {
            Ok(account) => {
                state.outcome = Some(Outcome::SignedIn { wallet, account });
                Ok(json!({"signed_in": true}))
            }
            Err(e) => {
                if !matches!(e, ChainError::NotKnown(_)) {
                    state.sent = earlier;
                }
                Err(e.into())
            }
        }
    }
}

/// Asks the chain. If that breaks off, the sign-in still has to end.
fn calm<T>(ask: impl FnOnce() -> Result<T, ChainError>) -> Result<T, ChainError> {
    let broken = |_| Err(ChainError::NotKnown("it broke off".into()));
    catch_unwind(AssertUnwindSafe(ask)).unwrap_or_else(broken)
}

/// Why a step on the page did not work.
enum Problem {
    Over,
    /// None: the computer is in already, maybe from another tab.
    Done,
    /// Over, and the computer may be in the account.
    Unknown,
    Sending,
    OtherWallet,
    NotAsked,
    /// The page sent no address or no signature.
    Nonsense,
    Clock,
    Chain(ChainError),
}

impl From<ChainError> for Problem {
    fn from(e: ChainError) -> Self {
        Problem::Chain(e)
    }
}

impl From<WalletError> for Problem {
    fn from(e: WalletError) -> Self {
        Problem::Chain(e.into())
    }
}

/// The word the page has a text for, or what else it needs to know.
fn problem(problem: &Problem) -> Value {
    let word = match problem {
        Problem::Done => return json!({"signed_in": true}),
        Problem::Chain(ChainError::Failed(why)) => return json!({"error": "failed", "why": why}),
        Problem::Over => "over",
        Problem::Unknown => "unknown",
        Problem::Sending => "sending",
        Problem::OtherWallet => "other_wallet",
        Problem::NotAsked | Problem::Nonsense | Problem::Clock => "again",
        Problem::Chain(ChainError::Account(WalletError::KeepsOwnKeys)) => "keeps_own_keys",
        Problem::Chain(ChainError::Account(WalletError::NotSigned)) => "not_signed",
        Problem::Chain(ChainError::Refused(_)) => "refused",
        Problem::Chain(ChainError::Account(_)) => "account",
        Problem::Chain(ChainError::NotKnown(_)) => "not_known",
        Problem::Chain(_) => "chain",
    };
    json!({"error": word})
}

/// An admission as a wallet takes it (`eth_signTypedData_v4`).
#[must_use]
pub fn typed_data(admission: &Admission, contract: &Contract) -> Value {
    let fields = |fields: &[(&str, &str)]| -> Value {
        let field = |(name, kind): &(&str, &str)| json!({"name": name, "type": kind});
        fields.iter().map(field).collect()
    };
    json!({
        "types": {
            "EIP712Domain": fields(&[
                ("name", "string"),
                ("version", "string"),
                ("chainId", "uint256"),
                ("verifyingContract", "address"),
            ]),
            "Admission": fields(&[
                ("account", "address"),
                ("wallet", "address"),
                ("genesis", "bytes32"),
                ("key", "bytes"),
                ("encryptionKey", "bytes"),
                ("sequence", "uint64"),
                ("deadline", "uint64"),
            ]),
        },
        "primaryType": "Admission",
        "domain": {
            "name": DOMAIN_NAME,
            "version": DOMAIN_VERSION,
            "chainId": contract.chain_id,
            "verifyingContract": hex(&contract.address),
        },
        "message": {
            "account": hex(&admission.account),
            "wallet": hex(&admission.wallet),
            "genesis": hex(&admission.genesis),
            "key": hex(&admission.device_key_bytes()),
            "encryptionKey": hex(&admission.encryption_key),
            "sequence": admission.sequence.to_string(),
            "deadline": admission.deadline.to_string(),
        },
    })
}
