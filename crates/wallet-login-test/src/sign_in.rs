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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HTML: &str = include_str!("../page/index.html");
const SCRIPT: &str = include_str!("../page/page.js");
const STYLE: &str = include_str!("../page/page.css");
/// How long the chain takes a signature, in seconds.
const VALID: u64 = 600;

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
    /// As [`LocalChain::admit`].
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
    /// The person said no on the page.
    Cancelled,
}

struct Session {
    chain: Box<dyn Chain>,
    computer: NewComputer,
    host: String,
    /// The part of the page's address nobody else knows.
    secret: String,
    /// What the wallet was last asked to sign.
    asked: Mutex<Option<Admission>>,
    outcome: Mutex<Option<Outcome>>,
    ended: Condvar,
    /// The [`SignIn`] was dropped.
    closed: AtomicBool,
}

/// A sign-in that is going on. Dropping it ends it.
pub struct SignIn {
    session: Arc<Session>,
    address: SocketAddr,
}

/// Nothing here leaves a lock's value half changed.
fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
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
            asked: Mutex::new(None),
            outcome: Mutex::new(None),
            ended: Condvar::new(),
            closed: AtomicBool::new(false),
        });
        let served = Arc::clone(&session);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if served.closed.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let session = Arc::clone(&served);
                std::thread::spawn(move || session.serve(&stream));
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

    /// Waits until the person is done, for `limit` at most.
    #[must_use]
    pub fn wait(&self, limit: Duration) -> Option<Outcome> {
        let outcome = lock(&self.session.outcome);
        let going_on = |outcome: &mut Option<Outcome>| outcome.is_none();
        let waited = self
            .session
            .ended
            .wait_timeout_while(outcome, limit, going_on);
        let (outcome, _) = waited.unwrap_or_else(PoisonError::into_inner);
        outcome.clone()
    }
}

impl Drop for SignIn {
    fn drop(&mut self) {
        self.session.end(Outcome::Cancelled);
        self.session.closed.store(true, Ordering::SeqCst);
        // Wakes the listener, so that it sees this.
        let _ = TcpStream::connect(self.address);
    }
}

impl Session {
    fn end(&self, outcome: Outcome) {
        lock(&self.outcome).get_or_insert(outcome);
        self.ended.notify_all();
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
                    "cancel" => {
                        self.end(Outcome::Cancelled);
                        json!({})
                    }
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

    /// What the wallet the person connected has to sign.
    fn wallet(&self, body: &Value) -> Result<Value, Problem> {
        let mut asked = lock(&self.asked);
        *asked = None;
        self.is_going_on()?;
        let wallet: Address = fixed(&body["wallet"]).map_err(|_| Problem::Nonsense)?;
        let account = self.chain.account(&wallet)?;
        let NewComputer {
            device_key,
            encryption_key,
            ..
        } = &self.computer;
        if account.computer(device_key).is_some() {
            // An answer from the chain was lost, and it had taken it.
            self.end(Outcome::SignedIn { wallet, account });
            return Ok(json!({"signed_in": true}));
        }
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
            "typed_data": typed_data(&admission, &contract).to_string(),
            "chain": {"id": format!("{:#x}", contract.chain_id), "node": self.chain.node()},
        });
        *asked = Some(admission);
        Ok(said)
    }

    /// The wallet's signature: brings it to the chain, and ends the sign-in
    /// when the computer is in.
    fn signature(&self, body: &Value) -> Result<Value, Problem> {
        let mut asked = lock(&self.asked);
        self.is_going_on()?;
        let admission = asked.take().ok_or(Problem::NotAsked)?;
        let mut signature = unhex(&body["signature"]).map_err(|_| Problem::Nonsense)?;
        // Some wallets count the last byte from 0. The contract does not.
        if let (65, Some(last @ (0 | 1))) = (signature.len(), signature.last_mut()) {
            *last += 27;
        }
        let account = self.chain.admit(&admission, &signature)?;
        let wallet = admission.wallet;
        self.end(Outcome::SignedIn { wallet, account });
        Ok(json!({"signed_in": true}))
    }

    fn is_going_on(&self) -> Result<(), Problem> {
        let over = lock(&self.outcome).is_some();
        (!over).then_some(()).ok_or(Problem::Over)
    }
}

/// Why a step on the page did not work.
enum Problem {
    Over,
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

/// The word the page has a text for.
fn problem(problem: &Problem) -> Value {
    let word = match problem {
        Problem::Over => "over",
        Problem::NotAsked | Problem::Nonsense | Problem::Clock => "again",
        Problem::Chain(ChainError::Account(WalletError::KeepsOwnKeys)) => "keeps_own_keys",
        Problem::Chain(ChainError::Account(WalletError::NotSigned)) => "not_signed",
        Problem::Chain(ChainError::Refused(_) | ChainError::Account(_)) => "refused",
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
