// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The chain on this computer, as wallet sign-in needs it.

use crate::rpc::{fixed, hex, quantity, unhex, Rpc};
use crate::send::{sender_address, signed, Terms};
use id_eth::admission::{Admission, Contract};
use id_eth::wallet::{self, Answers, Log, WalletAccount, WalletError};
use id_eth::Address;
use serde_json::{json, Value};
use std::fmt;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

/// How often to look for a transaction, and for how long.
const LOOK: Duration = Duration::from_millis(250);
const PATIENCE: Duration = Duration::from_secs(30);
/// How long a node that said no may still turn out to have taken it.
const SETTLED: Duration = Duration::from_secs(2);
/// How many blocks to ask for logs of at once: nodes refuse too many.
const BLOCKS: usize = 50_000;

/// Why the chain on this computer did not do what was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainError {
    /// The file that says where the chain is cannot be read, or names a node
    /// on another computer.
    BadFile,
    /// No node answers.
    NoNode,
    /// The node's answer makes no sense.
    BadAnswer,
    /// The contract refused, in the node's words.
    Refused(String),
    /// The node could not do it, in its own words.
    Failed(String),
    /// No contract is where the file says.
    NoContract,
    /// The transaction was sent, and whether the chain took it is not known.
    /// Holds what the node said to it.
    /// With every other error the chain does not have it and never will.
    NotKnown(String),
    /// The account on the chain is not one the wallet signed for.
    Account(WalletError),
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainError::BadFile => f.write_str("the file does not name a chain on this computer"),
            ChainError::NoNode => f.write_str("the chain on this computer does not answer"),
            ChainError::BadAnswer => f.write_str("the chain gave an answer that makes no sense"),
            ChainError::Refused(why) => write!(f, "the contract refused: {why}"),
            ChainError::Failed(why) => write!(f, "the chain failed: {why}"),
            ChainError::NoContract => f.write_str("the contract is not on the chain"),
            ChainError::NotKnown(said) => {
                write!(f, "it is not known whether the chain took this: {said}")
            }
            ChainError::Account(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for ChainError {}

impl From<WalletError> for ChainError {
    fn from(e: WalletError) -> Self {
        ChainError::Account(e)
    }
}

/// A chain on this computer, with the contract that takes admissions.
pub struct LocalChain {
    rpc: Rpc,
    contract: Contract,
}

impl LocalChain {
    /// The chain that the file `devnet.json` describes: the node's address
    /// under `l2.rpc`, and the contract's under
    /// `isonomic.contracts.AccountAdmissions`. Which chain it is comes from
    /// the node.
    ///
    /// # Errors
    ///
    /// [`ChainError`], [`ChainError::BadFile`] for any node but one at
    /// `http://127.0.0.1`.
    pub fn open(file: &Path) -> Result<Self, ChainError> {
        let text = std::fs::read(file).map_err(|_| ChainError::BadFile)?;
        let info: Value = serde_json::from_slice(&text).map_err(|_| ChainError::BadFile)?;
        let node = info["l2"]["rpc"].as_str().ok_or(ChainError::BadFile)?;
        let port = node.strip_prefix("http://127.0.0.1:");
        let port = port.and_then(|p| p.trim_end_matches('/').parse().ok());
        let rpc = Rpc::new(port.ok_or(ChainError::BadFile)?);
        let address = &info["isonomic"]["contracts"]["AccountAdmissions"];
        let address: Address = fixed(address).map_err(|_| ChainError::BadFile)?;
        let code = rpc.ask("eth_getCode", &json!([hex(&address), "latest"]))?;
        if unhex(&code)?.is_empty() {
            return Err(ChainError::NoContract);
        }
        let chain_id = quantity(&rpc.ask("eth_chainId", &json!([]))?)?;
        let contract = Contract { chain_id, address };
        Ok(LocalChain { rpc, contract })
    }

    /// The contract that takes admissions: what a wallet signs is for it.
    #[must_use]
    pub fn contract(&self) -> &Contract {
        &self.contract
    }

    /// The node's address on this computer.
    #[must_use]
    pub fn node(&self) -> String {
        self.rpc.address()
    }

    /// The account of `wallet`, each of its computers checked against the
    /// wallet's signature.
    ///
    /// # Errors
    ///
    /// [`ChainError`].
    pub fn account(&self, wallet: &Address) -> Result<WalletAccount, ChainError> {
        // Both answers are about one block, so that they agree.
        let block = self.rpc.ask("eth_blockNumber", &json!([]))?;
        let contract = &self.contract.address;
        let ask = json!({
            "to": hex(contract),
            "data": hex(&wallet::next_sequence_call(wallet)),
        });
        let next = unhex(&self.rpc.ask("eth_call", &json!([ask, block]))?)?;
        let last = quantity(&block)?;
        let answers = Answers {
            key_changes: &self.logs(wallet, &[wallet::key_change_topic()], last)?,
            next_sequence: &next,
            logs: &self.logs(contract, &wallet::log_topics(wallet), last)?,
        };
        Ok(WalletAccount::read(*wallet, &self.contract, &answers)?)
    }

    /// All logs of `address` with these first topics, up to the block `last`.
    fn logs(
        &self,
        address: &Address,
        topics: &[[u8; 32]],
        last: u64,
    ) -> Result<Vec<Log>, ChainError> {
        let topics: Vec<String> = topics.iter().map(|topic| hex(topic)).collect();
        let mut logs = Vec::new();
        for from in (0..=last).step_by(BLOCKS) {
            let to = last.min(from + BLOCKS as u64 - 1);
            let filter = json!({
                "address": hex(address),
                "topics": topics,
                "fromBlock": format!("{from:#x}"),
                "toBlock": format!("{to:#x}"),
            });
            let some = self.rpc.ask("eth_getLogs", &json!([filter]))?;
            for value in some.as_array().ok_or(ChainError::BadAnswer)? {
                logs.push(log(value)?);
            }
        }
        Ok(logs)
    }

    /// Brings a signed admission to the chain, paid with test funds, and
    /// gives the account as the chain has it afterwards.
    ///
    /// # Errors
    ///
    /// [`ChainError`], [`ChainError::NotKnown`] once it was sent.
    pub fn admit(
        &self,
        admission: &Admission,
        signature: &[u8],
    ) -> Result<WalletAccount, ChainError> {
        // The chain keeps whatever it takes, so what could not be read back
        // is not sent: another signature, or an account not read here.
        if !admission.is_signed(&self.contract, signature) {
            return Err(WalletError::NotSigned.into());
        }
        // The chain may have taken an earlier one for this computer.
        let account = self.account(&admission.wallet)?;
        if is_in(&account, admission) {
            return Ok(account);
        }
        let begun = Instant::now();
        let mut again = false;
        loop {
            let answer = self.send(&wallet::admit_call(admission, signature));
            let (nonce, said) = match answer {
                Ok(sent) => sent,
                Err(e) => {
                    if again {
                        // The account can be a block behind the refusal.
                        sleep(SETTLED);
                    }
                    return match self.account(&admission.wallet) {
                        Ok(account) if is_in(&account, admission) => Ok(account),
                        Err(_) if again => Err(ChainError::NotKnown(e.to_string())),
                        _ => Err(e),
                    };
                }
            };
            let sent = Instant::now();
            loop {
                // Once the sender's number is used, by this transaction or
                // another, this one can change nothing after the account is
                // read. Nor can one that the node said no to and does not
                // hold.
                let used = self.sent("latest").is_ok_and(|sent| sent > nonce);
                let dropped = match &said {
                    Err(e @ (ChainError::Failed(_) | ChainError::Refused(_)))
                        if sent.elapsed() > SETTLED =>
                    {
                        let holds = self.sent("pending").map(|held| held > nonce);
                        (holds == Ok(false)).then(|| e.clone())
                    }
                    _ => None,
                };
                if let Ok(account) = self.account(&admission.wallet) {
                    if is_in(&account, admission) {
                        return Ok(account);
                    }
                    if used && begun.elapsed() < PATIENCE {
                        // Sent anew, unless the contract refuses it now.
                        again = true;
                        break;
                    }
                    if let Some(e) = dropped {
                        return Err(e);
                    }
                }
                if begun.elapsed() > PATIENCE {
                    return Err(ChainError::NotKnown(match said {
                        Ok(_) => "the account does not show it".into(),
                        Err(e) => e.to_string(),
                    }));
                }
                sleep(LOOK);
            }
        }
    }

    /// Sends the contract a call: the sender's number for it, and what the
    /// node said. A node can say no and have taken it all the same, so only
    /// the account tells how it went. With an error, nothing was sent.
    fn send(&self, data: &[u8]) -> Result<(u64, Result<Value, ChainError>), ChainError> {
        let from = hex(&sender_address());
        let call = json!({
            "from": from, "to": hex(&self.contract.address), "data": hex(data),
        });
        // What the contract refuses is refused here, before anything is sent.
        let gas = quantity(&self.rpc.ask("eth_estimateGas", &json!([call]))?)?;
        let nonce = json!([from, "pending"]);
        let nonce = quantity(&self.rpc.ask("eth_getTransactionCount", &nonce)?)?;
        let price = quantity(&self.rpc.ask("eth_gasPrice", &json!([]))?)?;
        let tip = quantity(&self.rpc.ask("eth_maxPriorityFeePerGas", &json!([]))?)?;
        let terms = Terms {
            chain_id: self.contract.chain_id,
            nonce,
            tip,
            fee: price.saturating_mul(2).saturating_add(tip),
            gas: gas.saturating_add(gas / 4),
        };
        // A node keeps what the sender cannot pay for, or drops it unsaid.
        let has = self.rpc.ask("eth_getBalance", &json!([from, "latest"]))?;
        if quantity(&has).is_ok_and(|has| has < terms.gas.saturating_mul(terms.fee)) {
            return Err(ChainError::Failed("the test account has no money".into()));
        }
        let raw = signed(&terms, &self.contract.address, data);
        let said = self.rpc.ask("eth_sendRawTransaction", &json!([hex(&raw)]));
        Ok((nonce, said))
    }

    /// How many transactions of the sender are over (`latest`), or are over
    /// or held by the node (`pending`).
    fn sent(&self, block: &str) -> Result<u64, ChainError> {
        let ask = json!([hex(&sender_address()), block]);
        quantity(&self.rpc.ask("eth_getTransactionCount", &ask)?)
    }
}

/// Whether the computer that `admission` is for is in the account.
fn is_in(account: &WalletAccount, admission: &Admission) -> bool {
    let computer = account.computer(&admission.device_key);
    computer.is_some_and(|c| c.encryption_key == admission.encryption_key)
}

fn log(value: &Value) -> Result<Log, ChainError> {
    let topics = value["topics"].as_array().ok_or(ChainError::BadAnswer)?;
    let topics: Result<_, ChainError> = topics.iter().map(fixed).collect();
    Ok(Log {
        topics: topics?,
        data: unhex(&value["data"])?,
    })
}
