// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The calls an account makes for a user operation, and what each one does
//! in plain words, for the sheet a person reads before a computer signs.
//!
//! [`execute`] writes the calls as the account contract's
//! `execute(bytes32 mode, bytes executionData)` takes them, in the two modes
//! it has: one call in the single mode of ERC-7579, all zeros
//! (`target ‖ value ‖ data`), more in the batch mode, `0x01` then zeros
//! (`abi.encode(Execution[])`). No call goes to the zero address. [`read_execute`] reads such call data back,
//! and only in the exact form [`execute`] writes, so what the sheet shows is
//! what the account will do. [`Call::action`] says what a call does.

use crate::abi::{offset, padded, right, selector, size, word, Word};
use crate::Address;
use std::fmt;

const EXECUTE: &str = "execute(bytes32,bytes)";
const TRANSFER: &str = "transfer(address,uint256)";
const APPROVE: &str = "approve(address,uint256)";
const TRANSFER_FROM: &str = "transferFrom(address,address,uint256)";
const APPROVE_ALL: &str = "setApprovalForAll(address,bool)";
/// The account's mode for one call: all zeros.
const SINGLE: Word = [0; 32];
/// The account's mode for a batch: the call type `0x01`, then zeros.
const BATCH: Word = {
    let mut mode = [0; 32];
    mode[0] = 1;
    mode
};

/// One call an account makes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Call {
    /// The contract or address called; never zero, which accounts read in
    /// different ways. The account calls itself by its own address.
    pub target: Address,
    /// The ether sent with it, in wei.
    pub value: Word,
    /// The call's data; empty to only send ether.
    pub data: Vec<u8>,
}

/// What a call does, as a person reads it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Sends ether with no data. A contract there still runs the code it
    /// has for taking ether.
    Send { to: Address, wei: Word },
    /// Moves tokens of an ERC-20 contract, in the token's smallest units.
    Transfer {
        token: Address,
        to: Address,
        units: Word,
    },
    /// Lets `spender` move tokens: of an ERC-20 contract, up to `units` in
    /// its smallest units (with no limit from [`NO_LIMIT`] on); of an
    /// ERC-721 collection, which writes the call the same way, the one
    /// token numbered `units`. Which of the two it is, only the chain knows.
    Approve {
        token: Address,
        spender: Address,
        units: Word,
    },
    /// Moves tokens from `from`: of an ERC-20 contract, `units` in its
    /// smallest units; of an ERC-721 collection, the token numbered `units`.
    TransferFrom {
        token: Address,
        from: Address,
        to: Address,
        units: Word,
    },
    /// Lets `operator` move every token of a collection (ERC-721 or
    /// ERC-1155), or takes that back.
    ApproveAll {
        collection: Address,
        operator: Address,
        allowed: bool,
    },
    /// Calls the account itself, such as to change its keys.
    OwnAccount { function: Function, wei: Word },
    /// Has the account call its own `execute`, to make calls this sheet
    /// does not show. The account contract takes `execute` from the entry
    /// point alone, so it fails; nobody should ask for it.
    Nested { wei: Word },
    /// Calls the zero address, which some accounts read as themselves and
    /// others as address zero. [`execute`] never writes such a call.
    Zero { function: Function, wei: Word },
    /// Any other call, and the ether sent with it.
    Other {
        target: Address,
        function: Function,
        wei: Word,
    },
}

/// What a call's data names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Function {
    /// No data at all.
    Nothing,
    /// Fewer bytes than a selector, which go to the target's fallback.
    Bytes(usize),
    /// A function, by the selector its data starts with.
    Named([u8; 4]),
}

impl Function {
    fn of(data: &[u8]) -> Self {
        match data {
            [] => Function::Nothing,
            [a, b, c, d, ..] => Function::Named([*a, *b, *c, *d]),
            short => Function::Bytes(short.len()),
        }
    }

    fn selector(self) -> Option<[u8; 4]> {
        match self {
            Function::Named(f) => Some(f),
            Function::Nothing | Function::Bytes(_) => None,
        }
    }
}

impl fmt::Display for Function {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Function::Nothing => f.write_str("with no function"),
            Function::Bytes(n) => write!(f, "with {n} bytes of data and no function"),
            Function::Named(s) => write!(f, "function 0x{}", id_core::hex(s)),
        }
    }
}

impl Call {
    /// What the call does when `account` makes it.
    #[must_use]
    pub fn action(&self, account: &Address) -> Action {
        let function = Function::of(&self.data);
        let wei = self.value;
        if self.target == *account {
            if function == Function::Named(selector(EXECUTE)) {
                return Action::Nested { wei };
            }
            return Action::OwnAccount { function, wei };
        }
        if self.target == [0; 20] {
            return Action::Zero { function, wei };
        }
        if self.data.is_empty() {
            return Action::Send {
                to: self.target,
                wei,
            };
        }
        let token = self.target;
        let named = function
            .selector()
            .filter(|_| wei == [0; 32])
            .and_then(|f| {
                Some(match f {
                    f if f == selector(TRANSFER) => {
                        let [to, units] = self.args()?;
                        Action::Transfer {
                            token,
                            to: address(&to)?,
                            units,
                        }
                    }
                    f if f == selector(APPROVE) => {
                        let [spender, units] = self.args()?;
                        Action::Approve {
                            token,
                            spender: address(&spender)?,
                            units,
                        }
                    }
                    f if f == selector(TRANSFER_FROM) => {
                        let [from, to, units] = self.args()?;
                        let (from, to) = (address(&from)?, address(&to)?);
                        Action::TransferFrom {
                            token,
                            from,
                            to,
                            units,
                        }
                    }
                    f if f == selector(APPROVE_ALL) => {
                        let [operator, allowed] = self.args()?;
                        let allowed = match allowed {
                            w if w == [0; 32] => false,
                            w if w == right(&[1]) => true,
                            _ => return None,
                        };
                        let operator = address(&operator)?;
                        Action::ApproveAll {
                            collection: token,
                            operator,
                            allowed,
                        }
                    }
                    _ => return None,
                })
            });
        named.unwrap_or(Action::Other {
            target: self.target,
            function,
            wei,
        })
    }

    /// The `N` words after the selector, if the data is exactly those.
    fn args<const N: usize>(&self) -> Option<[Word; N]> {
        let rest = self.data.get(4..).filter(|rest| rest.len() == 32 * N)?;
        let mut out = [[0; 32]; N];
        for (i, w) in out.iter_mut().enumerate() {
            *w = *word(rest, 32 * i)?;
        }
        Some(out)
    }
}

/// The address in a word, if the word is written as the ABI writes one.
fn address(word: &Word) -> Option<Address> {
    let (zeros, address) = word.split_at(12);
    zeros
        .iter()
        .all(|b| *b == 0)
        .then(|| address.try_into().ok())?
}

/// The call data of a user operation that has the account make `calls`, in
/// order; a batch reverts whole when one of its calls fails. `None` for no
/// calls, and for a call to the zero address, which one account reads as
/// itself and another as address zero.
#[must_use]
pub fn execute(calls: &[Call]) -> Option<Vec<u8>> {
    if calls.iter().any(|c| c.target == [0; 20]) {
        return None;
    }
    let (mode, data) = match calls {
        [] => return None,
        [one] => (SINGLE, [&one.target[..], &one.value, &one.data].concat()),
        many => (BATCH, batch(many)),
    };
    Some([&selector(EXECUTE)[..], &mode, &offset(64), &padded(&data)].concat())
}

/// `abi.encode(Execution[])`, an execution being `(address target, uint256
/// value, bytes callData)`.
fn batch(calls: &[Call]) -> Vec<u8> {
    let each: Vec<Vec<u8>> = calls
        .iter()
        .map(|c| {
            [
                &right(&c.target)[..],
                &c.value,
                &offset(96),
                &padded(&c.data),
            ]
            .concat()
        })
        .collect();
    let mut out = [offset(32), offset(calls.len())].concat();
    let mut at = 32 * calls.len();
    for one in &each {
        out.extend_from_slice(&offset(at));
        at += one.len();
    }
    out.extend(each.concat());
    out
}

/// The calls in a user operation's call data, if it is exactly what
/// [`execute`] writes for them.
#[must_use]
pub fn read_execute(call_data: &[u8]) -> Option<Vec<Call>> {
    let (head, rest) = call_data.split_first_chunk::<4>()?;
    if *head != selector(EXECUTE) {
        return None;
    }
    let mode = word(rest, 0)?;
    let data = crate::abi::bytes(rest, 32)?;
    let calls = match *mode {
        BATCH => read_batch(data)?,
        SINGLE => {
            let (target, rest) = data.split_first_chunk::<20>()?;
            let (value, data) = rest.split_first_chunk::<32>()?;
            vec![Call {
                target: *target,
                value: *value,
                data: data.to_vec(),
            }]
        }
        _ => return None,
    };
    // Only the one way of writing them: anything else could be read one way
    // here and another by the contract.
    (execute(&calls)? == call_data).then_some(calls)
}

fn read_batch(data: &[u8]) -> Option<Vec<Call>> {
    let list = data.get(size(data, 0)?..)?;
    let n = size(list, 0)?;
    let items = list.get(32..)?;
    // Each call takes four words at least, so a count past that is a lie.
    if n.checked_mul(32 * 5)? > items.len() {
        return None;
    }
    (0..n)
        .map(|i| {
            let item = items.get(size(items, 32 * i)?..)?;
            let target = word(item, 0)?[12..].try_into().ok()?;
            Some(Call {
                target,
                value: *word(item, 32)?,
                data: crate::abi::bytes(item, 64)?.to_vec(),
            })
        })
        .collect()
}

/// An address as a wallet shows it: with the capitals of EIP-55, which a
/// person can check against the address they were given.
#[must_use]
pub fn checksummed(address: &Address) -> String {
    let lower = id_core::hex(address);
    let hash = crate::keccak256(&[lower.as_bytes()]);
    let letters = lower.chars().enumerate().map(|(i, c)| {
        let nibble = (hash[i / 2] >> (4 * (1 - i % 2))) & 0xf;
        if nibble >= 8 {
            c.to_ascii_uppercase()
        } else {
            c
        }
    });
    format!("0x{}", letters.collect::<String>())
}

/// A number of 256 bits in decimal, with `decimals` of its digits after the
/// point and no zeros at the end of them.
#[must_use]
pub fn decimal(number: &Word, decimals: usize) -> String {
    // Long division by ten, a byte at a time, until nothing is left.
    let mut rest = *number;
    let mut digits = Vec::new();
    while rest != [0; 32] || digits.len() <= decimals {
        let mut carry = 0u16;
        for byte in &mut rest {
            let current = (carry << 8) | u16::from(*byte);
            *byte = (current / 10) as u8;
            carry = current % 10;
        }
        digits.push(b'0' + carry as u8);
    }
    digits.reverse();
    let (whole, fraction) = digits.split_at(digits.len() - decimals);
    let fraction = std::str::from_utf8(fraction)
        .unwrap_or_default()
        .trim_end_matches('0');
    let whole = std::str::from_utf8(whole).unwrap_or_default();
    if fraction.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{fraction}")
    }
}

/// Ether in wei, in words.
fn ether(wei: &Word) -> String {
    format!("{} ETH", decimal(wei, 18))
}

/// From this many of a token's smallest units on, an allowance is said to
/// have no limit: 2^128, far past any token's supply, and below the
/// "infinite" amounts apps ask for, such as 2^255 or every bit set.
pub const NO_LIMIT: Word = {
    let mut w = [0; 32];
    w[15] = 1;
    w
};

/// What a number in a token call is when the token is a collection, whose
/// calls `approve` and `transferFrom` are written as a token's are.
fn numbered(units: &Word) -> String {
    format!(
        ", or the one numbered {} if it is a collection",
        decimal(units, 0)
    )
}

/// The ether a call sends, if any, after what it does.
fn sending(f: &mut fmt::Formatter<'_>, wei: &Word) -> fmt::Result {
    if *wei == [0; 32] {
        return Ok(());
    }
    write!(f, ", sending {}", ether(wei))
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let a = checksummed;
        match self {
            Action::Send { to, wei } => write!(f, "Send {} to {}", ether(wei), a(to)),
            Action::Transfer { token, to, units } => write!(
                f,
                "Send {} units of the token at {} to {}",
                decimal(units, 0),
                a(token),
                a(to)
            ),
            Action::Approve {
                token,
                spender,
                units,
            } if *units >= NO_LIMIT => write!(
                f,
                "Let {} move all of your tokens at {}, with no limit{}",
                a(spender),
                a(token),
                numbered(units)
            ),
            Action::Approve {
                token,
                spender,
                units,
            } => write!(
                f,
                "Let {} move up to {} units of your tokens at {}{}",
                a(spender),
                decimal(units, 0),
                a(token),
                numbered(units)
            ),
            Action::TransferFrom {
                token,
                from,
                to,
                units,
            } => write!(
                f,
                "Move {} units of the tokens at {}{}, from {} to {}",
                decimal(units, 0),
                a(token),
                numbered(units),
                a(from),
                a(to)
            ),
            Action::ApproveAll {
                collection,
                operator,
                allowed: true,
            } => write!(
                f,
                "Let {} move every one of your tokens at {}",
                a(operator),
                a(collection)
            ),
            Action::ApproveAll {
                collection,
                operator,
                allowed: false,
            } => write!(
                f,
                "Stop {} from moving your tokens at {}",
                a(operator),
                a(collection)
            ),
            Action::Nested { wei } => {
                f.write_str(
                    "Have your account make more calls, which are not shown here: do not sign this",
                )?;
                sending(f, wei)
            }
            Action::Zero { function, wei } => {
                write!(
                    f,
                    "Call the zero address, which may be your own account, {function}"
                )?;
                sending(f, wei)
            }
            Action::OwnAccount { function, wei } => {
                write!(f, "Call your own account, {}", function)?;
                sending(f, wei)
            }
            Action::Other {
                target,
                function,
                wei,
            } => {
                write!(f, "Call {}, {}", a(target), function)?;
                sending(f, wei)
            }
        }
    }
}
