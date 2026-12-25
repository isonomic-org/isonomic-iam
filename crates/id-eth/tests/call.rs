// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The calls an account makes, written as its contract takes them, read
//! back only in that form, and said in plain words.

#[path = "support/hex.rs"]
mod hex;

use hex::{bytes, fixed};
use id_eth::call::{checksummed, decimal, execute, read_execute, Action, Call};

const ACCOUNT: [u8; 20] = [0xac; 20];

fn number(n: u128) -> [u8; 32] {
    let mut out = [0; 32];
    out[16..].copy_from_slice(&n.to_be_bytes());
    out
}

fn word(n: usize) -> Vec<u8> {
    number(n as u128).to_vec()
}

fn token_call(function: &str, to: [u8; 20], units: u128) -> Vec<u8> {
    let mut data = bytes(function);
    data.extend_from_slice(&[0; 12]);
    data.extend_from_slice(&to);
    data.extend_from_slice(&number(units));
    data
}

fn send(to: u8, wei: u128) -> Call {
    Call {
        target: [to; 20],
        value: number(wei),
        data: Vec::new(),
    }
}

#[test]
fn addresses_carry_the_capitals_of_eip_55() {
    // The examples in EIP-55 itself.
    for text in [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ] {
        let address: [u8; 20] = fixed(&text[2..].to_lowercase());
        assert_eq!(checksummed(&address), text);
    }
}

#[test]
fn numbers_are_written_in_decimal() {
    assert_eq!(decimal(&number(0), 18), "0");
    assert_eq!(decimal(&number(1_500_000_000_000_000_000), 18), "1.5");
    assert_eq!(decimal(&number(1), 18), "0.000000000000000001");
    assert_eq!(decimal(&number(1234), 0), "1234");
    assert_eq!(
        decimal(&[0xff; 32], 0),
        "115792089237316195423570985008687907853269984665640564039457584007913129639935"
    );
}

#[test]
fn one_call_is_written_in_the_single_mode() {
    let call = Call {
        target: [0x11; 20],
        value: number(5),
        data: vec![1, 2, 3],
    };
    let data = execute(std::slice::from_ref(&call)).expect("a call");
    // execute(bytes32,bytes), the zero mode, where the bytes start, then
    // `target ‖ value ‖ data`, 55 bytes, in two words.
    let mut expected = bytes("e9ae5c53");
    expected.extend([0; 32]);
    expected.extend(word(64));
    expected.extend(word(55));
    expected.extend([0x11; 20]);
    expected.extend(number(5));
    expected.extend([1, 2, 3]);
    expected.resize(expected.len() + 9, 0);
    assert_eq!(data, expected);
    assert_eq!(read_execute(&data), Some(vec![call]));
}

#[test]
fn several_calls_are_written_as_a_batch() {
    let calls = vec![
        send(0x22, 7),
        Call {
            target: [0x33; 20],
            value: number(0),
            data: vec![9; 33],
        },
    ];
    let data = execute(&calls).expect("calls");
    let mut mode = [0; 32];
    mode[0] = 1;
    assert_eq!(data[4..36], mode);
    // `abi.encode(Execution[])`, as Solidity writes it.
    let first = [vec![0; 12], vec![0x22; 20], word(7), word(96), word(0)].concat();
    let second = [
        vec![0; 12],
        vec![0x33; 20],
        word(0),
        word(96),
        word(33),
        vec![9; 33],
        vec![0; 31],
    ]
    .concat();
    let list = [
        word(32),
        word(2),
        word(64),
        word(64 + first.len()),
        first,
        second,
    ]
    .concat();
    assert_eq!(data[36..68], word(64)[..]);
    assert_eq!(data[68..100], word(list.len())[..]);
    assert_eq!(data[100..], list[..]);
    assert_eq!(read_execute(&data), Some(calls));
}

#[test]
fn nothing_but_the_one_way_of_writing_calls_is_read() {
    assert_eq!(execute(&[]), None);
    // A call to zero: one account reads it as itself, another as zero.
    assert_eq!(execute(&[Call::default()]), None);
    assert_eq!(execute(&[send(0x22, 7), Call::default()]), None);
    let data = execute(&[send(0x22, 7), send(0x33, 8)]).expect("calls");
    let mut longer = data.clone();
    longer.extend([0; 32]);
    assert_eq!(read_execute(&longer), None);
    let mut other_mode = data.clone();
    other_mode[4] = 2;
    assert_eq!(read_execute(&other_mode), None);
    let mut other_function = data.clone();
    other_function[0] ^= 1;
    assert_eq!(read_execute(&other_function), None);
    // The same calls with their bytes further on: the contract would read
    // them, but they are not written the one way.
    let mut moved = data[..36].to_vec();
    moved.extend(word(96));
    moved.extend([0; 32]);
    moved.extend_from_slice(&data[68..]);
    assert_eq!(read_execute(&moved), None);
    // A count of calls the data cannot hold.
    let mut many = data.clone();
    many[100 + 63] = 0xff;
    assert_eq!(read_execute(&many), None);
    for cut in 0..data.len() {
        assert_eq!(read_execute(&data[..cut]), None, "cut at {cut}");
    }
}

#[test]
fn each_call_is_said_in_plain_words() {
    let token = [0x44; 20];
    let to = [0x55; 20];
    let transfer = Call {
        target: token,
        value: number(0),
        data: token_call("a9059cbb", to, 1000),
    };
    let t = checksummed(&token);
    let o = checksummed(&to);
    assert_eq!(
        transfer.action(&ACCOUNT),
        Action::Transfer {
            token,
            to,
            units: number(1000)
        }
    );
    assert_eq!(
        transfer.action(&ACCOUNT).to_string(),
        format!("Send 1000 units of the token at {t} to {o}")
    );
    let approve = |units| Call {
        target: token,
        value: number(0),
        data: token_call("095ea7b3", to, units),
    };
    assert_eq!(
        approve(5).action(&ACCOUNT).to_string(),
        format!("Let {o} move up to 5 units of your tokens at {t}, or the one numbered 5 if it is a collection")
    );
    let mut unlimited = approve(0);
    let end = unlimited.data.len();
    unlimited.data[end - 32..].fill(0xff);
    assert_eq!(
        unlimited.action(&ACCOUNT).to_string(),
        format!(
            "Let {o} move all of your tokens at {t}, with no limit, or the one numbered {} if it \
             is a collection",
            decimal(&[0xff; 32], 0)
        )
    );
    assert_eq!(
        send(0x55, 1_500_000_000_000_000_000)
            .action(&ACCOUNT)
            .to_string(),
        format!("Send 1.5 ETH to {o}")
    );
    let own = Call {
        target: ACCOUNT,
        value: number(0),
        data: bytes("deadbeef"),
    };
    assert_eq!(
        own.action(&ACCOUNT).to_string(),
        "Call your own account, function 0xdeadbeef"
    );
}

#[test]
fn a_token_call_not_written_the_one_way_is_said_as_a_plain_call() {
    let token = [0x44; 20];
    let other = |data: Vec<u8>, wei| Call {
        target: token,
        value: number(wei),
        data,
    };
    let good = token_call("a9059cbb", [0x55; 20], 1);
    // Ether sent with it, a dirty address word, or bytes past its end.
    let mut dirty = good.clone();
    dirty[4] = 1;
    let mut longer = good.clone();
    longer.push(0);
    for (data, wei) in [
        (good.clone(), 1),
        (dirty, 0),
        (longer, 0),
        (good[..30].to_vec(), 0),
    ] {
        let action = other(data, wei).action(&ACCOUNT);
        assert!(matches!(action, Action::Other { .. }), "{action:?}");
    }
    assert_eq!(
        other(good, 2_000_000_000_000_000_000)
            .action(&ACCOUNT)
            .to_string(),
        format!(
            "Call {}, function 0xa9059cbb, sending 2 ETH",
            checksummed(&token)
        )
    );
}

#[test]
fn more_token_calls_and_odd_calls_are_said_in_plain_words() {
    let token = [0x44; 20];
    let to = [0x55; 20];
    let from = [0x66; 20];
    let (t, o, fr) = (checksummed(&token), checksummed(&to), checksummed(&from));
    let call = |data: Vec<u8>, wei| Call {
        target: token,
        value: number(wei),
        data,
    };
    let mut move_from = token_call("23b872dd", from, 0);
    move_from.truncate(4 + 32);
    move_from.extend_from_slice(&[0; 12]);
    move_from.extend_from_slice(&to);
    move_from.extend_from_slice(&number(42));
    let moved = call(move_from, 0).action(&ACCOUNT);
    assert_eq!(
        moved,
        Action::TransferFrom {
            token,
            from,
            to,
            units: number(42)
        }
    );
    assert_eq!(
        moved.to_string(),
        format!(
            "Move 42 units of the tokens at {t}, or the one numbered 42 if it is a collection, \
             from {fr} to {o}"
        )
    );
    let all = |allowed| call(token_call("a22cb465", to, allowed), 0).action(&ACCOUNT);
    assert_eq!(
        all(1).to_string(),
        format!("Let {o} move every one of your tokens at {t}")
    );
    assert_eq!(
        all(0).to_string(),
        format!("Stop {o} from moving your tokens at {t}")
    );
    assert!(matches!(all(2), Action::Other { .. }));

    // "Infinite" amounts apps ask for are said to have no limit; less is a
    // number.
    let amount = |top: &[u8]| {
        let mut data = token_call("095ea7b3", to, 0);
        let end = data.len();
        data[end - 32..end - 32 + top.len()].copy_from_slice(top);
        call(data, 0).action(&ACCOUNT).to_string()
    };
    assert!(amount(&[0x80]).contains("with no limit, or the one numbered"));
    assert!(amount(&[0xff; 32]).contains("with no limit, or the one numbered"));
    let mut at_limit = [0; 16];
    at_limit[15] = 1;
    assert!(amount(&at_limit).contains("with no limit, or the one numbered"));
    let below = [[0; 16], [0xff; 16]].concat();
    assert!(amount(&below).contains(&format!("up to {} units", u128::MAX)));

    // Ether sent to the account is said, and zero is not the account.
    let paid = Call {
        target: ACCOUNT,
        value: number(5_000_000_000_000_000_000),
        data: bytes("deadbeef"),
    };
    assert_eq!(
        paid.action(&ACCOUNT).to_string(),
        "Call your own account, function 0xdeadbeef, sending 5 ETH"
    );
    let zero = Call {
        target: [0; 20],
        value: number(0),
        data: vec![1, 2, 3],
    };
    assert_eq!(
        zero.action(&ACCOUNT).to_string(),
        "Call the zero address, which may be your own account, with 3 bytes of data and no \
         function"
    );
}

#[test]
fn calls_hidden_inside_a_call_to_the_account_are_flagged() {
    let inner = execute(&[send(0x22, 7)]).expect("a call");
    let nested = Call {
        target: ACCOUNT,
        value: number(0),
        data: inner,
    };
    assert_eq!(nested.action(&ACCOUNT), Action::Nested { wei: number(0) });
    assert!(nested
        .action(&ACCOUNT)
        .to_string()
        .ends_with("do not sign this"));
}
