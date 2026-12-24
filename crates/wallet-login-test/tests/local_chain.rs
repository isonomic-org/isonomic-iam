// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Wallet sign-in from start to end on a chain on this computer. The test
//! that needs the chain is run by hand (`README.md`).

use id_core::{KeyAlg, PublicKey};
use id_eth::admission::{Admission, Commit, Contract, GenesisRecord, Key, Kind};
use id_eth::wallet::{WalletAccount, WalletError};
use id_eth::EthKey;
use id_keys::{KeyStore, MemoryKeyStore};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use wallet_login_test::{ChainError, LocalChain};

fn new_key() -> PublicKey {
    let store = MemoryKeyStore::new();
    let key = store.generate(KeyAlg::P256, "key").expect("a key");
    store.public_key(&key).expect("its public half")
}

/// A computer's device key and encryption key.
fn computer() -> (PublicKey, Vec<u8>) {
    (new_key(), [&[2], &new_key().bytes[..]].concat())
}

/// The first record of an account of `wallet`, made on its first computer.
fn record(wallet: &EthKey, first: &PublicKey) -> GenesisRecord {
    let signer = Key::Public(first.clone());
    let device = Commit::Device {
        fingerprint: Key::Public(new_key()).id(),
        device: signer.id(),
    };
    let login = Commit::Login(Key::Wallet(wallet.address()).id());
    GenesisRecord {
        kind: Kind::Person,
        signer,
        next: vec![device, login],
        nonce: [1; 16],
    }
}

fn soon() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.expect("a clock").as_secs() + 600
}

#[test]
#[ignore = "needs a chain on this computer; see README.md"]
fn a_wallet_signs_in_two_computers() {
    let file = std::env::var_os("ISONOMIC_DEVNET").expect("ISONOMIC_DEVNET names devnet.json");
    let chain = LocalChain::open(&PathBuf::from(file)).expect("the chain");
    let wallet = EthKey::generate();
    let me = wallet.address();
    let sign = |a: &Admission| wallet.sign_admission(a, chain.contract());
    let refused = |a: &Admission, signature: &[u8]| {
        let answer = chain.admit(a, signature);
        assert!(matches!(answer, Err(ChainError::Refused(_))), "{answer:?}");
    };

    // The first computer: no account yet, and one signature starts it.
    let none = chain.account(&me).expect("nothing yet");
    assert_eq!((none.genesis(), none.computers().len()), (None, 0));
    let (first, first_seal) = computer();
    let record = record(&wallet, &first);
    let start = none
        .start(&record, first_seal.clone(), soon())
        .expect("a start");
    // Someone else's signature, one for another chain, one for another
    // computer, and one that is too late.
    let unsigned = |a: &Admission, signature: &[u8]| {
        let not_signed = Err(ChainError::Account(WalletError::NotSigned));
        assert_eq!(chain.admit(a, signature), not_signed);
    };
    unsigned(
        &start,
        &EthKey::generate().sign_admission(&start, chain.contract()),
    );
    let elsewhere = Contract {
        chain_id: chain.contract().chain_id + 1,
        ..*chain.contract()
    };
    unsigned(&start, &wallet.sign_admission(&start, &elsewhere));
    let swapped = Admission {
        device_key: new_key(),
        ..start.clone()
    };
    unsigned(&swapped, &sign(&start));
    let late = Admission {
        deadline: 1,
        ..start.clone()
    };
    refused(&late, &sign(&late));
    let one = chain.admit(&start, &sign(&start)).expect("signed in");
    assert_eq!(one.genesis(), record.genesis(Some(&me)).ok());
    assert_eq!(one.computers().len(), 1);

    // The second computer knows the wallet's address and nothing else.
    let seen = chain.account(&me).expect("the account");
    assert_eq!(seen, one);
    let (second, second_seal) = computer();
    let again = seen.start(&record, second_seal.clone(), soon());
    assert_eq!(again, Err(WalletError::HasAccount));
    let join = seen.admit(second.clone(), second_seal.clone(), soon());
    let join = join.expect("a computer").expect("an account");
    // For another account of the wallet than the one it has.
    let other = Admission {
        genesis: [9; 32],
        ..join.clone()
    };
    refused(&other, &sign(&other));
    let two = chain.admit(&join, &sign(&join)).expect("signed in");
    let computers: Vec<_> = two.computers().iter().map(|c| &c.device_key).collect();
    assert_eq!(computers, [&first, &second]);
    let seal = |key| two.computer(key).map(|c| &c.encryption_key);
    assert_eq!(
        (seal(&first), seal(&second)),
        (Some(&first_seal), Some(&second_seal))
    );

    // Two computers signed for at the same time: one of them comes too late.
    let place = |account: &WalletAccount| {
        let (key, seal) = computer();
        let place = account.admit(key, seal, soon()).expect("a computer");
        place.expect("an account")
    };
    let wallet_two = EthKey::generate();
    let (key, seal) = computer();
    let empty = chain.account(&wallet_two.address()).expect("nothing yet");
    let begin = empty.start(&self::record(&wallet_two, &key), seal, soon());
    let begin = begin.expect("a start");
    let signed = |a: &Admission| wallet_two.sign_admission(a, chain.contract());
    let begun = chain.admit(&begin, &signed(&begin)).expect("signed in");
    let both = [place(&begun), place(&begun)];
    let answers: Vec<_> = std::thread::scope(|scope| {
        let (chain, signed) = (&chain, &signed);
        let send = |a| scope.spawn(move || chain.admit(a, &signed(a)));
        let sending: Vec<_> = both.iter().map(send).collect();
        let done = sending.into_iter().map(|s| s.join().expect("an answer"));
        done.collect()
    });
    let taken = answers.iter().filter(|a| a.is_ok()).count();
    let late = |a: &&Result<_, _>| matches!(a, Err(ChainError::Refused(_)));
    assert_eq!((taken, answers.iter().filter(late).count()), (1, 1));

    // Two wallets at the same time: the sender's number fits one only, and
    // the other is sent anew.
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let (wallet, (key, seal)) = (EthKey::generate(), computer());
                let empty = chain.account(&wallet.address()).expect("nothing yet");
                let start = empty.start(&self::record(&wallet, &key), seal, soon());
                let start = start.expect("a start");
                let signature = wallet.sign_admission(&start, chain.contract());
                let account = chain.admit(&start, &signature).expect("signed in");
                assert_eq!(account.computers().len(), 1);
            });
        }
    });

    // Sent again it changes nothing, and the first computer sees both.
    assert_eq!(chain.admit(&join, &sign(&join)), Ok(two.clone()));
    assert_eq!(chain.account(&me), Ok(two));
    // Nobody else's account changed.
    let stranger = chain.account(&EthKey::generate().address());
    assert_eq!(stranger.expect("nothing").computers().len(), 0);
}

/// A node that passes everything on but takes no transaction.
fn unwilling(node: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("an address").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("a call");
            let mut request = vec![0; 1 << 20];
            let mut read = 0;
            let text = loop {
                read += stream.read(&mut request[read..]).expect("a request");
                let text = String::from_utf8_lossy(&request[..read]).into_owned();
                if text.ends_with('}') {
                    break text;
                }
            };
            let mut answer = String::from(
                "HTTP/1.0 200 OK\r\n\r\n{\"error\":{\"code\":-32000,\"message\":\"no thanks\"}}",
            );
            if !text.contains("eth_sendRawTransaction") {
                let mut to = TcpStream::connect(("127.0.0.1", node)).expect("the node");
                to.write_all(text.as_bytes()).expect("passed on");
                answer.clear();
                to.read_to_string(&mut answer).expect("an answer");
            }
            stream.write_all(answer.as_bytes()).expect("answered");
        }
    });
    port
}

#[test]
#[ignore = "needs a chain on this computer; see README.md"]
fn a_node_that_takes_nothing_says_so() {
    let file = std::env::var_os("ISONOMIC_DEVNET").expect("ISONOMIC_DEVNET names devnet.json");
    let text = std::fs::read_to_string(file).expect("the file");
    let mut devnet: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    let node = devnet["l2"]["rpc"].as_str().expect("a node");
    let port = node.trim_end_matches('/').rsplit(':').next();
    let port = unwilling(port.and_then(|p| p.parse().ok()).expect("a port"));
    devnet["l2"]["rpc"] = format!("http://127.0.0.1:{port}").into();
    let file = std::env::temp_dir().join(format!("unwilling-{port}.json"));
    std::fs::write(&file, devnet.to_string()).expect("a file");
    let chain = LocalChain::open(&file).expect("the chain");
    std::fs::remove_file(&file).expect("cleaned up");

    let (wallet, (key, seal)) = (EthKey::generate(), computer());
    let empty = chain.account(&wallet.address()).expect("nothing yet");
    let start = empty.start(&record(&wallet, &key), seal, soon());
    let start = start.expect("a start");
    let signature = wallet.sign_admission(&start, chain.contract());
    let answer = chain.admit(&start, &signature);
    assert_eq!(answer, Err(ChainError::Failed("no thanks".into())));
}

#[test]
fn only_a_chain_on_this_computer_is_opened() {
    let dir = std::env::temp_dir().join(format!("wallet-login-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a folder");
    let file = dir.join("devnet.json");
    let open = |node: &str| {
        let address = "0x0000000000000000000000000000000000000001";
        let text = format!(
            r#"{{"l2":{{"rpc":"{node}"}},"isonomic":{{"contracts":{{"AccountAdmissions":"{address}"}}}}}}"#
        );
        std::fs::write(&file, text).expect("a file");
        LocalChain::open(&file).err()
    };
    let bad = Some(ChainError::BadFile);
    for node in [
        "http://198.51.100.1:9545",
        "https://127.0.0.1:9545",
        "http://127.0.0.1.example.com:9545",
        "http://127.0.0.1:9545@example.com",
        "http://127.0.0.1:",
        "",
    ] {
        assert_eq!(open(node), bad, "{node}");
    }
    // A port that nothing listens on.
    let free = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr());
    let free = free.expect("a port").port();
    let answer = open(&format!("http://127.0.0.1:{free}"));
    assert_eq!(answer, Some(ChainError::NoNode));
    std::fs::remove_dir_all(&dir).expect("cleaned up");
    assert_eq!(LocalChain::open(&file).err(), bad);
}
