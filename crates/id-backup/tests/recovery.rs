// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Recovery through the public backup API with synthetic account states.

mod common;

use common::{state, Computer};
use id_backup::wallet::{root, same_signature, KeyOf};
use id_backup::wraps::{computers, Account, Opener, RootRecord, Wraps};
use id_core::{PublicKey, Signer};
use id_eth::EthKey;

const BACKUP: (&str, u64, u64) = ("archive", 1, 1);
const KEY: [u8; 32] = [0x42; 32];

#[test]
fn signing_again_recovers_the_key_without_the_original_computer() {
    let wallet = EthKey::from_seed(&[7; 32]);
    let key = KeyOf {
        account: wallet.address(),
        chain_id: 901,
        number: 1,
    };
    let message = key.message();
    let (signed, log, writer) = {
        let computer = Computer::new(1);
        let log = state(&[&computer]);
        let first = wallet.sign_message(&message);
        let second = wallet.sign_message(&message);
        assert!(same_signature(&first, &second));
        let opener = root(&key, &wallet.address(), &first).expect("owner signature");
        let record = RootRecord::new(BACKUP.0, key.number, &opener, &computer).expect("record");
        let signed =
            Wraps::write(BACKUP, &KEY, (&computers(&log), Some(record)), &computer).expect("save");
        (signed, log, computer.public_key())
    };

    // Only the public account history and signed list survive on the service.
    let account = Account {
        state: &log,
        established: &|key: &PublicKey| key == &writer,
    };
    let list = account.read(&signed, BACKUP.0).expect("verified list");
    let fresh = wallet.sign_message(&key.message());
    let recovered = root(&key, &wallet.address(), &fresh).expect("fresh signature");
    assert_eq!(
        list.open_by_root(&recovered).expect("recover").as_slice(),
        &KEY
    );
}

#[test]
fn email_admission_alone_cannot_open_an_old_backup_but_a_survivor_can_share_it() {
    let survivor = Computer::new(1);
    let original = state(&[&survivor]);
    let signed = Wraps::write(BACKUP, &KEY, (&computers(&original), None), &survivor)
        .expect("save without a wallet");

    // Model the result of email sign-in: admission supplies no old encryption key.
    let replacement = Computer::new(2);
    let current = state(&[&survivor, &replacement]);
    let account = Account {
        state: &current,
        established: &|key: &PublicKey| key == &survivor.public_key(),
    };
    let old = account.read(&signed, BACKUP.0).expect("verified list");
    let recipient = Opener::Computer(replacement.public_key().fingerprint());
    assert!(old.open(recipient, &replacement.encryption).is_none());

    let sender = Opener::Computer(survivor.public_key().fingerprint());
    let existing = old
        .open(sender, &survivor.encryption)
        .expect("surviving device");
    let shared = old
        .rewrite(&existing, &computers(&current), &survivor)
        .expect("share");
    let next = account.read_after(&shared, &old).expect("verified update");
    assert_eq!(
        next.open(recipient, &replacement.encryption)
            .expect("replacement")
            .as_slice(),
        &KEY
    );
}
