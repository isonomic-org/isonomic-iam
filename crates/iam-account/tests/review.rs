// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a computer shows about entries a device-role key wrote elsewhere,
//! one change at a time.

mod common;

use common::{key, Person, CHECKS};
use iam_account::managed::commit_managed_entry;
use iam_account::{review, Concern};
use id_core::log::{Commitment, Op, Role};
use id_core::{PrincipalId, PublicKey, Signer};
use id_eth::EthKey;
use id_keys::StoredKey;

/// A person with the email login's key, so two hold a device-role key.
fn person() -> (Person, PublicKey) {
    let mut p = Person::new();
    p.commit_managed();
    let own = p.log.state().keys.keys().next().expect("one").clone();
    (p, own)
}

fn add(key: &PublicKey, enc: Option<&[u8]>) -> Op {
    Op::AddKey {
        key: key.clone(),
        enc: enc.map(|e| e.to_vec().into()),
    }
}

/// What the last entry is shown as.
fn last(p: &Person, own: &PublicKey) -> Vec<Concern> {
    let from = p.log.entries().len() - 1;
    review(&p.log, from, Some(own), p.log.state().at)
}

fn at(p: &Person) -> u64 {
    p.log.state().seq
}

#[test]
fn a_changed_encryption_key_is_shown() {
    let (mut p, own) = person();
    let other = key(&p.store, "other").public_key();
    p.append(vec![add(&other, Some(&[1; 32]))]);
    assert_eq!(last(&p, &own), vec![], "a new computer brings its own");
    // The same one again changes nothing.
    p.append(vec![add(&other, Some(&[1; 32]))]);
    assert_eq!(last(&p, &own), vec![]);
    // Another, none, and one where there was none.
    for enc in [Some(&[2u8; 32][..]), None, Some(&[3; 32])] {
        p.append(vec![add(&other, enc)]);
        let changed = Concern::EncryptionKeyChanged { at: at(&p) };
        assert_eq!(last(&p, &own), vec![changed]);
    }
    // Taken out and added in one entry is a change of the same kind.
    p.append(vec![
        Op::RemoveKey(other.clone()),
        add(&other, Some(&[4; 32])),
    ]);
    let changed = Concern::EncryptionKeyChanged { at: at(&p) };
    assert_eq!(last(&p, &own), vec![changed]);
}

#[test]
fn a_wallet_or_an_owner_changed_by_a_device_role_key_is_shown() {
    let (mut p, own) = person();
    p.bind(&EthKey::generate());
    assert_eq!(last(&p, &own), vec![Concern::WalletChanged { at: at(&p) }]);
    p.unbind();
    assert_eq!(last(&p, &own), vec![Concern::WalletChanged { at: at(&p) }]);
    let elsewhere = PrincipalId::new("did:iso:elsewhere").expect("id");
    p.append(vec![Op::SetController(elsewhere)]);
    let moved = Concern::ControllerChanged { at: at(&p) };
    assert_eq!(last(&p, &own), vec![moved]);
    assert_ne!(
        Concern::WalletChanged { at: 1 }.label(),
        Concern::ControllerChanged { at: 1 }.label()
    );
}

#[test]
fn keys_are_judged_by_what_the_entry_leaves() {
    let (mut p, own) = person();
    let names = ["a", "b", "c"];
    let [a, b, c] = names.map(|n| key(&p.store, n).public_key());
    // Two added, one of them taken out again: one computer joined.
    p.append(vec![
        Op::add(a.clone()),
        Op::add(b.clone()),
        Op::RemoveKey(b.clone()),
    ]);
    assert_eq!(last(&p, &own), vec![]);
    // A key that is not in is not taken out, and is new when it comes.
    p.append(vec![Op::RemoveKey(c.clone())]);
    assert_eq!(last(&p, &own), vec![]);
    p.append(vec![Op::add(c.clone())]);
    assert_eq!(last(&p, &own), vec![]);
    // One of two removals is of a key not in: one computer went.
    p.append(vec![Op::RemoveKey(b), Op::RemoveKey(a.clone())]);
    let one = Concern::ComputerRemoved { at: at(&p) };
    assert_eq!(last(&p, &own), vec![one]);
    // And it is back.
    p.append(vec![Op::add(a)]);
    assert_eq!(last(&p, &own), vec![Concern::KeyBack { at: at(&p) }]);
    // This computer taken out and put back in the same entry is still in.
    p.append(vec![Op::RemoveKey(own.clone()), Op::add(own.clone())]);
    assert_eq!(last(&p, &own), vec![]);
}

#[test]
fn a_second_new_commitment_needs_a_computer_or_the_first_email_sign_in() {
    // The account's only computer commits the email login's key.
    let (p, own) = person();
    assert_eq!(last(&p, &own), vec![]);

    // The email login's key, or any other, adds a spare one for itself.
    let mut log = p.log.clone();
    let spare = |n: &str| Commitment::device(&key(&p.store, n).public_key());
    let mut next = log.state().next.clone();
    let signer = &p.rotation;
    next.retain(|c| c.key != signer.public_key().fingerprint());
    next.extend([spare("s1"), spare("s2")]);
    let new = key(&p.store, "new").public_key();
    let mut with_computer = log.clone();
    log.append(vec![], next.clone(), 200, signer, CHECKS)
        .expect("log rules allow it");
    let found = review(&log, 2, Some(&own), 200);
    assert_eq!(found, vec![Concern::CommitmentsAdded { at: 2 }]);
    // With one computer added, the second is its.
    with_computer
        .append(vec![Op::add(new)], next, 200, signer, CHECKS)
        .expect("log rules allow it");
    assert_eq!(review(&with_computer, 2, Some(&own), 200), vec![]);
}

#[test]
fn the_kit_s_own_changes_are_shown_as_the_kit_s() {
    let (p, own) = person();
    let mut log = p.log.clone();
    let mut next = log.state().next.clone();
    next.retain(|c| c.role == Role::Device);
    next.push(Commitment::recovery(&key(&p.store, "kit2").public_key()));
    let ops = vec![add(&own, Some(&[1; 32]))];
    log.append(ops, next, 200, &p.kit, CHECKS).expect("kit");
    let found = review(&log, 2, Some(&own), 200);
    assert_eq!(found, vec![Concern::KitUsed { at: 2 }]);
}

/// `p`'s log with one entry more, signed by its computer's rotation key
/// and committing `extra` besides a new one of its own. `without` is left
/// out.
fn signed(p: &Person, extra: &[Commitment], without: Option<Commitment>) -> Vec<Concern> {
    let mut log = p.log.clone();
    let mut next = log.state().next.clone();
    let signer = p.rotation.public_key().fingerprint();
    next.retain(|c| c.key != signer && Some(*c) != without);
    next.push(Commitment::device(
        &key(&p.store, &format!("fresh-{}", without.is_some())).public_key(),
    ));
    next.extend(extra);
    let from = log.entries().len();
    log.append(vec![], next, 300, &p.rotation, CHECKS)
        .expect("log rules allow it");
    review(&log, from, None, 300)
}

#[test]
fn a_key_committed_again_under_another_role_is_shown() {
    let (p, _) = person();
    let kit = Commitment::device(&p.kit.public_key());
    let again = vec![Concern::CommitmentsAdded { at: 2 }];
    assert_eq!(signed(&p, &[kit], None), again);
    // Also where one more new key would be fine.
    let one = Person::new();
    let its_kit = Commitment::device(&one.kit.public_key());
    let again = vec![Concern::CommitmentsAdded { at: 1 }];
    assert_eq!(signed(&one, &[its_kit], None), again);
    // In place of the email login's key, both are shown.
    let state = p.log.state();
    let device = |c: &&Commitment| c.role == Role::Device;
    let own = p.rotation.public_key().fingerprint();
    let email = state.next.iter().filter(device).find(|c| c.key != own);
    let dropped = Concern::CommitmentDropped { at: 2 };
    let both = vec![dropped, Concern::CommitmentsAdded { at: 2 }];
    assert_eq!(signed(&p, &[kit], email.copied()), both);
}

#[test]
fn the_first_email_sign_in_with_several_computers_is_not_unusual() {
    let mut p = Person::new();
    let dev = |k: &StoredKey| Commitment::device(&k.public_key());
    let kit = Commitment::recovery(&p.kit.public_key());
    let mut others = Vec::new();
    // Two more computers join, each with its own rotation key.
    for n in ["b", "c"] {
        others.push(dev(&key(&p.store, n)));
        let fresh = key(&p.store, &format!("own-{n}"));
        let next = [&others[..], &[dev(&fresh), kit]].concat();
        let ops = vec![Op::add(
            key(&p.store, &format!("computer-{n}")).public_key(),
        )];
        let at = p.log.state().at + 1;
        p.log
            .append(ops, next, at, &p.rotation, CHECKS)
            .expect("join");
        p.rotation = fresh;
    }
    let (email, own) = (key(&p.store, "email"), key(&p.store, "own"));
    let next = [&others[..], &[dev(&own), dev(&email), kit]].concat();
    let fp = email.public_key().fingerprint();
    commit_managed_entry(&mut p.log, fp, next, 300, &p.rotation, CHECKS).expect("commit");
    assert_eq!(review(&p.log, 1, None, 300), vec![]);
    // Once the email login's key is in, a spare one is shown.
    let (email2, spare) = (key(&p.store, "email2"), key(&p.store, "spare"));
    let next = [&others[..], &[dev(&own), dev(&email2), dev(&spare), kit]].concat();
    p.log
        .append(vec![], next, 310, &email, CHECKS)
        .expect("log rules allow it");
    let found = review(&p.log, 4, None, 310);
    assert_eq!(found, vec![Concern::CommitmentsAdded { at: 4 }]);
}
