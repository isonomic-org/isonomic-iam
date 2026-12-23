// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Steps on a log that names a key it need not have: a removal of a key
//! that was never in, and a recovery key committed under both roles.

mod common;

use common::{key, Person, CHECKS};
use iam_account::managed::{
    admit_computer, commitment, has_managed, remove_managed_entry, Handover, Joining,
};
use iam_account::AccountError;
use id_core::log::{Commitment, Op};
use id_core::{PublicKey, Signer};
use id_keys::StoredKey;

fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

fn rec(k: &StoredKey) -> Commitment {
    Commitment::recovery(&k.public_key())
}

/// A person whose log commits `managed`, a key this test holds.
fn with_managed(p: &mut Person) -> StoredKey {
    let (managed, own) = (key(&p.store, "email"), key(&p.store, "own"));
    let next = vec![dev(&own), dev(&managed), rec(&p.kit)];
    p.log
        .append(vec![], next, 200, &p.rotation, CHECKS)
        .expect("commit");
    p.rotation = own;
    managed
}

fn admit(p: &mut Person, managed: &StoredKey, new: &PublicKey) -> Result<(), AccountError> {
    let keys = Handover {
        now: managed.public_key().fingerprint(),
        then: key(&p.store, "email-next").public_key().fingerprint(),
    };
    let joining = Joining {
        key: new.clone(),
        rotation: key(&p.store, "first").public_key().fingerprint(),
    };
    admit_computer(&mut p.log, joining, keys, 300, managed, CHECKS).map(|_| ())
}

#[test]
fn a_removal_of_a_key_never_in_does_not_keep_a_computer_out() {
    let mut p = Person::new();
    let new = key(&p.store, "new").public_key();
    p.append(vec![Op::RemoveKey(new.clone())]);
    // Nor does one added and taken out by the same entry.
    p.append(vec![Op::add(new.clone()), Op::RemoveKey(new.clone())]);
    let managed = with_managed(&mut p);
    admit(&mut p, &managed, &new).expect("never was in");
    assert!(p.log.state().keys.contains_key(&new));

    // One that was in and was taken out stays out.
    let mut p = Person::new();
    p.append(vec![Op::add(new.clone())]);
    p.append(vec![Op::RemoveKey(new.clone())]);
    let managed = with_managed(&mut p);
    assert_eq!(admit(&mut p, &managed, &new), Err(AccountError::BadEntry));
}

#[test]
fn a_kit_key_committed_under_both_roles_still_removes_the_managed_key() {
    let mut p = Person::new();
    let managed = with_managed(&mut p);
    let fp = managed.public_key().fingerprint();
    // The computer's key commits the kit's key as a device key too.
    let own = key(&p.store, "own-2");
    let next = vec![dev(&own), dev(&managed), dev(&p.kit), rec(&p.kit)];
    p.log
        .append(vec![], next, 210, &p.rotation, CHECKS)
        .expect("log rules allow it");
    let kit2 = key(&p.store, "kit2");
    // Every other device commitment still has to stay, and none may come.
    for next in [
        vec![rec(&kit2)],
        vec![dev(&own), dev(&key(&p.store, "spare")), rec(&kit2)],
        vec![dev(&own), dev(&kit2), rec(&kit2)],
        vec![dev(&own), commitment(fp), rec(&kit2)],
        vec![dev(&own), dev(&p.kit)],
    ] {
        let r = remove_managed_entry(&mut p.log, fp, next, 220, &p.kit, CHECKS);
        assert_eq!(r.map(|_| ()), Err(AccountError::BadEntry));
    }
    let next = vec![dev(&own), rec(&kit2)];
    let state = remove_managed_entry(&mut p.log, fp, next, 220, &p.kit, CHECKS).expect("kit");
    assert!(!has_managed(state, &fp));
    assert!(state.next.contains(&dev(&own)));
}
