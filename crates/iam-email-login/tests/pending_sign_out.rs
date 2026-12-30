// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Sign-out while other computers join or the update answer is lost.

mod common;

use common::*;
use iam_account::{sign_out_entry, sign_out_next, Reach};
use iam_email_login::mock::MockService;
use iam_email_login::{Call, Client, LoginError, Refusal, Request, Service, Unreachable};
use id_core::{Signed, Signer};

struct Race<'a> {
    mock: &'a mut MockService,
    first: &'a First,
    second: &'a Computer,
    third: &'a Computer,
    updates: Vec<Vec<Signed>>,
}

impl Service for Race<'_> {
    fn call(&mut self, bytes: &[u8]) -> Result<Vec<u8>, Unreachable> {
        let (request, signer) = Request::open(bytes).expect("signed request");
        assert_eq!(signer, self.second.device.public_key());
        if let Call::Update { log } = request.call {
            if self.updates.is_empty() {
                join(self.mock, self.third, &self.first.email, None).expect("competing join");
            }
            self.updates.push(log);
        }
        self.mock.call(bytes)
    }
}

#[test]
fn a_join_between_fetch_and_update_requires_a_new_removal() {
    let (mut mock, first, second, mut joined) = two_computers();
    let third = computer(&first.store, "third");
    mock.advance(60);
    let now = mock.now();
    let mut race = Race {
        mock: &mut mock,
        first: &first,
        second: &second,
        third: &third,
        updates: Vec::new(),
    };
    let rotation = fp(&second.rotation);
    client(&second.device)
        .pending_sign_out(&mut joined.log, rotation)
        .retry(client(&second.device), &mut race, &second.rotation, now)
        .expect("retry");
    assert_eq!(race.updates.len(), 2);
    let (old, new) = (&race.updates[0], &race.updates[1]);
    assert_eq!(new.len(), old.len() + 1);
    assert_ne!(old.last(), new.last());
    assert_eq!(joined.log.entries(), new.as_slice());
    let state = joined.log.state();
    assert!(state.keys.contains_key(&first.device.public_key()));
    assert!(state.keys.contains_key(&third.device.public_key()));
    assert!(state.next.contains(&dev(&third.rotation)));
    assert!(!state.keys.contains_key(&second.device.public_key()));
    assert!(!state.next.contains(&dev(&second.rotation)));
}

struct Lost<'a> {
    mock: &'a mut MockService,
    deliver: bool,
}

impl Service for Lost<'_> {
    fn call(&mut self, bytes: &[u8]) -> Result<Vec<u8>, Unreachable> {
        let (request, _) = Request::open(bytes).expect("signed request");
        if matches!(request.call, Call::Update { .. }) {
            if self.deliver {
                self.mock.call(bytes)?;
            }
            return Err(Unreachable);
        }
        self.mock.call(bytes)
    }
}

#[test]
fn a_survivor_confirms_the_removal_even_after_a_later_join() {
    let (mut mock, first, second, mut joined) = two_computers();
    let now = mock.now();
    let mut pending =
        client(&second.device).pending_sign_out(&mut joined.log, fp(&second.rotation));
    let mut lost = Lost {
        mock: &mut mock,
        deliver: true,
    };
    assert_eq!(
        pending.retry(client(&second.device), &mut lost, &second.rotation, now),
        Err(LoginError::Unreachable)
    );
    mock.advance(60);
    let now = mock.now();
    let third = computer(&first.store, "third");
    let latest = join(&mut mock, &third, &first.email, None).expect("later join");
    assert_eq!(
        pending.retry(client(&second.device), &mut mock, &second.rotation, now),
        Err(LoginError::Refused(Refusal::NotAComputer))
    );
    assert_eq!(
        pending.confirm_with_peer(&client(&third.device), &latest.log, &mut mock, now),
        Err(LoginError::NotThisAccount)
    );
    pending
        .confirm_with_peer(&client(&first.device), &first.log, &mut mock, now)
        .expect("confirmed by survivor");
    assert_eq!(joined.log.entries(), latest.log.entries());
}

#[test]
fn another_removal_of_the_same_device_is_not_an_acknowledgement() {
    let (mut mock, first, second, mut joined) = two_computers();
    let before = joined.log.clone();
    let now = mock.now();
    let rotation = fp(&second.rotation);
    let mut pending = client(&second.device).pending_sign_out(&mut joined.log, rotation);
    let mut lost = Lost {
        mock: &mut mock,
        deliver: false,
    };
    assert_eq!(
        pending.retry(client(&second.device), &mut lost, &second.rotation, now),
        Err(LoginError::Unreachable)
    );
    assert_eq!(
        pending.confirm_with_peer(&client(&first.device), &first.log, &mut mock, now),
        Err(LoginError::Behind)
    );
    mock.advance(1);
    let now = mock.now();
    let mut other = before.clone();
    let next = sign_out_next(before.state(), &rotation);
    sign_out_entry(&mut other, &second.device, next, now, &second.rotation, &[]).expect("other");
    client(&second.device)
        .update(&mut mock, &before, &other, now)
        .expect("different removal");
    assert_eq!(
        pending.confirm_with_peer(&client(&first.device), &first.log, &mut mock, now),
        Err(LoginError::Fork)
    );
    assert_eq!(joined.log.entries(), before.entries());
}

#[test]
fn wrong_keys_and_local_only_mode_leave_the_acknowledged_log_intact() {
    let (mut mock, first, second, mut joined) = two_computers();
    let now = mock.now();
    let mut pending =
        client(&second.device).pending_sign_out(&mut joined.log, fp(&second.rotation));
    assert_eq!(
        pending.retry(client(&first.device), &mut mock, &second.rotation, now),
        Err(LoginError::NotThisAccount)
    );
    assert_eq!(
        pending.retry(client(&second.device), &mut mock, &first.rotation, now),
        Err(LoginError::NotThisAccount)
    );
    let local = Client::new(&second.device, Reach::ONLY_THIS_DEVICE);
    assert_eq!(
        pending.retry(local, &mut mock, &second.rotation, now),
        Err(LoginError::OnlyThisDevice)
    );
    assert_eq!(mock.log_of(first.log.id()), Some(joined.log.entries()));
}

#[test]
fn an_acknowledged_branch_is_never_replaced_by_a_competing_join() {
    let (mut mock, first, second, mut joined) = two_computers();
    let now = mock.now();
    let replacement = key(&first.store, "replacement");
    let mut next = joined.log.state().next.clone();
    next.retain(|c| *c != dev(&first.rotation));
    next.push(dev(&replacement));
    joined
        .log
        .append(Vec::new(), next, now, &first.rotation, &[])
        .expect("committed rotation");
    let committed = joined.log.clone();
    mock.advance(60);
    let third = computer(&first.store, "third");
    let competing = join(&mut mock, &third, &first.email, None).expect("join");
    let now = mock.now();
    let mut pending =
        client(&second.device).pending_sign_out(&mut joined.log, fp(&second.rotation));
    assert_eq!(
        pending.retry(client(&second.device), &mut mock, &second.rotation, now),
        Err(LoginError::Fork)
    );
    assert_eq!(joined.log.entries(), committed.entries());
    assert_eq!(mock.log_of(first.log.id()), Some(competing.log.entries()));
}
