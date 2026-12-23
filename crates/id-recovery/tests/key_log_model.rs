// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The key log through random lives, held to a plain model.
//!
//! Every life is a sequence of attempted entries: everyday appends (signing
//! keys, an owner, a wallet), rotations, revocations and recoveries from the
//! kit, with faults mixed in. The model knows no keys and no bytes. It keeps
//! numbers, and judges each attempt by the rules the specification lists.
//! The real log must accept and refuse exactly what the model does, for the
//! same reason, and say the same about the identity afterwards.
//!
//! The model lives in `key_log_model/model.rs`, the keys and kits it names
//! in `key_log_model/world.rs`, and the choice of steps in
//! `key_log_model/planner.rs`.

#[path = "key_log_model/model.rs"]
mod model;
#[path = "key_log_model/planner.rs"]
mod planner;
#[path = "key_log_model/world.rs"]
mod world;

use id_core::log::{replay, BindingCheck, Directory, Kind, Log, LogError, Op, Role, DOMAIN};
use id_core::{Signed, Signer};
use id_eth::EthBinding;
use model::{kit_side, Change, Model, Refused, Rot, Step};
use planner::{Planner, Rng};
use std::collections::BTreeMap;
use world::{signing_key, World};

const LIVES: u64 = 32;
/// Attempts per life before the log is closed for good.
const STEPS: usize = 40;
/// Attempts on the closed log.
const AFTER: usize = 3;
const KITS: usize = 4;

// ----------------------------------------------------------------- the test

/// What the lives ran into, so the test can tell it met every rule.
#[derive(Default)]
struct Seen {
    accepted: BTreeMap<Role, u32>,
    refused: BTreeMap<Refused, u32>,
    both_roles: u32,
    kits_replaced: u32,
    spent_kits: u32,
    wallets: u32,
    forks: u32,
}

fn through_bytes(entries: &[Signed]) -> Vec<Signed> {
    let bytes = entries.iter().map(|e| e.to_bytes().expect("encode"));
    bytes
        .map(|b| Signed::from_bytes(&b).expect("decode"))
        .collect()
}

#[test]
fn random_lives_of_a_key_log_match_the_model() {
    let world = World::new();
    let checks: [&dyn BindingCheck; 1] = [&EthBinding];
    let mut seen = Seen::default();
    for life in 0..LIVES {
        let mut planner = Planner {
            rng: Rng((life + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)),
            fresh: 0,
            retired: Vec::new(),
            unused: [0; KITS],
        };
        let first_kit = (life % KITS as u64) as usize;
        let mut next = vec![
            planner.new_device(),
            (Rot::Kit(first_kit, 0), Role::Recovery),
        ];
        if life % 5 == 0 {
            next.push(planner.new_device());
        }
        // One life in three is an agent's, which starts with an owner.
        let agent = life % 3 == 0;
        let mut model = Model {
            signing: BTreeMap::from([(0, None)]),
            next,
            wallet: None,
            owner: agent.then_some(0),
            seq: 0,
            at: 1_000,
        };
        planner.accepted(&[], &model.next);
        let first = signing_key(0);
        let mut log = Log::create(
            if agent { Kind::Agent } else { Kind::Person },
            model.owner.map(|n| world.owners[n as usize].clone()),
            vec![Op::add(first.public_key())],
            world.commitments(&model.next),
            model.at,
            &first,
        )
        .expect("create");
        let id = log.id().clone();
        world.assert_same(
            log.state(),
            &model,
            &id,
            &format!("life {life}, first entry"),
        );

        // The model after each entry, and the role each entry was signed
        // under.
        let mut history = vec![model.clone()];
        let mut roles = vec![None];
        let mut directory = Directory::default();
        directory.accept(log.entries(), &checks).expect("first");
        let mut unseen = false;

        for turn in 0..STEPS + 1 + AFTER {
            let note = format!("life {life}, turn {turn}");
            let step = if turn == STEPS {
                planner.close(&model)
            } else {
                planner.plan(&model)
            };

            // Each kit knows its turn from the head of the log alone. A kit
            // with no turn has to try every key to learn that, so only one
            // is asked, in a few of the lives.
            let mut asked = life % 8 != 0 || turn != STEPS / 2;
            for (kit, words) in world.kits.iter().enumerate() {
                let due = model.kit_turn(kit);
                let quick = due.is_some() || kit_side(&model.next).is_empty();
                if quick || !std::mem::replace(&mut asked, true) {
                    let found = words.find(log.state()).map(|key| key.index());
                    assert_eq!(found, due, "{note}: kit {kit}");
                    seen.spent_kits += u32::from(!quick);
                }
            }

            let entry = model.seq + 1;
            let before = (log.state().clone(), model.clone());
            let judged = model.apply(&step);
            let signer = world.rotation(step.signer);
            let got = log
                .append(
                    world.ops(&step.changes, &id),
                    world.commitments(&step.next),
                    step.at,
                    &*signer,
                    &checks,
                )
                .cloned();
            match judged {
                Ok(role) => {
                    let state = got.unwrap_or_else(|e| panic!("{note}: {step:?} refused: {e}"));
                    world.assert_same(&state, &model, &id, &note);
                    let last = log.entries().last().expect("an entry");
                    assert_eq!(state.head, last.id(DOMAIN), "{note}: head");
                    assert_eq!(log.entries().len() as u64, entry + 1, "{note}");
                    planner.accepted(&before.1.next, &model.next);
                    history.push(model.clone());
                    roles.push(Some(role));
                    *seen.accepted.entry(role).or_default() += 1;
                    let as_device = (step.signer, Role::Device);
                    if role == Role::Recovery && before.1.next.contains(&as_device) {
                        seen.both_roles += 1;
                    }
                    let kits = |m: &Model| -> Vec<bool> {
                        (0..KITS).map(|k| m.kit_turn(k).is_some()).collect()
                    };
                    if !model.next.is_empty() && kits(&model) != kits(&before.1) {
                        seen.kits_replaced += 1;
                    }
                    if model.wallet.is_some() && model.wallet != before.1.wallet {
                        seen.wallets += 1;
                    }
                }
                Err(refused) => {
                    let error = Some(refused.as_error(entry));
                    assert_eq!(got.err(), error, "{note}: {step:?}");
                    assert_eq!(model, before.1, "{note}: the model stays");
                    assert_eq!(*log.state(), before.0, "{note}: the log stays");
                    assert_eq!(log.entries().len() as u64, entry, "{note}");
                    *seen.refused.entry(refused).or_default() += 1;
                }
            }

            // A verifier that looks in now and then learns something exactly
            // when an entry was accepted since it last looked.
            unseen |= judged.is_ok();
            if planner.rng.below(5) == 0 || turn == STEPS + AFTER {
                let version = directory.version();
                let known = directory.accept(log.entries(), &checks).expect("follows");
                assert_eq!(known, log.state(), "{note}: the verifier's view");
                assert_eq!(directory.version() > version, unseen, "{note}");
                unseen = false;
            }
        }

        // A closed log has nothing committed, and the attempts after the
        // close were all refused.
        let closed = history
            .iter()
            .position(|m| m.next.is_empty())
            .expect("closed");
        assert_eq!(closed + 1, history.len(), "life {life}: closed for good");

        // Anyone handed the bytes reads the same history: every prefix
        // replays to what the model said at that point.
        let shown = through_bytes(log.entries());
        assert_eq!(shown.len(), history.len());
        assert_eq!(
            replay(&shown, &checks).expect("replays"),
            *log.state(),
            "life {life}"
        );
        for (len, model) in history.iter().enumerate().map(|(i, m)| (i + 1, m)) {
            if len % 10 == 0 || len == history.len() {
                let state = replay(&shown[..len], &checks).expect("a prefix replays");
                world.assert_same(&state, model, &id, &format!("life {life}, first {len}"));
                assert_eq!(state.head, shown[len - 1].id(DOMAIN));
            }
        }
        let reopened = Log::open(shown.clone(), &checks).expect("opens");
        assert_eq!(reopened.state(), log.state(), "life {life}: reopened");

        // A second branch grows from a random point, signed by any key
        // committed there. The verifier that followed the real log refuses
        // it; one that saw the branch first refuses the real log. Each names
        // the entry where they part and the role that signed it.
        let kept = planner.rng.below(shown.len() as u64 - 1) as usize + 1;
        let mut then = history[kept - 1].clone();
        let committed: Vec<Rot> = then.next.iter().map(|c| c.0).collect();
        let signer = planner.rng.pick(&committed).expect("a committed key");
        let mut next = vec![planner.new_device()];
        next.extend(
            then.next
                .iter()
                .filter(|c| c.1 == Role::Recovery && c.0 != signer),
        );
        let step = Step {
            signer,
            changes: vec![Change::Add(planner.fresh(), None)],
            next,
            at: then.at,
        };
        let role = then.apply(&step).expect("the model accepts the branch");
        let mut branch = Log::open(shown[..kept].to_vec(), &checks).expect("opens");
        let key = world.rotation(signer);
        let state = branch
            .append(
                world.ops(&step.changes, &id),
                world.commitments(&step.next),
                step.at,
                &*key,
                &checks,
            )
            .expect("the branch is a valid log");
        world.assert_same(state, &then, &id, &format!("life {life}, branch"));
        let fork = |by: Role| LogError::Fork {
            at: kept as u64,
            by_recovery: by == Role::Recovery,
        };
        let refused = directory.accept(branch.entries(), &checks).err();
        assert_eq!(refused, Some(fork(role)), "life {life}: the branch");
        assert_eq!(directory.state(&id), Some(log.state()));
        let mut newcomer = Directory::default();
        newcomer.accept(branch.entries(), &checks).expect("first");
        let real = roles[kept].expect("a later entry has a signer role");
        let refused = newcomer.accept(&shown, &checks).err();
        assert_eq!(refused, Some(fork(real)), "life {life}: the real log");
        let older = newcomer.accept(&shown[..kept], &checks).expect("older");
        assert_eq!(older, branch.state(), "life {life}: an older copy");
        assert_eq!(newcomer.version(), 1);
        seen.forks += u32::from(role != real);
    }

    // The lives met every rule often enough to mean something. These
    // minimum counts hold only for the fixed seeds each life's Rng starts
    // from: a change to LIVES, STEPS, AFTER, the seeds or the planner's
    // weights can push a count under its floor with nothing wrong in the log.
    for role in [Role::Device, Role::Recovery] {
        let count = seen.accepted.get(&role).copied().unwrap_or(0);
        assert!(count >= 150, "only {count} entries accepted from {role:?}");
    }
    for refused in [
        Refused::Backwards,
        Refused::NotCommitted,
        Refused::Reused,
        Refused::RecoveryChanged,
        Refused::BrokenKey,
        Refused::Binding,
    ] {
        let count = seen.refused.get(&refused).copied().unwrap_or(0);
        assert!(count >= 15, "only {count} entries refused as {refused:?}");
    }
    assert!(
        seen.both_roles >= 5,
        "{} both-role signers",
        seen.both_roles
    );
    assert!(seen.kits_replaced >= 20, "{} new kits", seen.kits_replaced);
    assert!(
        seen.spent_kits >= 3,
        "{} kits with no turn",
        seen.spent_kits
    );
    assert!(seen.wallets >= 20, "{} wallets bound", seen.wallets);
    assert!(seen.forks >= 5, "{} forks across roles", seen.forks);
}
