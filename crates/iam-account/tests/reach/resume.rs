// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Turning "Only this device" off again: what shows, and what goes
//! through, once the switch is off.

use super::*;

#[test]
fn turning_only_this_device_off_shows_the_last_answer_then_reads_once() {
    let mut e = Engine::new(Start::EmailAccount, OFF);
    e.chain.anchor = e.head_anchor();
    e.run(Path::ChainCheck).expect("check");
    assert_eq!(e.last, Some(AnchorStatus::Anchored));
    let anchored = e.log.state().seq;

    // Paused, the person keeps working here: two entries are written.
    e.reach = ON;
    e.write_here();
    e.write_here();
    e.run(Path::ChainCheck).expect("quiet");
    assert_eq!(e.status(), Some(ChainStatus::CheckingPaused));

    // Turned off, the last answer shows again before any new read.
    e.reach = OFF;
    assert_eq!(e.chain.reads, 1);
    assert_eq!(e.status(), Some(ChainStatus::OnChain));
    e.run(Path::ChainCheck).expect("check");
    assert_eq!(e.chain.reads, 2);
    assert_eq!(e.last, Some(AnchorStatus::Pending { anchored }));
    assert_eq!(e.status(), Some(ChainStatus::OnChain));

    // Once their statements reach the chain, they are anchored.
    e.chain.anchor = e.head_anchor();
    e.run(Path::ChainCheck).expect("check");
    assert_eq!(e.chain.reads, 3);
    assert_eq!(e.last, Some(AnchorStatus::Anchored));
}

#[test]
fn an_anchor_that_moved_on_while_paused_reads_checking_after_resume() {
    let mut e = Engine::new(Start::EmailAccount, OFF);
    e.chain.anchor = e.head_anchor();
    e.run(Path::ChainCheck).expect("check");
    e.reach = ON;
    let further = e.log.state().seq + 2;
    e.chain.anchor = Some(Anchor {
        position: further,
        head: Digest::of("test", b"newer"),
    });
    e.run(Path::ChainCheck).expect("quiet");
    assert_eq!(e.chain.reads, 1);

    e.reach = OFF;
    assert_eq!(e.status(), Some(ChainStatus::OnChain), "the last answer");
    e.run(Path::ChainCheck).expect("check");
    assert_eq!(e.chain.reads, 2);
    assert_eq!(e.last, Some(AnchorStatus::Behind { anchored: further }));
    assert_eq!(e.status(), Some(ChainStatus::Checking));
}

#[test]
fn a_fork_that_appeared_while_paused_is_found_on_the_first_check_after() {
    let mut e = Engine::new(Start::WalletAccount, OFF);
    e.chain.anchor = e.head_anchor();
    e.run(Path::ChainCheck).expect("check");
    e.reach = ON;
    e.chain.anchor = Some(Anchor {
        position: 1,
        head: Digest::of("test", b"another history"),
    });
    for _ in 0..10 {
        e.run(Path::ChainCheck).expect("quiet");
    }
    let paused = e.status().expect("line");
    assert!(!paused.is_alarming(), "nothing is known while paused");

    e.reach = OFF;
    assert_eq!(e.status(), Some(ChainStatus::OnChain));
    e.run(Path::ChainCheck).expect("check");
    assert_eq!(e.chain.reads, 2);
    assert_eq!(e.last, Some(AnchorStatus::Fork { at: 1 }));
    let found = e.status().expect("line");
    assert_eq!(found, ChainStatus::ForkFound);
    assert!(found.is_alarming());
}

#[test]
fn a_step_refused_while_paused_goes_through_unchanged_once_the_switch_is_off() {
    let cases = [
        (Start::EmailAccount, Path::SetStrict),
        (Start::EmailAccount, Path::SignOut),
        (Start::EmailAccount, Path::LinkWallet),
        (Start::EmailAccount, Path::ChangeEmail),
        (Start::EmailAccount, Path::Approve),
        (Start::EmailAccount, Path::JoinWithEmailCode),
        (Start::EmailAccount, Path::Close),
        (Start::WalletAccount, Path::AddEmail),
        (Start::Local, Path::SignInWithEmail),
        (Start::Local, Path::ConnectWallet),
    ];
    for (start, path) in cases {
        let mut e = Engine::new(start, ON);
        e.chain.anchor = e.head_anchor();
        let before = e.snapshot();
        assert_eq!(e.run(path), Err(AccountError::OnlyThisDevice));
        assert_eq!(e.snapshot(), before);

        // Turning the switch off sends nothing on its own.
        e.reach = OFF;
        assert!(e.login.calls.is_empty(), "{path:?}");
        assert_eq!(e.chain.reads, 0, "{path:?}");
        assert_eq!(e.snapshot(), before);

        // The person tries again, and the step does what it always does.
        run_and_check_off(&mut e, path);
        assert_ne!(e.snapshot(), before, "{path:?} went through");
    }

    // Linking, then unlinking once the log drops the binding.
    let mut e = Engine::new(Start::EmailAccount, ON);
    assert_eq!(e.run(Path::LinkWallet), Err(AccountError::OnlyThisDevice));
    e.reach = OFF;
    run_and_check_off(&mut e, Path::LinkWallet);
    e.reach = ON;
    assert_eq!(e.run(Path::UnlinkWallet), Err(AccountError::OnlyThisDevice));
    assert!(e.account.methods().wallet.is_some());
    e.reach = OFF;
    run_and_check_off(&mut e, Path::UnlinkWallet);
    assert_eq!(e.account.methods().wallet, None);
}

#[test]
fn a_computer_that_joined_while_paused_is_shown_once_after_resume() {
    let mut e = Engine::new(Start::EmailAccount, OFF);
    e.chain.anchor = e.head_anchor();
    e.run(Path::ChainCheck).expect("check");
    assert!(e.notices().is_empty());

    // While this computer is paused, the email login lets another one in.
    e.reach = ON;
    let mut published = e.log.clone();
    let (d2, r2, m2) = (e.key("d2"), e.key("r2"), e.key("m2"));
    let m1 = e.managed.take().expect("managed key");
    let keys = Handover {
        now: fp(&m1),
        then: fp(&m2),
    };
    let joining = Joining {
        key: d2.public_key(),
        rotation: fp(&r2),
    };
    let next = admission_next(published.state(), keys, fp(&r2));
    let at = e.at();
    admit_entry(&mut published, joining, keys, next, at, &m1, CHECKS).expect("admit");
    e.chain.anchor = Some(Anchor {
        position: published.state().seq,
        head: published.state().head,
    });
    e.chain.published = Some(published);
    for _ in 0..10 {
        e.run(Path::ChainCheck).expect("quiet");
        assert!(e.notices().is_empty(), "nothing read while paused");
    }
    assert_eq!(e.chain.reads, 1);

    // After resume the first check takes in the entry, and the computer
    // is shown once.
    e.reach = OFF;
    assert!(e.notices().is_empty(), "not before a check");
    e.run(Path::ChainCheck).expect("check");
    assert_eq!(e.chain.reads, 2);
    assert_eq!(e.last, Some(AnchorStatus::Anchored));
    let shown = e.notices();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].0, NEW_COMPUTER_NOTICE);
    assert_eq!(shown[0].1.computer, d2.public_key());
    assert_eq!(shown[0].1.at, at);
    e.run(Path::ChainCheck).expect("check");
    assert!(e.notices().is_empty(), "not again once seen");
}

#[test]
fn toggling_only_this_device_only_counts_while_off() {
    assert_eq!(Reach::default(), OFF, "off by default");
    for reach in [ON, OFF] {
        for &step in Step::ALL {
            let go = reach.gate(step) == Gate::Go;
            assert_eq!(reach.chain(), go, "{reach:?} {step:?}");
            assert_eq!(reach.email_login(), go, "{reach:?} {step:?}");
            assert_eq!(reach.allow(step).is_ok(), go);
        }
    }

    let mut e = Engine::new(Start::EmailAccount, OFF);
    e.chain.anchor = e.head_anchor();
    let mut reads = 0;
    let mut calls = 0;
    for round in 0..6 {
        e.reach = if round % 2 == 0 { ON } else { OFF };
        let off = !e.reach.only_this_device;
        for _ in 0..3 {
            e.run(Path::ChainCheck).expect("check");
        }
        let strict = e.run(Path::SetStrict);
        if off {
            assert_eq!(strict, Ok(()));
            reads += 3;
            calls += 1;
        } else {
            assert_eq!(strict, Err(AccountError::OnlyThisDevice));
            assert_eq!(e.status(), Some(ChainStatus::CheckingPaused));
        }
        assert_eq!(e.chain.reads, reads, "round {round}");
        assert_eq!(e.login.calls.len(), calls, "round {round}");
    }
    assert!(e.account.strict_sign_in(), "turned on, off and on again");
    assert_eq!(e.last, Some(AnchorStatus::Anchored));
}
