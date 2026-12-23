// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! "Only this device" on every account path, and resuming once it is off.
//!
//! What is covered, and what is not:
//!
//! - The crate's gate itself: [`Reach::gate`], [`Reach::allow`],
//!   [`Reach::chain`] and [`Reach::email_login`] for every [`Step`], and the
//!   status line through [`Account::chain_status_with`].
//! - The account's own methods ([`Account::admit`],
//!   [`Account::sign_in_with_email`], [`Account::change_email`] and the
//!   rest) do not take a [`Reach`] and do not check the switch; the code
//!   that calls them has to ask the gate first. These tests stand in for
//!   that caller with a small engine of their own ([`Engine::run`]) that
//!   asks the gate and only then calls the account methods. The chain and
//!   the email login are fakes in this file that count their calls. So the
//!   tests show that a caller which asks the gate first touches nothing
//!   while the switch is on and resumes correctly once it is off, and that
//!   the account methods then behave as they do without the switch. They
//!   do not show that a real caller asks the gate.

use iam_account::managed::{
    admission_next, admit_entry, commit_managed_entry, commitment as managed, Handover, Joining,
};
use iam_account::notice::{Join, Shown};
use iam_account::{
    anchor_status, devices, sign_out_entry, Account, AccountError, AccountKind, Admission, Anchor,
    AnchorStatus, ChainStatus, Email, Gate, JoinWay, Network, Reach, Step, NEW_COMPUTER_NOTICE,
};
use id_core::log::{BindingCheck, Commitment, Kind, Log, Op, State, DOMAIN};
use id_core::{Digest, KeyAlg, Signer};
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

mod engine;
mod resume;

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

const ON: Reach = Reach {
    only_this_device: true,
};
const OFF: Reach = Reach {
    only_this_device: false,
};

const EMAIL: &str = "ana@example.com";
const NEW_EMAIL: &str = "bea@example.com";

fn email(text: &str) -> Email {
    Email::parse(text).expect("email")
}

fn fp(k: &StoredKey) -> Digest {
    k.public_key().fingerprint()
}

/// Every answer the background check can have left behind, and none.
fn every_answer() -> [Option<AnchorStatus>; 6] {
    [
        None,
        Some(AnchorStatus::NotAnchored),
        Some(AnchorStatus::Anchored),
        Some(AnchorStatus::Pending { anchored: 0 }),
        Some(AnchorStatus::Behind { anchored: 9 }),
        Some(AnchorStatus::Fork { at: 0 }),
    ]
}

/// The chain as the engine sees it: it counts reads and answers with the
/// head it holds. `published` is the account's log as its other computers
/// wrote it, taken in by the check when this computer's log is behind.
#[derive(Default)]
struct Chain {
    reads: usize,
    anchor: Option<Anchor>,
    published: Option<Log>,
}

impl Chain {
    fn read(&mut self) -> Option<Anchor> {
        self.reads += 1;
        self.anchor
    }
}

/// The email login: it records every call.
#[derive(Default)]
struct EmailLogin {
    calls: Vec<&'static str>,
}

/// One way the engine reaches for the network, under the step that gates it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    ChainCheck,
    SignInWithEmail,
    ConnectWallet,
    JoinWithEmailCode,
    JoinWithKit,
    SignOut,
    LinkWallet,
    UnlinkWallet,
    AddEmail,
    ChangeEmail,
    RemoveEmail,
    SetStrict,
    Approve,
    Close,
}

impl Path {
    /// The step a path is gated by.
    fn step(self) -> Step {
        match self {
            Path::ChainCheck => Step::ChainCheck,
            Path::SignInWithEmail
            | Path::ConnectWallet
            | Path::JoinWithEmailCode
            | Path::JoinWithKit => Step::SignIn,
            Path::SignOut => Step::SignOut,
            Path::LinkWallet | Path::UnlinkWallet => Step::LinkWallet,
            Path::AddEmail | Path::ChangeEmail | Path::RemoveEmail => Step::ChangeEmail,
            Path::SetStrict => Step::SetStrict,
            Path::Approve => Step::Approve,
            Path::Close => Step::Close,
        }
    }
}

/// The engine's paths under each step. A step added later has none until
/// it is given some here, and the completeness test then fails.
fn paths(step: Step) -> &'static [Path] {
    match step {
        Step::ChainCheck => &[Path::ChainCheck],
        Step::SignIn => &[
            Path::SignInWithEmail,
            Path::ConnectWallet,
            Path::JoinWithEmailCode,
            Path::JoinWithKit,
        ],
        Step::SignOut => &[Path::SignOut],
        Step::LinkWallet => &[Path::LinkWallet, Path::UnlinkWallet],
        Step::ChangeEmail => &[Path::AddEmail, Path::ChangeEmail, Path::RemoveEmail],
        Step::SetStrict => &[Path::SetStrict],
        Step::Approve => &[Path::Approve],
        Step::Close => &[Path::Close],
        _ => &[],
    }
}

/// What a computer starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    Local,
    EmailAccount,
    WalletAccount,
}

const STARTS: [Start; 3] = [Start::Local, Start::EmailAccount, Start::WalletAccount];

/// A stand-in for the code that calls the account methods: it asks the
/// gate first, and only then calls the account method, touches the fake
/// chain or email login and keeps the account's own change.
struct Engine {
    reach: Reach,
    account: Account,
    log: Log,
    network: Network,
    last: Option<AnchorStatus>,
    chain: Chain,
    login: EmailLogin,
    store: Arc<dyn KeyStore>,
    labels: u32,
    device: StoredKey,
    rotation: StoredKey,
    managed: Option<StoredKey>,
    wallet: EthKey,
    admissions: Vec<Admission>,
    signed_out_of: Option<Log>,
    closed: bool,
    seen: Shown,
}

/// Everything a refused step must leave as it was.
#[derive(Debug, PartialEq)]
struct Snapshot {
    account: Account,
    state: State,
    last: Option<AnchorStatus>,
    admissions: Vec<Admission>,
    signed_out: bool,
    closed: bool,
}

/// A log of the engine's own, before the gate lets it be kept.
struct Draft {
    log: Log,
    rotation: Option<StoredKey>,
}

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

/// A new identity: one device key, its rotation key and a recovery kit.
fn identity(store: &Arc<dyn KeyStore>, labels: &mut u32) -> (Log, StoredKey, StoredKey) {
    *labels += 1;
    let n = *labels;
    let (d, r, kit) = (
        key(store, &format!("device-{n}")),
        key(store, &format!("rotation-{n}")),
        key(store, &format!("kit-{n}")),
    );
    let next = vec![
        Commitment::device(&r.public_key()),
        Commitment::recovery(&kit.public_key()),
    ];
    let log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(d.public_key())],
        next,
        100,
        &d,
    )
    .expect("create");
    (log, d, r)
}

/// True when `newer` holds every entry of `held`, in order, and more.
fn continues(newer: &Log, held: &Log) -> bool {
    let ids = |l: &Log| -> Vec<Digest> { l.entries().iter().map(|e| e.id(DOMAIN)).collect() };
    let (newer, held) = (ids(newer), ids(held));
    newer.len() > held.len() && newer.starts_with(&held)
}

/// Runs `path` with the switch off and checks that the account changed
/// exactly as the crate's own method says, and that the fakes were called
/// as the path needs.
fn run_and_check_off(e: &mut Engine, path: Path) {
    assert_eq!(e.reach.gate(path.step()), Gate::Go);
    let before = e.account.clone();
    let before_log = e.log.clone();
    let reads = e.chain.reads;
    let calls = e.login.calls.len();
    let result = e.run(path);
    let new_calls: Vec<&str> = e.login.calls[calls..].to_vec();
    let call = |name: &'static str, ok: bool| if ok { vec![name] } else { vec![] };
    let admitted = |r: &Result<(), AccountError>, e: &Engine| {
        r.clone().map(|()| *e.admissions.last().expect("admission"))
    };
    match path {
        Path::ChainCheck => {
            assert_eq!(result, Ok(()));
            let checked = before.kind().is_account();
            assert_eq!(e.chain.reads, reads + usize::from(checked), "{path:?}");
            if checked {
                assert_eq!(e.last, Some(anchor_status(&e.log, e.chain.anchor)));
            }
            assert_eq!(e.account, before);
            assert!(new_calls.is_empty());
        }
        Path::SignInWithEmail => {
            let expected = before.sign_in_with_email(email(EMAIL));
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert_eq!(new_calls, call("sign in with email", result.is_ok()));
        }
        Path::ConnectWallet => {
            let expected = before.connect_wallet(e.log.state());
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert!(new_calls.is_empty());
        }
        Path::JoinWithEmailCode => {
            assert_eq!(admitted(&result, e), before.admit(JoinWay::EmailCode));
            assert_eq!(new_calls, call("join with email code", result.is_ok()));
            assert_eq!(e.account, before);
        }
        Path::JoinWithKit => {
            assert_eq!(admitted(&result, e), before.admit(JoinWay::RecoveryKit));
            assert!(new_calls.is_empty());
            assert_eq!(e.account, before);
        }
        Path::Approve => {
            assert_eq!(admitted(&result, e), before.admit(JoinWay::Approval));
            assert!(new_calls.is_empty());
            assert_eq!(e.account, before);
        }
        Path::SignOut => {
            let guard = before.sign_out_guard(devices(&before_log).len(), true);
            assert_eq!(result.clone(), guard.map(|_| ()));
            if result.is_ok() {
                let left = e.signed_out_of.as_ref().expect("signed out");
                assert!(devices(left).is_empty(), "this computer's key is gone");
                assert_eq!(e.account.kind(), AccountKind::Local);
                assert_ne!(e.account.id(), before.id());
            }
            let told = result.is_ok() && before.methods().email.is_some();
            assert_eq!(new_calls, call("sign out", told));
        }
        Path::LinkWallet => {
            let expected = before.link_wallet(e.log.state());
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert!(new_calls.is_empty());
        }
        Path::UnlinkWallet => {
            let expected = before.unlink_wallet(e.log.state());
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert!(new_calls.is_empty());
        }
        Path::AddEmail => {
            let expected = before.add_email(email(EMAIL));
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert_eq!(new_calls, call("add email", result.is_ok()));
        }
        Path::ChangeEmail => {
            let expected = before.change_email(email(NEW_EMAIL));
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert_eq!(new_calls, call("change email", result.is_ok()));
        }
        Path::RemoveEmail => {
            let expected = before.remove_email();
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert_eq!(new_calls, call("remove email", result.is_ok()));
        }
        Path::SetStrict => {
            let expected = before.with_strict_sign_in(!before.strict_sign_in());
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert_eq!(new_calls, call("set strict", result.is_ok()));
        }
        Path::Close => {
            let open = before.kind().is_account();
            assert_eq!(result.is_ok(), open);
            assert_eq!(e.closed, open);
            let told = open && before.methods().email.is_some();
            assert_eq!(new_calls, call("close account", told));
        }
    }
    if path != Path::ChainCheck {
        assert_eq!(e.chain.reads, reads, "{path:?} reads no chain");
    }
    if result.is_err() {
        assert_eq!(e.log.state(), before_log.state(), "{path:?} kept nothing");
        assert_eq!(e.account, before);
    }
}

#[test]
fn every_step_is_listed_once_and_only_the_chain_check_is_background() {
    // `Step::ALL` is declared together with the enum, so it holds every
    // step. The count makes a new step fail here until these tests take
    // it into account.
    assert_eq!(Step::ALL.len(), 8, "a new step needs tests");
    for (i, step) in Step::ALL.iter().enumerate() {
        assert!(!Step::ALL[..i].contains(step), "{step:?} listed once");
    }

    let background: Vec<Step> = Step::ALL
        .iter()
        .copied()
        .filter(|s| s.is_background())
        .collect();
    assert_eq!(background, [Step::ChainCheck]);

    // Every step has paths, and each path is gated by the step it is under.
    for &step in Step::ALL {
        assert!(!paths(step).is_empty(), "{step:?} has a path");
        for path in paths(step) {
            assert_eq!(path.step(), step);
        }
    }
}

#[test]
fn only_this_device_refuses_every_step_and_changes_nothing() {
    for start in STARTS {
        let mut e = Engine::new(start, ON);
        e.last = Some(AnchorStatus::Anchored);
        e.chain.anchor = e.head_anchor();
        let before = e.snapshot();
        for &step in Step::ALL {
            let expected = if step.is_background() {
                Gate::Paused
            } else {
                Gate::TurnOffFirst
            };
            assert_eq!(e.reach.gate(step), expected);
            assert_eq!(e.reach.allow(step), Err(AccountError::OnlyThisDevice));
            for &path in paths(step) {
                let result = e.run(path);
                if step.is_background() {
                    assert_eq!(result, Ok(()), "a paused check is quiet");
                } else {
                    assert_eq!(result, Err(AccountError::OnlyThisDevice), "{path:?}");
                }
                assert_eq!(e.chain.reads, 0, "{start:?} {path:?}");
                assert!(e.login.calls.is_empty(), "{start:?} {path:?}");
                assert_eq!(e.snapshot(), before, "{start:?} {path:?}");
            }
        }
    }
}

#[test]
fn only_this_device_pauses_background_checks_and_reads_checking_paused() {
    for start in [Start::EmailAccount, Start::WalletAccount] {
        let mut e = Engine::new(start, ON);
        e.chain.anchor = e.head_anchor();
        for answer in every_answer() {
            e.last = answer;
            for _ in 0..50 {
                e.run(Path::ChainCheck).expect("quiet");
            }
            assert_eq!(e.chain.reads, 0);
            assert_eq!(e.last, answer, "the last answer stays as it was");
            // A fork already found is not checked here: what the line
            // shows for it while paused is decided elsewhere.
            if matches!(answer, Some(AnchorStatus::Fork { .. })) {
                continue;
            }
            let status = e.status().expect("an account has a line");
            assert_eq!(status, ChainStatus::CheckingPaused);
            assert_eq!(status.label(), "Checking paused");
            assert!(!status.is_alarming());
        }
        e.network = Network::NotLive;
        for answer in every_answer() {
            e.last = answer;
            e.run(Path::ChainCheck).expect("quiet");
            assert_eq!(e.status(), Some(ChainStatus::NotOnChainYet));
        }
        assert_eq!(e.chain.reads, 0);
    }
    let mut local = Engine::new(Start::Local, ON);
    for answer in every_answer() {
        local.last = answer;
        assert_eq!(local.status(), None, "a local identity has no line");
    }
}

#[test]
fn with_only_this_device_off_every_path_goes_and_does_what_the_account_says() {
    for start in STARTS {
        for &step in Step::ALL {
            for &path in paths(step) {
                let mut e = Engine::new(start, OFF);
                e.chain.anchor = e.head_anchor();
                run_and_check_off(&mut e, path);
            }
        }
        // Each background check reads the chain exactly once.
        let mut e = Engine::new(start, OFF);
        let checked = usize::from(e.account.kind().is_account());
        for n in 1..=5 {
            e.run(Path::ChainCheck).expect("check");
            assert_eq!(e.chain.reads, n * checked, "{start:?}");
        }
    }
}
