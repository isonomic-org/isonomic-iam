// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The entry that adds a computer on the owner wallet's signature: what it
//! leaves in the log, who is told, and what is refused.

mod common;

use common::{key, wallet_state, Person, CHECKS};
use iam_account::notice::{joins, verify_notice, Notice, NoticeError};
use iam_account::{
    devices, sign_out_entry, sign_out_next, Account, AccountError, AccountState, AdmissionContract,
    JoinWay, JoiningKeys, KeyHolder, SignOutGuard, WalletJoin, WalletRefusal,
};
use id_core::log::{Log, LogError, Op, Role, MAX_ENTRIES, RECOVERY_ENTRIES};
use id_core::Signer;
use id_eth::EthKey;
use id_keys::StoredKey;

const CONTRACT: AdmissionContract = AdmissionContract {
    chain_id: 8453,
    address: [0xad; 20],
};
const NOW: u64 = 1_000_000;

struct Newcomer {
    device: StoredKey,
    rotation: StoredKey,
}

fn newcomer(p: &Person) -> Newcomer {
    newcomer_named(p, "new")
}

impl Newcomer {
    fn keys(&self) -> JoiningKeys<'_> {
        JoiningKeys {
            device: &self.device,
            rotation: self.rotation.public_key().fingerprint(),
        }
    }
}

/// An encryption key of the right shape.
fn enc() -> Vec<u8> {
    [&[2, 4][..], &[7; 64]].concat()
}

/// A store takes each label once.
fn newcomer_named(p: &Person, label: &str) -> Newcomer {
    Newcomer {
        device: key(&p.store, label),
        rotation: key(&p.store, &format!("{label}-rotation")),
    }
}

fn wallet_account() -> (Person, EthKey, Account) {
    let mut p = Person::new();
    let wallet = EthKey::generate();
    p.bind_owner(&wallet);
    let account = p.local().connect_wallet(p.log.state()).expect("connect");
    (p, wallet, account)
}

fn request(log: &Log, wallet: &EthKey, n: &Newcomer) -> WalletJoin {
    WalletJoin {
        account: wallet.address(),
        wallet: wallet.address(),
        genesis: log.id().genesis().expect("an id"),
        device_key: n.device.public_key(),
        encryption_key: enc(),
        sequence: log.state().vouched.map_or(0, |n| n + 1),
        deadline: NOW + 600,
        contract: CONTRACT,
    }
}

#[test]
fn one_wallet_signature_adds_the_computer_and_the_others_are_told() {
    let (mut p, wallet, account) = wallet_account();
    let n = newcomer(&p);
    let join = request(&p.log, &wallet, &n);
    let sig = wallet.sign_join(&join);
    let before = p.log.state().clone();
    let admission = account
        .join_by_wallet(&mut p.log, &join, &sig, &CONTRACT, NOW, &n.keys())
        .expect("joined");
    let held = &p.log.state().keys[&n.device.public_key()];
    assert_eq!(held.as_deref(), Some(&enc()[..]));
    assert_eq!(admission.signer, KeyHolder::Wallet);
    assert!(admission.notify_computers);

    // Every commitment is kept, the kit's too, and the new one is a device's.
    let state = p.log.state();
    assert_eq!(state.next[..before.next.len()], before.next[..]);
    assert_eq!(state.next.len(), before.next.len() + 1);
    assert_eq!(state.next.last().expect("one").role, Role::Device);
    assert_eq!(devices(&p.log).len(), 2);

    // The others read of it, and the notice names the wallet's way.
    let joined = joins(&p.log).pop().expect("a join");
    assert_eq!(joined.computer, n.device.public_key());
    assert!(joined.by_wallet && joined.signed_by == Role::Device);
    for (way, fits) in [
        (JoinWay::Wallet, true),
        (JoinWay::EmailCode, false),
        (JoinWay::Approval, false),
        (JoinWay::RecoveryKit, false),
    ] {
        assert_eq!(joined.fits(way), fits, "{way:?}");
    }
    let notice = Notice::of(&p.log, &n.device.public_key(), JoinWay::Wallet).expect("notice");
    let told = verify_notice(&p.log, &notice.clone().sign(&n.device).expect("sign")).expect("told");
    assert_eq!(told.way, JoinWay::Wallet);
    let wrong = Notice {
        way: JoinWay::Approval,
        ..notice
    };
    let wrong = verify_notice(&p.log, &wrong.sign(&n.device).expect("sign"));
    assert_eq!(wrong.err(), Some(NoticeError::WrongWay));

    // The log opens from its bytes, and the account goes through an export.
    Log::open(p.log.entries().to_vec(), CHECKS).expect("opens");
    let bytes = p.state(account).export().expect("export");
    let back = AccountState::import(&bytes, CHECKS).expect("import");
    assert_eq!(back.log.state(), p.log.state());

    // The signature is spent.
    let again = back
        .account
        .join_by_wallet(&mut p.log, &join, &sig, &CONTRACT, NOW, &n.keys());
    let spent = AccountError::WalletJoin(WalletRefusal::WrongSequence);
    assert_eq!(again, Err(spent));
}

#[test]
fn a_join_by_approval_does_not_pass_for_the_wallets() {
    let (mut p, _, _) = wallet_account();
    let n = newcomer(&p);
    p.append(vec![Op::add(n.device.public_key())]);
    let joined = joins(&p.log).pop().expect("a join");
    assert!(joined.fits(JoinWay::Approval) && !joined.fits(JoinWay::Wallet));
}

#[test]
fn a_refused_join_changes_nothing() {
    let (mut p, wallet, account) = wallet_account();
    let (n, other) = (newcomer(&p), newcomer_named(&p, "other"));
    let join = request(&p.log, &wallet, &n);
    let sig = wallet.sign_join(&join);
    let before = p.log.clone();
    let refused = |log: &mut Log, sig: &[u8], now, k: &Newcomer, want| {
        let got = account.join_by_wallet(log, &join, sig, &CONTRACT, now, &k.keys());
        assert_eq!(got, Err(AccountError::WalletJoin(want)));
        assert_eq!(log.entries(), before.entries());
    };
    let log = &mut p.log;
    refused(log, &sig, NOW, &other, WalletRefusal::OtherComputer);
    refused(log, &sig, NOW + 601, &n, WalletRefusal::Expired);
    let forged = EthKey::generate().sign_join(&join);
    refused(log, &forged, NOW, &n, WalletRefusal::NotTheWallet);
}

#[test]
fn a_clock_behind_the_log_still_writes_the_entry() {
    let (mut p, wallet, account) = wallet_account();
    let n = newcomer(&p);
    let join = request(&p.log, &wallet, &n);
    let sig = wallet.sign_join(&join);
    let at = p.log.state().at;
    account
        .join_by_wallet(&mut p.log, &join, &sig, &CONTRACT, at - 1, &n.keys())
        .expect("joined");
    assert_eq!(p.log.state().at, at);
}

#[test]
fn a_deadline_before_the_logs_last_entry_has_passed() {
    let (mut p, wallet, account) = wallet_account();
    let n = newcomer(&p);
    let mut join = request(&p.log, &wallet, &n);
    join.deadline = p.log.state().at - 1;
    let sig = wallet.sign_join(&join);
    let expired = AccountError::WalletJoin(WalletRefusal::Expired);
    let got = account.join_by_wallet(&mut p.log, &join, &sig, &CONTRACT, 1, &n.keys());
    assert_eq!(got, Err(expired));
}

#[test]
fn the_kit_ends_the_wallets_way_in_and_the_account_stays() {
    let (mut p, wallet, account) = wallet_account();
    let guard = |p: &Person| account.sign_out_guard_checked(&p.log, false);
    assert_eq!(guard(&p), Ok(SignOutGuard::WarnWalletBringsBack));
    p.by_kit(vec![]);
    let n = newcomer(&p);
    let join = request(&p.log, &wallet, &n);
    let sig = wallet.sign_join(&join);
    let got = account.join_by_wallet(&mut p.log, &join, &sig, &CONTRACT, NOW, &n.keys());
    let wrong = AccountError::WalletJoin(WalletRefusal::WrongWallet);
    assert_eq!(got, Err(wrong));
    // The last computer is not told that the wallet brings it back.
    assert_eq!(guard(&p), Ok(SignOutGuard::SaveKitFirst));
    let saved = account.sign_out_guard_checked(&p.log, true);
    assert_eq!(saved, Ok(SignOutGuard::Proceed));
    // It is still the wallet's account, through an export too.
    let bytes = p.state(account.clone()).export().expect("export");
    let back = AccountState::import(&bytes, CHECKS).expect("import");
    assert_eq!(back.account, account);
    // Bound again, the wallet lets the computer in.
    p.bind_owner(&wallet);
    let join = request(&p.log, &wallet, &n);
    let sig = wallet.sign_join(&join);
    account
        .join_by_wallet(&mut p.log, &join, &sig, &CONTRACT, NOW, &n.keys())
        .expect("joined");
    let two = account.sign_out_guard_checked(&p.log, false);
    assert_eq!(two, Ok(SignOutGuard::Proceed));
}

#[test]
fn an_email_account_is_not_made_over_an_owner_wallet() {
    let (mut p, _, account) = wallet_account();
    let managed = p.commit_managed();
    let sign_in = |p: &Person| {
        let ana = common::email("ana@example.com");
        p.local()
            .sign_in_with_email_checked(ana, p.log.state(), &managed)
    };
    assert_eq!(sign_in(&p), Err(AccountError::OwnerWallet));
    p.unbind();
    assert!(sign_in(&p).is_ok());
    let other = Person::new();
    let foreign = account.sign_out_guard_checked(&other.log, false);
    assert_eq!(foreign, Err(AccountError::OtherIdentity));
}

#[test]
fn a_wallet_bound_again_without_agreeing_is_refused() {
    let (mut p, wallet, account) = wallet_account();
    p.bind(&wallet);
    let n = newcomer(&p);
    let join = request(&p.log, &wallet, &n);
    let sig = wallet.sign_join(&join);
    let got = account.join_by_wallet(&mut p.log, &join, &sig, &CONTRACT, NOW, &n.keys());
    let wrong = AccountError::WalletJoin(WalletRefusal::WrongWallet);
    assert_eq!(got, Err(wrong));
}

#[test]
fn the_last_entries_stay_the_recovery_kits() {
    let (mut p, wallet, account) = wallet_account();
    while p.log.entries().len() < MAX_ENTRIES - RECOVERY_ENTRIES {
        p.append(vec![]);
    }
    let n = newcomer(&p);
    let join = request(&p.log, &wallet, &n);
    let sig = wallet.sign_join(&join);
    let got = account.join_by_wallet(&mut p.log, &join, &sig, &CONTRACT, NOW, &n.keys());
    let kept = LogError::KeptForRecovery((MAX_ENTRIES - RECOVERY_ENTRIES) as u64);
    assert_eq!(got, Err(AccountError::Log(kept)));
}

#[test]
fn a_late_answer_from_the_chain_needs_no_second_signature() {
    let (mut p, wallet, account) = wallet_account();
    let n = newcomer(&p);
    let join = request(&p.log, &wallet, &n);
    let sig = wallet.sign_join(&join);
    // The block took it at the deadline, and the computer hears of it later.
    let (block, heard) = (join.deadline, join.deadline + 5);
    let late = account.join_by_wallet(&mut p.log, &join, &sig, &CONTRACT, heard, &n.keys());
    let expired = AccountError::WalletJoin(WalletRefusal::Expired);
    assert_eq!(late, Err(expired));
    account
        .join_by_wallet(&mut p.log, &join, &sig, &CONTRACT, block, &n.keys())
        .expect("dated by the block");
    assert_eq!(p.log.state().at, block);
}

#[test]
fn an_account_with_an_email_added_is_joined_by_its_wallet_too() {
    let (p, state) = wallet_state();
    assert!(state.account.methods().email.is_some());
    assert!(state.account.admit(JoinWay::Wallet).is_ok());
    assert!(id_eth::owner_address(p.log.state()).is_some());
}

#[test]
fn the_last_computer_that_signed_out_comes_back_on_the_wallet_with_new_keys() {
    let (mut p, wallet, account) = wallet_account();
    let first = newcomer_named(&p, "first");
    // This test holds only a computer's keys it made, so the one the
    // account began with leaves and `first` is the last.
    let join = request(&p.log, &wallet, &first);
    let sig = wallet.sign_join(&join);
    account
        .join_by_wallet(&mut p.log, &join, &sig, &CONTRACT, NOW, &first.keys())
        .expect("joined");
    let began = devices(&p.log)[0].key.clone();
    let next = sign_out_next(p.log.state(), &p.rotation.public_key().fingerprint());
    p.log
        .append(vec![Op::RemoveKey(began)], next, NOW, &p.rotation, CHECKS)
        .expect("the first one leaves");
    let guard = account.sign_out_guard_checked(&p.log, false);
    assert_eq!(guard, Ok(SignOutGuard::WarnWalletBringsBack));
    let next = sign_out_next(p.log.state(), &first.rotation.public_key().fingerprint());
    let (device, rotation) = (&first.device, &first.rotation);
    sign_out_entry(&mut p.log, device, next, NOW, rotation, CHECKS).expect("out");
    assert!(devices(&p.log).is_empty());

    // The keys it had stay out; with new ones the wallet brings it back.
    let again = Newcomer {
        device: first.device.clone(),
        rotation: key(&p.store, "again"),
    };
    for (n, comes_in) in [(again, false), (newcomer_named(&p, "second"), true)] {
        let join = request(&p.log, &wallet, &n);
        let sig = wallet.sign_join(&join);
        let got = account.join_by_wallet(&mut p.log, &join, &sig, &CONTRACT, NOW, &n.keys());
        let removed = AccountError::WalletJoin(WalletRefusal::RemovedComputer);
        assert_eq!(got.err(), (!comes_in).then_some(removed));
    }
    assert_eq!(devices(&p.log).len(), 1);
}
