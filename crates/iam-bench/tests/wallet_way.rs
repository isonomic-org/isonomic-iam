// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What an account says about its wallet as a way in agrees with what a key
//! log takes. It is here because `iam-account`'s own tests are always a test
//! build; CI runs this as a normal build and as a test build.

use iam_account::{Account, AccountError, JoinWay, SignOutGuard};
use iam_bench::{kit, person, rotation, ETH};
use id_core::log::{Commitment, Op};
use id_core::{Signer, WALLET_JOIN_DRAFT};
use id_eth::EthKey;

#[test]
fn a_wallet_is_a_way_back_only_where_a_key_log_takes_it() {
    let mut log = person(1);
    let wallet = EthKey::from_seed(&[7; 32]);
    let bind = Op::Bind(wallet.bind_owner(log.id()));
    let own = Commitment::device(&rotation(2).public_key());
    let next = vec![own, kit().commitment(0)];
    let at = log.state().at + 1;
    log.append(vec![bind], next, at, &rotation(1), &[ETH])
        .expect("bind");
    let account = Account::local(log.id().clone())
        .connect_wallet(log.state())
        .expect("wallet account");

    let (guard, admitted) = if WALLET_JOIN_DRAFT {
        (SignOutGuard::WarnWalletBringsBack, Ok(()))
    } else {
        let refused = Err(AccountError::NeedsKitOrApproval);
        (SignOutGuard::SaveKitFirst, refused)
    };
    assert_eq!(account.sign_out_guard(1, false), Ok(guard));
    assert_eq!(account.sign_out_guard_checked(&log, false), Ok(guard));
    assert_eq!(account.admit(JoinWay::Wallet).map(|_| ()), admitted);
    let words = account.join_rule().map(|rule| rule.refusal());
    let names_wallet = words.map(|w| w.is_some_and(|w| w.contains("wallet")));
    assert_eq!(names_wallet, Ok(WALLET_JOIN_DRAFT));
}
