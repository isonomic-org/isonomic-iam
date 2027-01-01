// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Wallet ownership is distinct from computer admission in v1.

use iam_account::{Account, AccountError, JoinWay, SignOutGuard};
use iam_bench::{kit, person, rotation, ETH};
use id_core::log::{Commitment, Op};
use id_core::Signer;
use id_eth::EthKey;

#[test]
fn a_wallet_is_not_a_way_back_in_v1() {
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

    let guard = SignOutGuard::KeepLastComputer;
    assert_eq!(account.sign_out_guard(1, false), Ok(guard));
    assert_eq!(account.sign_out_guard_checked(&log, false), Ok(guard));
    assert!(account.admit(JoinWay::Approval).is_ok());
    assert_eq!(
        account.admit(JoinWay::EmailCode),
        Err(AccountError::WrongKind(account.kind()))
    );
}
