// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The notice every computer of an account shows when a new one signs in.

use crate::AdmissionRecord;
use iam_account::notice::{Join, Shown};
use iam_account::{JoinWay, NEW_COMPUTER_NOTICE};
use id_core::log::Log;
use id_core::PublicKey;

/// How a new computer got into the account, as far as this computer can
/// tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Way {
    /// The email login let it in on the email code. This is the email
    /// login's word: the key log shows the computer and not who let it in.
    EmailCode,
    /// The wallet that owns the account let it in, as the key log shows.
    Wallet,
    /// The recovery kit let it in, as the key log shows.
    Kit,
    /// Another computer of the account let it in, or the email login did
    /// and does not say so. The key log cannot tell the two apart.
    ComputerOrUnsaid,
}

/// One new computer to tell the person about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewComputer {
    /// The computer and the entry that let it in, from the verified log.
    pub join: Join,
    /// How it got in.
    pub way: Way,
    /// False when it has left the account since.
    pub still_in: bool,
}

impl NewComputer {
    /// The words to show.
    pub fn text(&self) -> &'static str {
        NEW_COMPUTER_NOTICE
    }
}

/// The notices to show: every computer that joined in `log` and is not in
/// `shown` yet, oldest first, without this computer's own key `own`. All
/// are remembered in `shown`, which the caller keeps across restarts; a
/// computer that joins an account starts with [`Shown::caught_up`].
///
/// A computer that joined and left again since the last look is listed
/// too. `log` is the key log just fetched and verified, and `admissions` is
/// what the email login said about the computers it let in: they only say
/// how a computer got in. An admission the log does not show adds no
/// notice.
pub fn notices(
    shown: &mut Shown,
    log: &Log,
    admissions: &[AdmissionRecord],
    own: &PublicKey,
) -> Vec<NewComputer> {
    let told = |join: Join| {
        // The log has the last word where it can tell.
        let by_code = join.fits(JoinWay::EmailCode)
            && admissions
                .iter()
                .any(|a| a.device == join.computer && a.seq == join.seq);
        NewComputer {
            way: if by_code {
                Way::EmailCode
            } else if join.fits(JoinWay::Wallet) {
                Way::Wallet
            } else if join.fits(JoinWay::RecoveryKit) {
                Way::Kit
            } else {
                Way::ComputerOrUnsaid
            },
            still_in: log.state().keys.contains_key(&join.computer),
            join,
        }
    };
    shown.news(log, own).into_iter().map(told).collect()
}
