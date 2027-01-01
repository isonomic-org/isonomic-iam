// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::{Account, AccountError, SignOutGuard};
use id_core::log::{Log, MAX_ENTRIES, RECOVERY_ENTRIES};

impl Account {
    /// Count the verified computers and check that there is room to return.
    ///
    /// # Errors
    ///
    /// [`AccountError::NotSignedIn`] for a local identity, and
    /// [`AccountError::OtherIdentity`] when `log` is another identity's.
    pub fn sign_out_guard_checked(
        &self,
        log: &Log,
        kit_saved: bool,
    ) -> Result<SignOutGuard, AccountError> {
        let state = log.state();
        let guard = self.sign_out_guard(state.keys.len(), kit_saved)?;
        self.same_identity(state)?;
        // The sign-out takes the next position and the way back the one after.
        let kits = (MAX_ENTRIES - RECOVERY_ENTRIES) as u64;
        let room = state.seq.saturating_add(2) < kits;
        Ok(match guard {
            SignOutGuard::WarnEmailBringsBack if !room => SignOutGuard::KeepLastComputer,
            other => other,
        })
    }
}
