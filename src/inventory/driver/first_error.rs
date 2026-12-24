//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs
//!
//! The first error of the Joint finish, which ends the run.

use super::*;

/// The first Joint finish error, kept for the retained consumer's exit
/// (§6.4): the abandon reason, the wound-down refusal, or the escalation
/// note. A later one never replaces it.
#[derive(Debug, Default)]
pub(in crate::inventory) struct FirstJointError(Option<String>);

impl FirstJointError {
    /// Keep a hold's error unless one is kept already, with its typed
    /// overload cause beside it on the coordinator for the terminal fold.
    pub(in crate::inventory) fn keep(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        held: HeldJointError,
    ) {
        if self.0.is_none() {
            coordinator.set_joint_first_overload(held.overload);
            self.0 = Some(held.error);
        }
    }

    pub(in crate::inventory) fn take(&mut self) -> Option<String> {
        self.0.take()
    }

    #[cfg(test)]
    pub(in crate::inventory) fn get(&self) -> Option<&str> {
        self.0.as_deref()
    }

    /// An earlier error, posed by a test.
    #[cfg(test)]
    pub(in crate::inventory) fn pose(&mut self, error: &str) {
        self.0 = Some(error.to_string());
    }
}
