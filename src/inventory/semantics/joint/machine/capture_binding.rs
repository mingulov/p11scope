//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What ties the machine to its capture: the ledger generation it collects
//! into and the Session drain grant of its first real admission.

use super::*;
use crate::semantics_objects::journal::joint_driver::JointCaptureOwner;

owned_state! {
    #[derive(Default)]
    pub(super) struct CaptureBinding {
        ledger: Option<CollectedLedgerBinding>,
        grant: Option<SessionDrainGrant>,
    }
}

impl CaptureBinding {
    pub(super) fn note_ledger(&mut self, ledger: CollectedLedgerBinding) {
        self.ledger = Some(ledger);
    }

    /// Whether `owner` is not the capture whose ledger was bound. `false`
    /// while none is bound.
    pub(super) fn ledger_is_foreign(&self, owner: &JointCaptureOwner) -> bool {
        self.ledger
            .as_ref()
            .is_some_and(|ledger| !ledger.matches_owner(owner))
    }

    pub(super) fn grant(&self) -> Option<&SessionDrainGrant> {
        self.grant.as_ref()
    }

    pub(super) fn keep_grant(&mut self, grant: SessionDrainGrant) {
        self.grant = Some(grant);
    }
}
