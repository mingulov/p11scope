//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Test-visible diagnostics; production behavior never reads them.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct TestProbe {
        /// Last tick's scan count and refusals, for the stuck-transaction
        /// diagnostic only.
        last_tick_scans: usize,
        last_tick_refusals: Vec<ImageQueryRefusal>,
        /// Last scan refusal per awaited (cookie, exec, file) key, for the
        /// stuck-transaction diagnostic only.
        last_refusal_by_key: BTreeMap<(u64, u64, u32), ImageQueryRefusal>,
        /// Entries visited by whole-table walks (pending-job prune and
        /// the pin's prior-binding walk), for the budgeted cadence twins
        /// only.
        walk_units: usize,
        /// First failed collected quantum's audit, latched for the
        /// stuck-transaction diagnostic only. Later (usually empty,
        /// healthy) quanta must not overwrite the failure that shed.
        first_failed_quantum_audit:
            Option<crate::semantics_objects::journal::JournalCollection>,
    }
}

impl TestProbe {
    pub(super) fn note_refusal(&mut self, key: (u64, u64, u32), refusal: ImageQueryRefusal) {
        self.last_refusal_by_key.insert(key, refusal);
    }

    pub(super) fn refusal_of(&self, key: (u64, u64, u32)) -> Option<&ImageQueryRefusal> {
        self.last_refusal_by_key.get(&key)
    }

    pub(super) fn note_tick(&mut self, scans: usize, refusals: &[ImageQueryRefusal]) {
        self.last_tick_scans = scans;
        self.last_tick_refusals = refusals.to_vec();
    }

    pub(super) fn last_tick_scans(&self) -> usize {
        self.last_tick_scans
    }

    pub(super) fn last_tick_refusals(&self) -> &[ImageQueryRefusal] {
        &self.last_tick_refusals
    }

    pub(super) fn walk(&mut self, units: usize) {
        self.walk_units += units;
    }

    pub(super) fn latch_failed_audit(
        &mut self,
        audit: crate::semantics_objects::journal::JournalCollection,
    ) {
        if self.first_failed_quantum_audit.is_none() {
            self.first_failed_quantum_audit = Some(audit);
        }
    }

    pub(super) fn first_failed_audit(
        &self,
    ) -> Option<crate::semantics_objects::journal::JournalCollection> {
        self.first_failed_quantum_audit
    }
}
