//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/records.rs

#[cfg(test)]
use super::*;

#[cfg(test)]
impl Engine {
    /// The deadline most recently installed into the capture work budget by a
    /// batch apply; the end-of-batch clear does not erase it.
    pub(crate) fn installed_budget_deadline_for_test(&self) -> Option<u64> {
        self.budget.pass_owner_ref().installed_deadline_for_test()
    }
    #[cfg(test)]
    pub(crate) fn malformed_discovery_for_test(&self) -> u64 {
        self.intake.malformed_discovery
    }
    pub(crate) fn unvalidated_discovery_for_test(&self) -> u64 {
        self.intake.discovery_truncated
    }
    pub(crate) fn pending_discovery_records_for_test(&self) -> usize {
        self.intake.pending_discovery_records.len()
    }

    /// Feed the same decoded fixture original through actual H-1 ingestion.
    /// Exhausting this frame parks its record before dispatch; no test helper
    /// writes the retained queue or the lifecycle processing result directly.
    pub(crate) fn defer_finish_discovery_for_test(
        &mut self,
        record: DiscoveryRecord,
    ) -> Result<()> {
        let previous_budget = self.frame.frame_work_budget_ns;
        self.frame.frame_work_budget_ns = 0;
        let mut session = session_fixture::ScriptedSession::with_records([record], 0);
        let result = self.drain_discovery_from(&mut session);
        self.frame.frame_work_budget_ns = previous_budget;
        result.map(|_| ())
    }
}
