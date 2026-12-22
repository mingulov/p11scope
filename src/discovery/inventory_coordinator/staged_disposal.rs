//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

/// Exit-settle credits for one stranded staged disposal: the exit
/// hold and the wound-down release drain at most this many 64-leaf
/// polls before abandoning the remainder with a counted gap. The
/// same bound the staged-disposal suites prove sufficient for
/// multi-head disposals, so realistic voids drain and only a
/// pathological remainder abandons; the exit never hangs in either
/// case.
pub(crate) const EXIT_STAGED_DISPOSAL_SETTLE_POLLS: usize = 4096;

/// Subject of the row that names one process and the calls that are counted
/// for it, but whose key details are gone.
pub(crate) const CALLS_WITHOUT_DETAILS_SUBJECT: &str = "calls counted without key details";

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Start the resumable stranded staged disposal after a void sweep:
    /// snapshot retained feeds; the machine drives
    /// `poll_staged_disposal` until it completes before collecting.
    pub(crate) fn start_staged_disposal(&mut self) {
        self.registry.start_staged_disposal();
    }

    /// Drive stranded staged disposal for at most `budget` leaf units.
    /// Returns whether disposal completed and the units spent (never
    /// above `budget`).
    pub(crate) fn poll_staged_disposal(&mut self, budget: usize) -> (bool, usize) {
        let ledger = self.joint_capture.ledger_mut();
        self.registry.poll_staged_disposal(ledger, budget)
    }

    /// Clear the per-quantum touched-feed set at publish-complete (a
    /// published quantum is sealed history, never abandoned).
    pub(crate) fn reset_quantum_touched_feeds(&mut self) {
        self.registry.reset_quantum_touched_feeds();
        self.disclose_lost_calls("their provider instance was already retired");
    }

    /// Name every process whose calls went with an abandoned commit.
    /// Returns the calls and the processes.
    pub(crate) fn disclose_abandoned_calls(&mut self) -> (u64, usize) {
        self.disclose_lost_calls("the commit that held them was given up")
    }

    /// One row for each process whose assigned calls lost their details.
    fn disclose_lost_calls(&mut self, why: &str) -> (u64, usize) {
        let mut calls = 0u64;
        let mut callers = std::collections::BTreeSet::new();
        for lost in self.registry.take_lost_calls() {
            calls = calls.saturating_add(lost.calls);
            callers.insert(lost.caller);
            let pid = self.adapter.record(lost.caller).map(|record| record.pid);
            self.registry.record_gap(RegistryGap {
                caller: Some(lost.caller),
                module: Some(lost.module),
                pid,
                subject: CALLS_WITHOUT_DETAILS_SUBJECT.into(),
                reason: format!("{} calls: {why}", lost.calls),
                budget: None,
                units: None,
            });
        }
        (calls, callers.len())
    }

    /// Discard the abandoned quantum's stranded staged calls as
    /// watchdog stuck-session loss (scoped running-rearm recovery
    /// only): every feed that staged this quantum's heads drops its
    /// whole queue by pure disposal (custody released exactly, no
    /// reduction, no preservation, no replay); every other feed is
    /// untouched. Returns the stuck feed ids (nonempty at discard),
    /// the discarded staged-call total and the number of feeds that
    /// held any.
    pub(crate) fn discard_stuck_session_staged(
        &mut self,
    ) -> (
        Vec<crate::discovery::caller_registry::instance_input::RegistryInstanceId>,
        u64,
        u64,
    ) {
        let ledger = self.joint_capture.ledger_mut();
        self.registry.discard_quantum_touched_staged(ledger)
    }

    /// Discard exactly the proven-stuck feeds' stranded staged calls
    /// as watchdog stuck-session loss (scoped running-rearm recovery
    /// with frame provenance only): touched-but-healthy feeds keep
    /// their queues for retry. Returns the stuck feed ids (nonempty
    /// at discard), the discarded staged-call total and the number of
    /// feeds that held any.
    pub(crate) fn discard_proven_stuck_session(
        &mut self,
        stuck_ids: &[crate::discovery::caller_registry::instance_input::RegistryInstanceId],
    ) -> (
        Vec<crate::discovery::caller_registry::instance_input::RegistryInstanceId>,
        u64,
        u64,
    ) {
        let ledger = self.joint_capture.ledger_mut();
        self.registry.discard_proven_stuck_staged(ledger, stuck_ids)
    }

    /// Record the watchdog scoped break for the stuck session just
    /// discarded: the next Idle collect voids exactly these feeds'
    /// domains/images (plus seal-barring unbound staging) instead of
    /// the whole stream. Feeds whose instance row is gone contribute
    /// nothing (their history went with the row).
    pub(crate) fn record_scoped_watchdog_break(
        &mut self,
        stuck: &[crate::discovery::caller_registry::instance_input::RegistryInstanceId],
    ) {
        let members = self.registry.stuck_session_identities(stuck);
        self.joint_capture
            .break_scoped_after_running_abandon(&members);
    }

    /// Settle a stranded staged disposal for exit: drain it with at
    /// most `max_polls` 64-leaf polls, then abandon the remainder
    /// with a counted gap. A drained void discloses its history loss
    /// exactly like a machine completion (the machine emits only on
    /// completion, so this is exactly once); an abandoned remainder
    /// discloses the same history loss plus its named abandon gap. A
    /// quiet no-op without a disposal. The exit hold and the
    /// wound-down release call this before their terminal commits and
    /// the lane release, so no fold defers and no synchronous
    /// fallback mutation trips past the settle.
    pub(crate) fn settle_staged_disposal_for_exit(&mut self, max_polls: usize) {
        if !self.registry.staged_disposal_pending() {
            return;
        }
        for _ in 0..max_polls {
            let (done, _) = self.poll_staged_disposal(64);
            if done {
                self.note_staged_disposal_history_loss();
                return;
            }
        }
        if self.registry.staged_disposal_pending() {
            self.note_staged_disposal_history_loss();
            self.registry.abandon_staged_disposal();
        }
    }

    /// Test-only pose of a pending staged disposal over one Joint
    /// instance with two staged heads: the exit-hold twins' wedge
    /// stand-in. Prepares the joint ledger, then poses against it so
    /// the hold's drain polls the ledger the heads staged with.
    /// Returns the posed instance for fold assertions.
    #[cfg(test)]
    pub(crate) fn pose_staged_disposal_for_test(
        &mut self,
    ) -> crate::discovery::caller_registry::instance_input::RegistryInstanceId {
        self.joint_capture
            .ledger_mut()
            .prepare_capacity()
            .expect("the joint ledger prepares for the posed heads");
        let ledger = self.joint_capture.ledger_mut();
        self.registry.pose_joint_staged_disposal_for_test(ledger)
    }

    /// Disclose one settled void disposal's fenced history loss: the
    /// same subject and reason the machine emits on completion.
    fn note_staged_disposal_history_loss(&mut self) {
        self.note_scope_gap(
            crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
            format!(
                "joint_void_{}_history_loss",
                crate::semantics_objects::journal::joint_driver::INGEST_BREAK_VOID_GAP.label()
            ),
        );
    }
}
