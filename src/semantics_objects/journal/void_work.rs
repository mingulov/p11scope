//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::*;

owned_state! {
    /// Voids: the pending watchdog break, the recovery in progress and what
    /// the last void wiped.
    pub(super) struct VoidWork {
        /// A pending watchdog scoped break (stuck session only), recorded
        /// by the re-arm after it discarded the stuck feeds. The next Idle
        /// collect consumes it with a scoped void; a stream break
        /// subsumes it. At most one pends: the Idle collect consumes any
        /// pending break before ingesting the next quantum.
        scoped_break: Option<ScopedWatchdogBreak>,
        /// A scoped void in progress (sliced recovery): the Idle void
        /// resumes it across ticks until done. A stream break aborts it
        /// (the stream void subsumes the partial work); a new scoped
        /// break unions into the pending slot for the next void.
        scoped_recovery: Option<ScopedRecovery>,
        /// Processes with a key history that lost a call since the last
        /// audit. Their histories end before the next one, once the records
        /// of those calls are read.
        lost_calls: BTreeSet<u64>,
        /// Test-only count of journal leaves (entries, refused begins, keys,
        /// claims) recovery and rejection work visited, independent of the
        /// credit it debited.
        #[cfg(test)]
        test_leaf_visits: std::cell::Cell<usize>,
        /// Test-only cumulative paid units through adapter recovery slices
        /// (voids, deferred rejections, taint drains), harvested from each
        /// slice's credit after it runs. Every journal leaf, model row,
        /// claim-probe deposit unit, doom decision and empty-table probe
        /// counts; the leaf and retire visitors name strict subsets. A
        /// budget-1 Idle poll with void work outstanding must advance this
        /// by exactly one, so a void stall fails at its poll. Never authority.
        #[cfg(test)]
        test_recovery_units: std::cell::Cell<usize>,
        /// Exact native invocations the most recent `void_staged` wiped,
        /// with the consumed ordinal each was wiped at. Replaced at every
        /// void (an admission from an older wipe falls to the cause-neutral
        /// unretained route), bounded by the open table
        /// (`limits.open_calls`) and never identity authority by itself.
        /// The wiped ordinal scopes taint evidence: a contradiction on a
        /// wiped invocation evidences voided history, never fresh proof.
        void_wiped: Tracked<BTreeMap<JournalNativeKey, u64>>,
    }
}

impl VoidWork {
    /// Add one watchdog break to the pending one; both still need voiding.
    pub(super) fn pend_break(&mut self, scoped: Vec<(JournalDomainKey, (u64, u64))>) {
        let entry = self
            .scoped_break
            .get_or_insert_with(ScopedWatchdogBreak::default);
        for (key, image) in scoped {
            entry.domains.insert(key);
            entry.images.insert(image);
        }
    }

    pub(super) fn take_break(&mut self) -> Option<ScopedWatchdogBreak> {
        self.scoped_break.take()
    }

    pub(super) fn break_pending(&self) -> bool {
        self.scoped_break.is_some()
    }

    /// The whole stream breaks: every history ends with it.
    pub(super) fn drop_break(&mut self) {
        self.scoped_break = None;
        self.lost_calls.clear();
    }

    pub(super) fn note_lost_call(&mut self, task_cookie: u64) {
        self.lost_calls.insert(task_cookie);
    }

    pub(super) fn lost_call_noted(&self, task_cookie: u64) -> bool {
        self.lost_calls.contains(&task_cookie)
    }

    pub(super) fn lost_calls_wait(&self) -> bool {
        !self.lost_calls.is_empty()
    }

    #[cfg(test)]
    pub(super) fn lost_calls_for_test(&self) -> &BTreeSet<u64> {
        &self.lost_calls
    }

    pub(super) fn take_lost_calls(&mut self) -> BTreeSet<u64> {
        std::mem::take(&mut self.lost_calls)
    }

    /// The recovery in progress, if one stands.
    #[cfg(test)]
    pub(super) fn recovery(&self) -> Option<&ScopedRecovery> {
        self.scoped_recovery.as_ref()
    }

    pub(super) fn recovering(&self) -> bool {
        self.scoped_recovery.is_some()
    }

    /// Stand a recovery up to be resumed by a later tick.
    pub(super) fn stand_recovery(&mut self, recovery: ScopedRecovery) {
        self.scoped_recovery = Some(recovery);
    }

    /// Take the standing recovery to drive it.
    pub(super) fn take_recovery(&mut self) -> Option<ScopedRecovery> {
        self.scoped_recovery.take()
    }

    /// Drop the standing recovery; a stream void subsumes its work.
    pub(super) fn abort_recovery(&mut self) {
        self.scoped_recovery = None;
    }

    /// Borrow the standing recovery's storage lease for a resize.
    #[cfg(test)]
    pub(super) fn take_recovery_lease(
        &mut self,
    ) -> Option<crate::semantics_edge::resources::ResourceLease> {
        self.scoped_recovery
            .as_mut()
            .and_then(|recovery| recovery.lease.take())
    }

    /// Hand a borrowed lease back to the recovery that stands.
    #[cfg(test)]
    pub(super) fn return_recovery_lease(
        &mut self,
        lease: Option<crate::semantics_edge::resources::ResourceLease>,
    ) {
        if let Some(recovery) = self.scoped_recovery.as_mut() {
            recovery.lease = lease;
        }
    }

    /// What the last void wiped, by native key and consumed ordinal.
    pub(super) fn wiped(&self) -> &Tracked<BTreeMap<JournalNativeKey, u64>> {
        &self.void_wiped
    }

    /// A new void starts: the record covers only the latest one.
    pub(super) fn clear_wiped(&mut self) {
        self.void_wiped.edit().clear();
    }

    pub(super) fn record_wiped(&mut self, wiped: impl Iterator<Item = (JournalNativeKey, u64)>) {
        self.void_wiped.edit().extend(wiped);
    }

    pub(super) fn note_wiped(&mut self, native: JournalNativeKey, ordinal: u64) {
        self.void_wiped.edit().insert(native, ordinal);
    }

    pub(super) fn new() -> Self {
        Self {
            scoped_break: None,
            scoped_recovery: None,
            lost_calls: BTreeSet::new(),
            #[cfg(test)]
            test_leaf_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            test_recovery_units: std::cell::Cell::new(0),
            void_wiped: Tracked::new(BTreeMap::new()),
        }
    }
}
