//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// Voids: the pending watchdog break, the recovery in progress and what
/// the last void wiped.
pub(super) struct VoidWork {
    /// A pending watchdog scoped break (stuck session only), recorded
    /// by the re-arm after it discarded the stuck feeds. The next Idle
    /// collect consumes it with a scoped void; a stream break
    /// subsumes it. At most one pends: the Idle collect consumes any
    /// pending break before ingesting the next quantum.
    pub(super) scoped_break: Option<ScopedWatchdogBreak>,
    /// A scoped void in progress (sliced recovery): the Idle void
    /// resumes it across ticks until done. A stream break aborts it
    /// (the stream void subsumes the partial work); a new scoped
    /// break unions into the pending slot for the next void.
    pub(super) scoped_recovery: Option<ScopedRecovery>,
    /// Test-only count of journal leaves (entries, refused begins, keys,
    /// claims) recovery and rejection work visited, independent of the
    /// credit it debited.
    #[cfg(test)]
    pub(super) test_leaf_visits: std::cell::Cell<usize>,
    /// Test-only cumulative paid units through adapter recovery slices
    /// (voids, deferred rejections, taint drains), harvested from each
    /// slice's credit after it runs. Every journal leaf, model row,
    /// claim-probe deposit unit, doom decision and empty-table probe
    /// counts; the leaf and retire visitors name strict subsets. A
    /// budget-1 Idle poll with void work outstanding must advance this
    /// by exactly one, so a void stall fails at its poll. Never authority.
    #[cfg(test)]
    pub(super) test_recovery_units: std::cell::Cell<usize>,
    /// Exact native invocations the most recent `void_staged` wiped,
    /// with the consumed ordinal each was wiped at. Replaced at every
    /// void (an admission from an older wipe falls to the cause-neutral
    /// unretained route), bounded by the open table
    /// (`limits.open_calls`) and never identity authority by itself.
    /// The wiped ordinal scopes taint evidence: a contradiction on a
    /// wiped invocation evidences voided history, never fresh proof.
    pub(super) void_wiped: Tracked<BTreeMap<JournalNativeKey, u64>>,
}

impl VoidWork {
    pub(super) fn new() -> Self {
        Self {
            scoped_break: None,
            scoped_recovery: None,
            #[cfg(test)]
            test_leaf_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            test_recovery_units: std::cell::Cell::new(0),
            void_wiped: Tracked::new(BTreeMap::new()),
        }
    }
}
