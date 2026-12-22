//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of the newcomer arrivals, their gaps and the dropped passes.

use super::*;

pub(super) use self::dropped_pass::*;

mod arrivals;
mod dropped;
mod dropped_pass;
mod gaps;
mod isolation;

owned_state! {
    pub(in crate::discovery::engine) struct NewcomerState {
        /// First-seen arrival marks for diff-discovered newcomers, keyed by pid.
        /// Marked eagerly at diff time (arrival is the first diff); removed on
        /// admission; otherwise kept until the pid leaves the enumerated scope
        /// (one mark per process generation, even after its exit drained).
        /// Bounded by `MAX_NEWCOMER_MARKS`, overflow counted, never silent.
        newcomer_first_seen: crate::timing::NewcomerMarks,
        /// Marked generations whose descendant gap is already counted: by a
        /// drained exit (the generation is gone, no longer pending) or by the
        /// end-of-run sweep. Same keys as a subset of `newcomer_first_seen`.
        newcomer_counted: BTreeMap<u32, NewcomerGapCount>,
        /// Pruned generations already counted as descendant gaps, as
        /// `(pid, lower bound, upper bound)`: a short-lived descendant whose
        /// exit record never drains (e.g. past the terminal drain) still gaps
        /// exactly once, and a late exit inside the bounds never double-counts.
        /// The lower bound is the start of the last scope walk that did not list
        /// the pid, the upper bound the end of the walk that pruned it; a reused
        /// pid is a later generation outside them. Removed on exit match;
        /// bounded by `MAX_NEWCOMER_MARKS`, overflow latched PARTIAL.
        newcomer_gap_pids: BTreeSet<(u32, u64, u64)>,
        /// Latched once the pruned-generation ledger above overflowed.
        newcomer_gap_overflow: bool,
        /// Every pid the last complete scope walk listed (cgroup and system
        /// scope), with the start of the last walk that did not list it, or 0
        /// (capture start) for a pid listed since the first walk: the lower
        /// bound of that pid's current generation.
        scope_listed_since: BTreeMap<u32, u64>,
        /// Start and end of the last scope walk.
        last_scope_walk: Option<(Option<u64>, Option<u64>)>,
        /// Currently listed pids proven to be kernel threads with no
        /// user address space (`PF_KTHREAD` plus empty maps) while live,
        /// with the generation lower bound they were proved under: their
        /// exits never count descendant gaps, matching the deep-scan
        /// exclusion. Fed only by scope walks for newly listed pids; a
        /// departed pid leaves for the history below, and a reused pid
        /// re-classifies on its next listing, so a later user generation
        /// never inherits the live mark (a death plus reuse inside one
        /// walk interval is the documented hole). Bounded: past
        /// `MAX_SCAN_PIDS` new marks drop and count (fail-closed), as do
        /// proofs with no known generation bound (failed clock samples).
        known_kernel_threads: BTreeMap<u32, u64>,
        /// Departed proved-kthread generations as `(pid, lower, upper)`:
        /// the lower bound is the live proof's generation bound, the
        /// upper the end of the walk that found the pid absent (or that
        /// walk's start when the end sample failed; a walk with neither
        /// sample records nothing). A delayed exit record from the old
        /// kthread still skips when its hook timestamp falls inside; a
        /// later user generation reusing the pid counts, since its exit
        /// is past the upper (or past the relisted generation's own
        /// bound). Bounded separately from the live set, oldest evicted
        /// first, so departed entries never block fresh exemptions; an
        /// evicted delayed exit counts (fail-closed).
        departed_kernel_threads: BTreeSet<(u32, u64, u64)>,
        /// Cumulative newcomer queue-age evidence (admissions and drops sample
        /// here; pending counts fill in at snapshot time).
        newcomer_ages: crate::timing::NewcomerStats,
        /// Inventory ticks started (`refresh_inventory` entries). Names the
        /// dropped pass in the pass-containment gap; healthy ticks never read it.
        inventory_passes: u64,
        /// Dropped-pass aggregates by error text (`note_dropped_pass`): a
        /// count and first/last pass numbers per error, for diagnostics and
        /// tests only. Bounded by distinct error texts. Never published:
        /// the capture carries exactly one fixed gap (`dropped_pass_gap`).
        dropped_pass_gaps: BTreeMap<String, DroppedPassAggregate>,
        /// The one published dropped-pass gap, recorded by the first drop
        /// and never rewritten. Every publishing layer keys gaps by subject
        /// plus reason and only adds, so a rewritten reason would publish a
        /// new entry per drop.
        dropped_pass_gap: Option<Skipped>,
        /// Not-yet-admitted processes held back because their own data broke
        /// the tick candidate on its own (`isolate_broken_newcomers`): each is
        /// left out of admission until its retry pass, so it cannot block
        /// other processes. Pruned when the pid leaves the scope or is
        /// admitted; bounded by the live scope.
        held_back: BTreeMap<u32, HeldBack>,
        /// Processes held back over the capture (each counted once).
        held_back_total: u64,
        /// Forces `inventory_candidate` past the unchanged-tick fast path, so
        /// the isolation baseline takes the same full rebuild as its trials.
        force_full_candidate: bool,
        /// Consecutive dropped tick passes since the last tick that completed
        /// without dropping (batch-tail drops do not count). Past `DROPPED_PASS_RETAIN_LIMIT`, a drop
        /// completes serviced requests so a persistently poisoned tick
        /// stops blocking all later discovery.
        consecutive_dropped_passes: u64,
        /// Test-only: newcomer isolation trials allowed before the pass time
        /// budget counts as spent.
        #[cfg(test)]
        isolation_trial_budget_for_test: Option<usize>,
    }
}

impl NewcomerState {
    /// Every listed process with the lower bound of its generation.
    pub(in crate::discovery::engine) fn listed_since(&self) -> &BTreeMap<u32, u64> {
        &self.scope_listed_since
    }

    /// Start of the last scope walk; `None` before the first one or when its
    /// clock could not be read.
    pub(in crate::discovery::engine) fn last_walk_start(&self) -> Option<u64> {
        self.last_scope_walk.and_then(|(start, _)| start)
    }

    /// No arrival waits for its first scan.
    pub(in crate::discovery::engine) fn no_arrivals(&self) -> bool {
        self.newcomer_first_seen.is_empty()
    }

    /// The process under `pid` arrived and was neither scanned nor seen to end.
    pub(in crate::discovery::engine) fn still_waits(&self, pid: u32) -> bool {
        self.newcomer_ages.marks_dropped != 0
            || (self.newcomer_first_seen.contains_key(&pid) && !self.has_ended(pid))
    }

    /// The end of this arrived process is known and counted.
    pub(in crate::discovery::engine) fn has_ended(&self, pid: u32) -> bool {
        self.newcomer_counted
            .get(&pid)
            .is_some_and(|counted| counted.has_ended())
    }

    /// Every process that arrived was scanned, or its exit was counted.
    pub(in crate::discovery::engine) fn none_waits(&self) -> bool {
        self.newcomer_ages.marks_dropped == 0
            && self
                .newcomer_first_seen
                .keys()
                .all(|pid| self.has_ended(*pid))
    }

    /// No process is held back after breaking a candidate.
    pub(in crate::discovery::engine) fn none_held_back(&self) -> bool {
        self.held_back.is_empty()
    }

    /// A new exec of `pid`: its own data may be sound now.
    pub(in crate::discovery::engine) fn release_hold(&mut self, pid: u32) {
        self.held_back.remove(&pid);
    }

    /// An inventory pass starts.
    pub(in crate::discovery::engine) fn begin_pass(&mut self) {
        self.inventory_passes = self.inventory_passes.saturating_add(1);
    }

    /// A pass committed or had nothing to do.
    pub(in crate::discovery::engine) fn note_pass_kept(&mut self) {
        self.consecutive_dropped_passes = 0;
    }

    /// Dropped passes in a row are past the retry limit.
    pub(in crate::discovery::engine) fn drops_exhausted(&self) -> bool {
        self.consecutive_dropped_passes > DROPPED_PASS_RETAIN_LIMIT
    }

    /// The next candidate must be built in full.
    pub(in crate::discovery::engine) fn full_candidate_forced(&self) -> bool {
        self.force_full_candidate
    }

    /// When `pid` was first listed without a view, if known.
    pub(in crate::discovery::engine) fn first_seen(&self, pid: u32) -> Option<u64> {
        self.newcomer_first_seen.get(&pid).copied().flatten()
    }

    /// A newcomer's request was dropped after waiting `age_ms`.
    pub(in crate::discovery::engine) fn note_dropped_age(&mut self, age_ms: Option<u64>) {
        self.newcomer_ages.note_dropped(age_ms);
    }

    /// The arrival was attempted and needs no view.
    pub(in crate::discovery::engine) fn settle_arrival(&mut self, pid: u32) {
        self.newcomer_first_seen.remove(&pid);
        self.newcomer_counted.remove(&pid);
    }

    /// Holds end when `keep` says so: the process left or was admitted.
    pub(in crate::discovery::engine) fn retain_holds(
        &mut self,
        keep: impl FnMut(&u32, &mut HeldBack) -> bool,
    ) {
        self.held_back.retain(keep);
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            newcomer_first_seen: BTreeMap::new(),
            newcomer_counted: BTreeMap::new(),
            newcomer_gap_pids: BTreeSet::new(),
            newcomer_gap_overflow: false,
            scope_listed_since: BTreeMap::new(),
            last_scope_walk: None,
            known_kernel_threads: BTreeMap::new(),
            departed_kernel_threads: BTreeSet::new(),
            newcomer_ages: crate::timing::NewcomerStats::new(),
            inventory_passes: 0,
            dropped_pass_gaps: BTreeMap::new(),
            dropped_pass_gap: None,
            held_back: BTreeMap::new(),
            held_back_total: 0,
            force_full_candidate: false,
            consecutive_dropped_passes: 0,
            #[cfg(test)]
            isolation_trial_budget_for_test: None,
        }
    }
}
