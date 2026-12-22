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

pub(super) struct NewcomerState {
    /// First-seen arrival marks for diff-discovered newcomers, keyed by pid.
    /// Marked eagerly at diff time (arrival is the first diff); removed on
    /// admission; otherwise kept until the pid leaves the enumerated scope
    /// (one mark per process generation, even after its exit drained).
    /// Bounded by `MAX_NEWCOMER_MARKS`, overflow counted, never silent.
    pub(super) newcomer_first_seen: crate::timing::NewcomerMarks,
    /// Marked generations whose descendant gap is already counted: by a
    /// drained exit (the generation is gone, no longer pending) or by the
    /// end-of-run sweep. Same keys as a subset of `newcomer_first_seen`.
    pub(super) newcomer_counted: BTreeMap<u32, NewcomerGapCount>,
    /// Pruned generations already counted as descendant gaps, as
    /// `(pid, lower bound, upper bound)`: a short-lived descendant whose
    /// exit record never drains (e.g. past the terminal drain) still gaps
    /// exactly once, and a late exit inside the bounds never double-counts.
    /// The lower bound is the start of the last scope walk that did not list
    /// the pid, the upper bound the end of the walk that pruned it; a reused
    /// pid is a later generation outside them. Removed on exit match;
    /// bounded by `MAX_NEWCOMER_MARKS`, overflow latched PARTIAL.
    pub(super) newcomer_gap_pids: BTreeSet<(u32, u64, u64)>,
    /// Latched once the pruned-generation ledger above overflowed.
    pub(super) newcomer_gap_overflow: bool,
    /// Every pid the last complete scope walk listed (cgroup and system
    /// scope), with the start of the last walk that did not list it, or 0
    /// (capture start) for a pid listed since the first walk: the lower
    /// bound of that pid's current generation.
    pub(super) scope_listed_since: BTreeMap<u32, u64>,
    /// Start and end of the last scope walk.
    pub(super) last_scope_walk: Option<(Option<u64>, Option<u64>)>,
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
    pub(super) known_kernel_threads: BTreeMap<u32, u64>,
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
    pub(super) departed_kernel_threads: BTreeSet<(u32, u64, u64)>,
    /// Cumulative newcomer queue-age evidence (admissions and drops sample
    /// here; pending counts fill in at snapshot time).
    pub(super) newcomer_ages: crate::timing::NewcomerStats,
    /// Inventory ticks started (`refresh_inventory` entries). Names the
    /// dropped pass in the pass-containment gap; healthy ticks never read it.
    pub(super) inventory_passes: u64,
    /// Dropped-pass aggregates by error text (`note_dropped_pass`): a
    /// count and first/last pass numbers per error, for diagnostics and
    /// tests only. Bounded by distinct error texts. Never published:
    /// the capture carries exactly one fixed gap (`dropped_pass_gap`).
    pub(super) dropped_pass_gaps: BTreeMap<String, DroppedPassAggregate>,
    /// The one published dropped-pass gap, recorded by the first drop
    /// and never rewritten. Every publishing layer keys gaps by subject
    /// plus reason and only adds, so a rewritten reason would publish a
    /// new entry per drop.
    pub(super) dropped_pass_gap: Option<Skipped>,
    /// Not-yet-admitted processes held back because their own data broke
    /// the tick candidate on its own (`isolate_broken_newcomers`): each is
    /// left out of admission until its retry pass, so it cannot block
    /// other processes. Pruned when the pid leaves the scope or is
    /// admitted; bounded by the live scope.
    pub(super) held_back: BTreeMap<u32, HeldBack>,
    /// Processes held back over the capture (each counted once).
    pub(super) held_back_total: u64,
    /// Forces `inventory_candidate` past the unchanged-tick fast path, so
    /// the isolation baseline takes the same full rebuild as its trials.
    pub(super) force_full_candidate: bool,
    /// Consecutive dropped tick passes since the last tick that completed
    /// without dropping (batch-tail drops do not count). Past `DROPPED_PASS_RETAIN_LIMIT`, a drop
    /// completes serviced requests so a persistently poisoned tick
    /// stops blocking all later discovery.
    pub(super) consecutive_dropped_passes: u64,
    /// Test-only: newcomer isolation trials allowed before the pass time
    /// budget counts as spent.
    #[cfg(test)]
    pub(super) isolation_trial_budget_for_test: Option<usize>,
}
