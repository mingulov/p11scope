//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded discovery scheduling (Task 3.1b).
//!
//! Ordinary inventory ticks serve event-driven work (lifecycle/loader refresh
//! requests) plus a fairness-rotation window over unscanned processes, and
//! never re-read the whole machine's maps. A slower periodic reconciliation
//! sweep re-reads one bounded slice per pass — incremental cursor, generation
//! revalidation, wall-time quantum — and keeps rarity-ordered admission for
//! what the slice covers. Every queue is bounded with explicit overflow;
//! every deferral is published as a categorical coverage gap.

use std::collections::{BTreeMap, BTreeSet};

/// Bound for the lifecycle/loader refresh-request queue: one entry per
/// process-view slot, so queued work can never exceed what the capture
/// could admit. Excess requests are dropped with explicit truncation
/// evidence. Provisional — ratify by measurement.
pub(crate) const MAX_PENDING_REFRESH: usize = 256;

/// Reconciliation cadence: every Nth over-cap inventory pass runs the
/// bounded maps slice; the passes between serve queued and rotated work
/// without reading maps. Ratified at 2 by the unparked-head settle
/// measurement (round 2): at 4, sweeps average ~4 of the eviction
/// budget and 256 owned cannot settle within the guard; the slice,
/// eviction budget and cooldown are unchanged, only sweeps run twice as
/// often. The 256 view cap and the 120 s guard stay as they are.
pub(crate) const RECONCILE_EVERY_N_OVER_CAP_PASSES: u64 = 2;

/// Under-cap polling cadence: every Nth under-cap inventory tick runs a
/// polling round. Kept at the old value 4, decoupled from the over-cap
/// reconcile cadence: under-cap captures have no eviction pressure, so
/// they keep their historical I/O rate (round 3, I1).
pub(crate) const UNDER_CAP_POLL_EVERY_N_TICKS: u64 = 4;

/// Reconcile slice size: at most this many maps snapshots per sweep.
/// Provisional — ratify by measurement.
pub(crate) const RECONCILE_SLICE_PIDS: usize = 64;

/// Wall-time quantum for one reconcile slice, in nanoseconds. The slice
/// stops before a read that would exceed it; the remainder defers to the
/// next sweep with explicit evidence. Provisional — ratify by measurement.
pub(crate) const RECONCILE_QUANTUM_NS: u64 = 50_000_000;

/// Exploratory rotation: at most this many provider-free views are evicted
/// per reconcile pass to make room for rarity-selected newcomers. Ordinary
/// passes never evict, so steady-state ticks displace nothing. Raised to 32
/// by the unparked-head settle measurement (round 2): at 16, the fattest
/// admission gates pin at the cap (12 of 68 busy gates admit exactly 16)
/// while sweeps average ~4, so the cap binds burst throughput without
/// binding steady state; 32 still displaces at most an eighth of a full
/// capture per pass. The 256 view cap, the 120 s guard, the slice, the
/// per-tick admission bound and the cooldown stay as they are.
pub(crate) const MAX_EXPLORATORY_EVICTIONS_PER_PASS: usize = 32;

/// Eviction cooldown: a pid evicted as exploratory is ineligible for
/// re-selection for this many reconcile sweeps, so rotation walks forward
/// through the unscanned set instead of churning between two same-rarity
/// subsets. Event-driven refresh requests bypass the cooldown.
/// Provisional — ratify by measurement.
pub(crate) const RECONCILE_EVICTION_COOLDOWN_SWEEPS: u64 = 2;

/// Per-tick admission bound: at most this many new process views are
/// deep-scanned on one inventory tick, under or over the cap. Excess
/// newcomers defer to the next tick with explicit evidence; queued
/// event-driven work for them is retained, never dropped.
/// Provisional — ratify by measurement.
pub(crate) const MAX_NEW_VIEWS_PER_TICK: usize = 64;

/// Bounded newcomer share of one admission tick's window: newcomers take
/// up to this many of the tick's admitted batch — on free ticks the
/// candidates absent from the previous tick's enumeration (see
/// `note_enumeration`), on scarce ticks the pending pids whose refresh
/// request is newer than the previous tick (see
/// `scarce_window_pending_newcomers_first`) — and the rest of the batch
/// serves backlog in rotation order. Either class fills batch slots the
/// other cannot use, so a steady newcomer stream delays the backlog but
/// never starves it: the admitted window interleaves both classes
/// (leading with backlog when the previous tick owed it one), so the
/// tick quantum defers both proportionally instead of striking the
/// backlog tail first. Half the tick batch, so a non-empty backlog keeps
/// at least half of each tick's attempts (rounded down), and at least one
/// attempt in every two attempting ticks.
/// Provisional — ratify by measurement.
pub(crate) const MAX_NEWCOMER_ADMISSIONS_PER_TICK: usize = MAX_NEW_VIEWS_PER_TICK / 2;

/// Polling rescans per polling round: at most this many retained
/// exploratory views are queued for a same-tick refresh rescan, so a
/// retained process that gains a provider is re-examined within a finite
/// number of rounds even though it carries no loader context. A round runs
/// on every over-cap reconcile sweep and every fourth under-cap tick; the
/// poll cursor round-robins the eligible set and the tick quantum still
/// bounds the rescan phase. Provisional — ratify by measurement.
pub(crate) const MAX_POLLING_RESCANS: usize = 8;

/// Wall-time quantum for one tick's deep-scan phase, in nanoseconds:
/// refreshed-view rescans plus new-view admissions. The phase stops before
/// a scan that would exceed it; the remainder defers to the next tick with
/// explicit evidence. Provisional — ratify by measurement.
pub(crate) const TICK_DEEP_SCAN_QUANTUM_NS: u64 = 200_000_000;

/// Which over-cap selection ran on an inventory pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InventoryCadence {
    /// Queued event-driven work plus the rotation window; no maps reads.
    Ordinary,
    /// The bounded maps slice after the cursor, rarity-ordered inside.
    Reconcile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InventoryScanClass {
    Retained,
    Newcomer,
}

/// The H1 fairness-accounting cursors a pressure service pass must leave
/// untouched: pass counts, rotation cursors (including the backlog-only
/// cursor and the backlog-owed flag with its per-tick attempt ledger and
/// newcomer-attempt sets), the previous-tick enumeration and tick-start
/// pair for newcomer classification, the scan-class alternation and the
/// tick deadline. Restored verbatim after each selected transaction, so
/// pressure service never consumes an ordinary tick's polling round,
/// reconcile turn, alternation share or newcomer/backlog standing.
/// Cooling entries are real admission facts, not accounting, and are
/// never restored.
#[derive(Debug, Clone)]
pub(crate) struct FairnessCheckpoint {
    over_cap_passes: u64,
    cursor: Option<u32>,
    reconcile_sweeps: u64,
    new_view_cursor: Option<u32>,
    retained_view_cursor: Option<u32>,
    first_scan_class: InventoryScanClass,
    tick_scan_started: bool,
    tick_deadline_ns: Option<u64>,
    under_cap_ticks: u64,
    poll_cursor: Option<u32>,
    backlog_cursor: Option<u32>,
    backlog_owed: bool,
    tick_backlog_waited: bool,
    tick_attempted_any: bool,
    tick_attempted_backlog: bool,
    prev_enumerated: BTreeSet<u32>,
    tick_newcomer_attempts: BTreeSet<u32>,
    last_newcomer_attempts: BTreeSet<u32>,
    prev_tick_start_ns: Option<u64>,
    last_tick_start_ns: Option<u64>,
}

/// The per-capture discovery schedule. Reconciliation, polling and new-view
/// admission have independent cursors so failed candidates cannot monopolize
/// a bounded tick, including when the whole scope fits under the view cap.
#[derive(Debug)]
pub(crate) struct DiscoveryScheduler {
    over_cap_passes: u64,
    cursor: Option<u32>,
    quantum_ns: u64,
    slice_pids: usize,
    reconcile_sweeps: u64,
    /// Pids evicted as exploratory, each with the reconcile-sweep sequence
    /// number of its eviction. Two predicates read it: `cooling_down` (hard
    /// exclusion for `cooldown_sweeps` sweeps, the anti-churn window) and
    /// `is_stale` (soft deprioritization behind never-evicted pids, the
    /// fairness tier). Entries never expire by time — a cooled pid that
    /// rejoined too eagerly would starve higher never-scanned pids — and
    /// clear only on re-admission or departure, so the map holds at most
    /// the live enumerated pids.
    cooling: BTreeMap<u32, u64>,
    max_evictions: usize,
    cooldown_sweeps: u64,
    max_new_views: usize,
    new_view_cursor: Option<u32>,
    retained_view_cursor: Option<u32>,
    first_scan_class: InventoryScanClass,
    tick_scan_started: bool,
    tick_quantum_ns: u64,
    under_cap_ticks: u64,
    poll_cursor: Option<u32>,
    /// Wall-time deadline for the current tick's deep-scan phase, installed
    /// by `begin_deep_scan_tick`. `None` outside a tick means unbounded —
    /// direct scan calls (and unit tests driving them) are not ticks.
    tick_deadline_ns: Option<u64>,
    /// Backlog-only rotation cursor: advanced solely by free-slots
    /// backlog attempts, so a newcomer flood cannot drag backlog rotation
    /// toward recent deferrals. Scarce ticks rotate pending backlog (and
    /// rotation, separately) after the newcomer cursor instead and leave
    /// this untouched.
    backlog_cursor: Option<u32>,
    /// Whether the next admission window leads with backlog: set when a
    /// tick attempted work but no backlog while backlog waited, cleared
    /// when a backlog attempt runs or no backlog waits. Covers one
    /// attempt per tick, where interleaving alone cannot alternate the
    /// lead.
    backlog_owed: bool,
    /// Per-tick attempt ledger behind `backlog_owed`: whether this tick's
    /// window saw backlog, attempted a classified pid, and attempted
    /// backlog. Bare scarce rotation attempts never record here, so a
    /// rotation-only tick still reads as attempting nothing. Every
    /// window — free or scarce — settles the previous tick's debt and
    /// opens a fresh ledger first.
    tick_backlog_waited: bool,
    tick_attempted_any: bool,
    tick_attempted_backlog: bool,
    /// The previous tick's live enumeration for newcomer classification: a
    /// candidate absent here was first observed this tick. Replaced every
    /// tick, so it holds at most the live enumerated pids (the same bound
    /// argument as `cooling`). Timing arrival marks stay timing-only.
    prev_enumerated: BTreeSet<u32>,
    /// Pids attempted as newcomers on the current tick: rotated into
    /// `last_newcomer_attempts` at the next window, so a failed newcomer
    /// — backlog next tick, never seen by the backlog cursor — retries
    /// behind untried backlog instead of ahead of it. At most the tick's
    /// admitted batch (production 64); excess records drop past the cap.
    tick_newcomer_attempts: BTreeSet<u32>,
    /// The previous tick's newcomer attempts, sunk to the end of the
    /// backlog rotation by `backlog_order`. Same bound.
    last_newcomer_attempts: BTreeSet<u32>,
    /// The previous tick's deep-scan-phase start: scarce newcomer
    /// classification reads refresh-request recency against it (a pending
    /// pid requested strictly after it is a newcomer). Shifted by every
    /// `begin_deep_scan_tick` out of `last_tick_start_ns`; a failed clock
    /// installs `None` there, so the next tick classifies everything as
    /// backlog — no reordering without clock evidence.
    prev_tick_start_ns: Option<u64>,
    /// The current tick's deep-scan-phase start: the next tick's
    /// previous start. Shifted by every `begin_deep_scan_tick`.
    last_tick_start_ns: Option<u64>,
}

impl DiscoveryScheduler {
    pub(crate) fn new() -> Self {
        Self {
            over_cap_passes: 0,
            cursor: None,
            quantum_ns: RECONCILE_QUANTUM_NS,
            slice_pids: RECONCILE_SLICE_PIDS,
            reconcile_sweeps: 0,
            cooling: BTreeMap::new(),
            max_evictions: MAX_EXPLORATORY_EVICTIONS_PER_PASS,
            cooldown_sweeps: RECONCILE_EVICTION_COOLDOWN_SWEEPS,
            max_new_views: MAX_NEW_VIEWS_PER_TICK,
            new_view_cursor: None,
            retained_view_cursor: None,
            first_scan_class: InventoryScanClass::Retained,
            tick_scan_started: false,
            tick_quantum_ns: TICK_DEEP_SCAN_QUANTUM_NS,
            tick_deadline_ns: None,
            under_cap_ticks: 0,
            poll_cursor: None,
            backlog_cursor: None,
            backlog_owed: false,
            tick_backlog_waited: false,
            tick_attempted_any: false,
            tick_attempted_backlog: false,
            prev_enumerated: BTreeSet::new(),
            tick_newcomer_attempts: BTreeSet::new(),
            last_newcomer_attempts: BTreeSet::new(),
            prev_tick_start_ns: None,
            last_tick_start_ns: None,
        }
    }

    /// Opens one over-cap inventory pass: counts it and reports whether
    /// this pass reconciles. The first pass after discovery is always
    /// ordinary — discovery just swept everything, so there is nothing
    /// to re-sweep yet. A reconcile pass also advances the sweep sequence
    /// that ages the hard cooldown window; the staleness map itself is
    /// sticky (see `cooling`) and pruned by enumeration, not by time.
    pub(crate) fn begin_over_cap_pass(&mut self) -> InventoryCadence {
        self.over_cap_passes = self.over_cap_passes.saturating_add(1);
        if self
            .over_cap_passes
            .is_multiple_of(RECONCILE_EVERY_N_OVER_CAP_PASSES)
        {
            self.reconcile_sweeps = self.reconcile_sweeps.saturating_add(1);
            InventoryCadence::Reconcile
        } else {
            InventoryCadence::Ordinary
        }
    }

    /// Records one exploratory eviction at the current sweep sequence, so
    /// the pid sits out re-selection until its cooldown expires and stays
    /// fairness-stale until re-admission or departure.
    pub(crate) fn note_evicted(&mut self, pid: u32) {
        self.cooling.insert(pid, self.reconcile_sweeps);
    }

    /// Clears staleness on (re-)admission: a retained pid competes no more.
    pub(crate) fn note_admitted(&mut self, pid: u32) {
        self.cooling.remove(&pid);
    }

    /// Drops entries for pids no longer enumerated (departed — or PID reuse,
    /// whose new generation is correctly fresh). This is what bounds the
    /// map: at most the live enumerated pids.
    pub(crate) fn prune_stale_to_enumerated(&mut self, enumerated: &BTreeSet<u32>) {
        self.cooling.retain(|pid, _| enumerated.contains(pid));
    }

    /// Whether the pid is cooling down after an exploratory eviction and
    /// must sit out ordinary rotation and reconcile selection. Queued
    /// event-driven refresh requests bypass this test at the call site.
    pub(crate) fn cooling_down(&self, pid: u32) -> bool {
        self.cooling.get(&pid).is_some_and(|evicted_at| {
            self.reconcile_sweeps.saturating_sub(*evicted_at) < self.cooldown_sweeps
        })
    }

    /// Whether the pid was evicted and not since re-admitted (whether or
    /// not its hard window expired). Stale pids stay selectable but sort
    /// behind never-evicted pids within their rarity class, so rotation
    /// covers every pid instead of churning the lowest ones. Test-only: the
    /// product reads the whole set via `stale_pids`.
    #[cfg(test)]
    pub(crate) fn is_stale(&self, pid: u32) -> bool {
        self.cooling.contains_key(&pid)
    }

    /// All currently stale pids, for fairness-tiered selection.
    pub(crate) fn stale_pids(&self) -> Vec<u32> {
        self.cooling.keys().copied().collect()
    }

    /// How many pids are currently cooling down (categorical evidence only;
    /// the pids themselves are never published).
    pub(crate) fn cooling_len(&self) -> usize {
        let sweeps = self.reconcile_sweeps;
        let cooldown = self.cooldown_sweeps;
        self.cooling
            .values()
            .filter(|evicted_at| sweeps.saturating_sub(**evicted_at) < cooldown)
            .count()
    }

    pub(crate) fn max_evictions_per_pass(&self) -> usize {
        self.max_evictions
    }

    pub(crate) fn max_new_views_per_tick(&self) -> usize {
        self.max_new_views
    }

    /// Rotate sorted newcomers past the last attempted process, even if that
    /// attempt could not retain or scan it. Successful admission alone cannot
    /// advance fairness when lower PIDs remain unreadable on every tick.
    /// Both admission windows rotate their fresh class through this; scarce
    /// windows rotate pending backlog and rotation candidates through it
    /// too, as separate orders (see
    /// `scarce_window_pending_newcomers_first`).
    pub(crate) fn new_view_order(&self, pids: &[u32]) -> Vec<u32> {
        Self::rotated_after(pids, self.new_view_cursor)
    }

    /// Newcomer order with event-driven priority (Lane-A P2a): pids holding
    /// queued refresh requests first, then rotation candidates, each class
    /// rotated after the cursor. Test-only: scarce windows order pending
    /// backlog and rotation as separate classes; this helper pins the
    /// pending-first order. Ordinary ticks serve event-driven work
    /// before exploratory rotation by design; without the priority, freed
    /// view slots refill with ascending ambient candidates while pending
    /// newcomers starve. The pending class drains, so rotation is delayed,
    /// never starved. `pids` must be sorted ascending.
    #[cfg(test)]
    pub(crate) fn new_view_order_pending_first(
        &self,
        pids: &[u32],
        pending: &BTreeSet<u32>,
    ) -> Vec<u32> {
        let (queued, exploratory): (Vec<u32>, Vec<u32>) =
            pids.iter().copied().partition(|pid| pending.contains(pid));
        let mut ordered = Self::rotated_after(&queued, self.new_view_cursor);
        ordered.extend(Self::rotated_after(&exploratory, self.new_view_cursor));
        ordered
    }

    /// Backlog order under its own cursor: the same rotation as
    /// `new_view_order`, but parked by backlog attempts only, so newcomer
    /// attempts never drag it toward recent deferrals — with one repair:
    /// a failed newcomer is backlog next tick without ever parking this
    /// cursor, so the previous tick's newcomer attempts sink to the end,
    /// stable inside each part, instead of retrying ahead of untried
    /// backlog. Free-slots windows use this for the backlog class; scarce
    /// windows rotate pending backlog after the newcomer cursor instead
    /// and append rotation candidates after both pending classes, outside
    /// the share/owed ledger (see `scarce_window_pending_newcomers_first`).
    /// `pids` must be sorted ascending.
    pub(crate) fn backlog_order(&self, pids: &[u32]) -> Vec<u32> {
        let order = Self::rotated_after(pids, self.backlog_cursor);
        let (mut head, tail): (Vec<u32>, Vec<u32>) = order
            .into_iter()
            .partition(|pid| !self.last_newcomer_attempts.contains(pid));
        head.extend(tail);
        head
    }

    /// Opens one admission window: settles the previous tick's backlog
    /// debt, resets this tick's attempt ledger, and rotates the
    /// newcomer-attempt sets so the backlog rotation sinks exactly the
    /// previous tick's newcomer attempts — unless that tick attempted no
    /// classified pid, in which case the sets are kept for the retry.
    /// Every admission window calls this first. A backlog attempt paid the
    /// debt; a round that attempted a classified pid but no backlog while
    /// backlog waited owes the next lead to backlog; no backlog waiting
    /// clears it; a round that attempted no classified pid while backlog
    /// waited (an expired quantum before the first scan) leaves it for
    /// the retry. Bare scarce rotation attempts do not count: a
    /// rotation-only round carries no backlog wait, so it clears.
    fn open_attempt_window(&mut self) {
        if self.tick_attempted_backlog {
            self.backlog_owed = false;
        } else if self.tick_backlog_waited && self.tick_attempted_any {
            self.backlog_owed = true;
        } else if !self.tick_backlog_waited {
            self.backlog_owed = false;
        }
        let attempted_any = self.tick_attempted_any;
        self.tick_attempted_any = false;
        self.tick_attempted_backlog = false;
        if attempted_any {
            self.last_newcomer_attempts = std::mem::take(&mut self.tick_newcomer_attempts);
        } else {
            self.tick_newcomer_attempts.clear();
        }
    }

    /// One admission tick's window with newcomers first (free view slots
    /// only; scarce ticks use `scarce_window_pending_newcomers_first`):
    /// `newcomers` (the subset of `pids` absent from the previous
    /// enumeration) take up to `newcomer_share` of the `max_new_views`
    /// batch, and the rest of the batch serves backlog in
    /// backlog-cursor order. Either class fills batch slots the other
    /// cannot use, so the window stays full and a missing class leaves
    /// today's single-class rotation order untouched. The admitted window
    /// interleaves both classes — leading with backlog when the previous
    /// tick owed it one — so the tick quantum defers both proportionally
    /// and the backlog keeps progressing under a steady flood. Settles the
    /// previous tick's backlog debt first (a backlog attempt clears it; an
    /// attempt round with backlog waiting but none attempted raises it;
    /// a tick that attempted nothing leaves it), then opens this tick's
    /// attempt ledger. Returns `(admitted, deferred)` in admission order.
    /// Every input list must be sorted ascending; `newcomers` must be a
    /// subset of `pids`.
    pub(crate) fn new_view_window_newcomers_first(
        &mut self,
        pids: &[u32],
        newcomers: &BTreeSet<u32>,
        max_new_views: usize,
        newcomer_share: usize,
    ) -> (Vec<u32>, Vec<u32>) {
        self.open_attempt_window();
        let (fresh, backlog): (Vec<u32>, Vec<u32>) = pids
            .iter()
            .copied()
            .partition(|pid| newcomers.contains(pid));
        let fresh_order = self.new_view_order(&fresh);
        let backlog_order = self.backlog_order(&backlog);
        self.tick_backlog_waited = !backlog_order.is_empty();
        Self::admit_window_orders(
            &fresh_order,
            &backlog_order,
            max_new_views,
            newcomer_share,
            self.backlog_owed,
        )
    }

    /// One admission tick's scarce window: pending newcomers and pending
    /// backlog first (up to the newcomer share), then rotation candidates.
    /// `fresh` holds the pending pids the caller classified as newcomers
    /// (the engine: refresh requests newer than the previous tick);
    /// pending backlog and rotation rotate separately after the newcomer
    /// cursor, so with no fresh pending the window is pending backlog
    /// then rotation, exactly today's scarce order. The admitted window
    /// interleaves fresh with pending backlog (leading backlog when the
    /// previous tick owed it one) under the same share and owed bound as
    /// the free window, then appends rotation into the remaining slots;
    /// deferred rotation waits behind both pending tails. Only pending
    /// backlog counts for the owed ledger — rotation alone never waits
    /// nor owes — so a quantum-truncated round defers pending
    /// proportionally and eviction-freed slots still reach pending
    /// waiters first. Settles the previous tick's debt and opens this
    /// tick's ledger like the free window. Returns `(admitted, deferred)`
    /// in admission order. Every input list must be sorted ascending.
    pub(crate) fn scarce_window_pending_newcomers_first(
        &mut self,
        fresh: &[u32],
        backlog: &[u32],
        rotation: &[u32],
        max_new_views: usize,
        newcomer_share: usize,
    ) -> (Vec<u32>, Vec<u32>) {
        self.open_attempt_window();
        let fresh_order = self.new_view_order(fresh);
        let pending_backlog_order = self.new_view_order(backlog);
        let rotation_order = self.new_view_order(rotation);
        self.tick_backlog_waited = !pending_backlog_order.is_empty();
        let (mut admitted, mut deferred) = Self::admit_window_orders(
            &fresh_order,
            &pending_backlog_order,
            max_new_views,
            newcomer_share,
            self.backlog_owed,
        );
        let room = max_new_views.saturating_sub(admitted.len());
        admitted.extend(rotation_order.iter().copied().take(room));
        deferred.extend(rotation_order.iter().copied().skip(room));
        (admitted, deferred)
    }

    /// Selects and orders one admission window from two ordered classes:
    /// fresh takes up to its share, the backlog class fills the rest, and
    /// the admitted window interleaves both — leading backlog when owed —
    /// so a truncated attempt round defers both proportionally. Either
    /// class fills batch slots the other cannot use, so the window stays
    /// full and a missing class leaves today's single-class rotation
    /// order untouched. Returns `(admitted, deferred)` in admission order.
    fn admit_window_orders(
        fresh_order: &[u32],
        backlog_order: &[u32],
        max_new_views: usize,
        newcomer_share: usize,
        backlog_owed: bool,
    ) -> (Vec<u32>, Vec<u32>) {
        // Newcomers take up to their share, plus any batch slots the
        // backlog cannot fill; the backlog fills the rest. While backlog
        // waits the share leaves at least one batch slot for it: at a
        // batch at or below the share a flood would otherwise take the
        // whole window and the owed lead would have no backlog slot to
        // lead with.
        let newcomer_share = if backlog_order.is_empty() {
            newcomer_share.min(max_new_views)
        } else {
            newcomer_share.min(max_new_views.saturating_sub(1))
        };
        // One slot with both classes waiting: the owed flag chooses the
        // class, so newcomer and backlog ticks alternate instead of the
        // flood taking every tick.
        let (fresh_take, backlog_take) =
            if max_new_views == 1 && !fresh_order.is_empty() && !backlog_order.is_empty() {
                if backlog_owed {
                    (&fresh_order[..0], &backlog_order[..1])
                } else {
                    (&fresh_order[..1], &backlog_order[..0])
                }
            } else {
                let fresh_take = fresh_order
                    .len()
                    .min(newcomer_share.max(max_new_views.saturating_sub(backlog_order.len())));
                let backlog_take = backlog_order
                    .len()
                    .min(max_new_views.saturating_sub(fresh_take));
                (&fresh_order[..fresh_take], &backlog_order[..backlog_take])
            };
        let mut admitted = Vec::with_capacity(fresh_take.len() + backlog_take.len());
        if fresh_take.is_empty() || backlog_take.is_empty() {
            // A missing class keeps today's single-class rotation order verbatim.
            admitted.extend_from_slice(fresh_take);
            admitted.extend_from_slice(backlog_take);
        } else if backlog_owed {
            // Alternate backlog-first: the owed tick repays the debt even
            // at one attempt per tick.
            let mut fresh = fresh_take.iter().copied();
            let mut backlog = backlog_take.iter().copied();
            loop {
                match (backlog.next(), fresh.next()) {
                    (Some(pid), Some(next)) => {
                        admitted.push(pid);
                        admitted.push(next);
                    }
                    (Some(pid), None) => {
                        admitted.push(pid);
                        admitted.extend(backlog);
                        break;
                    }
                    (None, Some(next)) => {
                        admitted.push(next);
                        admitted.extend(fresh);
                        break;
                    }
                    (None, None) => break,
                }
            }
        } else {
            // Alternate newcomer-first: a lone newcomer still jumps the
            // queue, while the backlog shares every truncated attempt round.
            let mut fresh = fresh_take.iter().copied();
            let mut backlog = backlog_take.iter().copied();
            loop {
                match (fresh.next(), backlog.next()) {
                    (Some(pid), Some(next)) => {
                        admitted.push(pid);
                        admitted.push(next);
                    }
                    (Some(pid), None) => {
                        admitted.push(pid);
                        admitted.extend(fresh);
                        break;
                    }
                    (None, Some(next)) => {
                        admitted.push(next);
                        admitted.extend(backlog);
                        break;
                    }
                    (None, None) => break,
                }
            }
        }
        let mut deferred =
            Vec::with_capacity(fresh_order.len() + backlog_order.len() - admitted.len());
        deferred.extend_from_slice(&fresh_order[fresh_take.len()..]);
        deferred.extend_from_slice(&backlog_order[backlog_take.len()..]);
        (admitted, deferred)
    }

    /// Records the current tick's live enumeration for next tick's newcomer
    /// classification. Replaces (never grows): the next tick's newcomers are
    /// its candidates absent here. The engine calls this every tick, even
    /// empty ones; pressure service passes restore it via the checkpoint.
    pub(crate) fn note_enumeration(&mut self, enumerated: &BTreeSet<u32>) {
        self.prev_enumerated.clone_from(enumerated);
    }

    /// The subset of `new_pids` absent from the previous tick's enumeration:
    /// the truly first-observed candidates. Long runners deferred by an
    /// over-cap pass were enumerated before, so they read as backlog even
    /// though no arrival mark was ever set for them.
    pub(crate) fn newcomers_in(&self, new_pids: &[u32]) -> BTreeSet<u32> {
        new_pids
            .iter()
            .copied()
            .filter(|pid| !self.prev_enumerated.contains(pid))
            .collect()
    }

    /// Called only after the tick's time and capacity checks permit an attempt.
    /// Work deferred before an attempt keeps its place for the next tick.
    /// This bare form parks the newcomer cursor without touching the owed
    /// ledger; classified window attempts record through the recorders
    /// below so the ledger can tell the classes apart. All of them advance
    /// the scan-class alternation alike.
    pub(crate) fn note_new_view_attempt(&mut self, pid: u32) {
        self.new_view_cursor = Some(pid);
        self.note_scan_attempt(InventoryScanClass::Newcomer);
    }

    /// A fresh-class attempt on either window (free newcomers, scarce
    /// pending newcomers): parks the newcomer cursor, records the pid in
    /// this tick's newcomer-attempt set (so the next window sinks it if
    /// it is backlog then), and records the attempt in the owed ledger.
    /// Free backlog attempts use `note_backlog_attempt`, which parks the
    /// backlog cursor instead; scarce backlog-class attempts use
    /// `note_scarce_backlog_attempt`, which parks this same cursor.
    pub(crate) fn note_newcomer_attempt(&mut self, pid: u32) {
        self.new_view_cursor = Some(pid);
        if self.tick_newcomer_attempts.len() < self.max_new_views {
            self.tick_newcomer_attempts.insert(pid);
        }
        self.tick_attempted_any = true;
        self.note_scan_attempt(InventoryScanClass::Newcomer);
    }

    /// A free-slots backlog attempt: parks the backlog cursor (the newcomer
    /// cursor stays, so the two rotations never drag each other) and records
    /// the attempt in the owed ledger, repaying any debt.
    pub(crate) fn note_backlog_attempt(&mut self, pid: u32) {
        self.backlog_cursor = Some(pid);
        self.tick_attempted_any = true;
        self.tick_attempted_backlog = true;
        self.note_scan_attempt(InventoryScanClass::Newcomer);
    }

    /// A scarce pending-backlog attempt: parks the newcomer cursor —
    /// scarce rotation stays single-cursor, so the backlog cursor remains
    /// a free-slots-only anchor — while repaying the shared owed ledger
    /// like any backlog attempt. Scarce rotation attempts park the same
    /// cursor bare via `note_new_view_attempt`, without touching the
    /// ledger.
    pub(crate) fn note_scarce_backlog_attempt(&mut self, pid: u32) {
        self.note_new_view_attempt(pid);
        self.tick_attempted_any = true;
        self.tick_attempted_backlog = true;
    }

    /// Rotate retained views by their capture-local IDs. Failures advance
    /// the cursor; views deferred before an actual scan keep their turn.
    pub(crate) fn retained_view_order(&self, ids: &[u32]) -> Vec<u32> {
        Self::rotated_after(ids, self.retained_view_cursor)
    }

    pub(crate) fn note_retained_view_attempt(&mut self, id: u32) {
        self.retained_view_cursor = Some(id);
        self.note_scan_attempt(InventoryScanClass::Retained);
    }

    /// When both classes are ready, give the other class the first chance
    /// after the class that actually started the preceding service pass.
    /// An expired tick or an absent candidate does not consume a turn.
    pub(crate) fn newcomers_first(&self, retained_ready: bool, newcomer_ready: bool) -> bool {
        newcomer_ready && (!retained_ready || self.first_scan_class == InventoryScanClass::Newcomer)
    }

    fn note_scan_attempt(&mut self, class: InventoryScanClass) {
        if !self.tick_scan_started {
            self.tick_scan_started = true;
            self.first_scan_class = match class {
                InventoryScanClass::Retained => InventoryScanClass::Newcomer,
                InventoryScanClass::Newcomer => InventoryScanClass::Retained,
            };
        }
    }

    /// Counts one under-cap inventory tick and reports whether it runs a
    /// polling round: every fourth, on its own cadence, so quiet
    /// under-cap ticks keep their no-op behavior between rounds.
    pub(crate) fn begin_under_cap_tick(&mut self) -> bool {
        self.under_cap_ticks = self.under_cap_ticks.saturating_add(1);
        self.under_cap_ticks
            .is_multiple_of(UNDER_CAP_POLL_EVERY_N_TICKS)
    }

    /// The pids rotated to start after the poll cursor, for fair
    /// round-robin polling queueing. `pids` must be sorted ascending.
    pub(crate) fn poll_order(&self, pids: &[u32]) -> Vec<u32> {
        Self::rotated_after(pids, self.poll_cursor)
    }

    /// Parks the poll cursor at the last queued pid, so the next round
    /// continues past it. Never called when a round queues nothing, so an
    /// all-ineligible round retries the same window next time.
    pub(crate) fn advance_poll_cursor(&mut self, last_queued: u32) {
        self.poll_cursor = Some(last_queued);
    }

    /// Installs the current tick's deep-scan deadline from the caller's
    /// clock poll plus the tick quantum, and shifts the tick-start pair
    /// for scarce newcomer classification. Scarce ticks cannot classify
    /// fresh until a second working tick — `prev_tick_start_ns` stays
    /// `None` until then, so the first tick reads everything as backlog;
    /// tests stage an earlier tick to exercise fresh. A failed clock
    /// installs an already-expired deadline: with no clock there is no
    /// bounded phase, so new scan work defers rather than running blind.
    pub(crate) fn begin_deep_scan_tick(&mut self, now_ns: Option<u64>) {
        self.tick_scan_started = false;
        self.prev_tick_start_ns = self.last_tick_start_ns;
        self.last_tick_start_ns = now_ns;
        self.tick_deadline_ns =
            Some(now_ns.map_or(0, |now| now.saturating_add(self.tick_quantum_ns)));
    }

    /// The previous tick's deep-scan-phase start (`None` before the second
    /// tick, or after a failed clock): a pending pid requested strictly
    /// after it is a newcomer on a scarce tick. See
    /// `scarce_window_pending_newcomers_first`.
    pub(crate) fn prev_tick_start_ns(&self) -> Option<u64> {
        self.prev_tick_start_ns
    }

    /// Extend the tick deadline by one more quantum for the admission
    /// phase when refreshed rescans ran first: rescans stay bounded by the
    /// first quantum (they stop at the original deadline), and admissions
    /// then get their own full quantum measured from the tick start, so a
    /// costly rescan phase can no longer consume the whole tick and leave
    /// every newcomer unattempted. No clock read: derived from the tick
    /// start `begin_deep_scan_tick` recorded. Outside a tick (no deadline)
    /// this is a no-op; a failed tick-start clock keeps the expired
    /// deadline, so nothing runs blind.
    pub(crate) fn extend_tick_deadline_for_admissions(&mut self) {
        if self.tick_deadline_ns.is_some()
            && let Some(start) = self.last_tick_start_ns
        {
            self.tick_deadline_ns =
                Some(start.saturating_add(self.tick_quantum_ns.saturating_mul(2)));
        }
    }

    /// Whether the tick's deep-scan phase must stop before another scan. A
    /// failed clock poll also stops the phase, for the same reason as above.
    pub(crate) fn tick_expired(&self, now_ns: Option<u64>) -> bool {
        match (self.tick_deadline_ns, now_ns) {
            (Some(deadline), Some(now)) => now >= deadline,
            (Some(_), None) => true,
            (None, _) => false,
        }
    }

    /// The finite exploration bound: over-cap frames needed for rotation to
    /// admit `unscanned` pids at `slots_per_sweep` admissions per reconcile
    /// sweep. Pure arithmetic for the stated envelope — measurement tests
    /// supply observed slot counts and the report states the slice-coverage
    /// assumption alongside. Zero slots means no rotation capacity: the
    /// bound is infinite (`u64::MAX`), never a silent zero. Test-only: the
    /// product publishes the underlying counts, not the derived bound.
    #[cfg(test)]
    pub(crate) fn exploration_bound_frames(unscanned: usize, slots_per_sweep: usize) -> u64 {
        if unscanned == 0 {
            return 0;
        }
        if slots_per_sweep == 0 {
            return u64::MAX;
        }
        let sweeps = unscanned.div_ceil(slots_per_sweep) as u64;
        sweeps.saturating_mul(RECONCILE_EVERY_N_OVER_CAP_PASSES)
    }

    #[cfg(test)]
    pub(crate) fn over_cap_passes(&self) -> u64 {
        self.over_cap_passes
    }

    pub(crate) fn cursor(&self) -> Option<u32> {
        self.cursor
    }

    /// Parks the cursor past the last pid a reconcile slice read.
    pub(crate) fn advance_cursor(&mut self, last_read: u32) {
        self.cursor = Some(last_read);
    }

    /// Snapshots the H1 fairness-accounting cursors before a pressure
    /// service pass. The pass runs its selected transaction, then
    /// `restore_fairness` puts every cursor back: the selected attempt is
    /// recorded in the pressure episode's own counters, never in H1 shares.
    pub(crate) fn fairness_checkpoint(&self) -> FairnessCheckpoint {
        FairnessCheckpoint {
            over_cap_passes: self.over_cap_passes,
            cursor: self.cursor,
            reconcile_sweeps: self.reconcile_sweeps,
            new_view_cursor: self.new_view_cursor,
            retained_view_cursor: self.retained_view_cursor,
            first_scan_class: self.first_scan_class,
            tick_scan_started: self.tick_scan_started,
            tick_deadline_ns: self.tick_deadline_ns,
            under_cap_ticks: self.under_cap_ticks,
            poll_cursor: self.poll_cursor,
            backlog_cursor: self.backlog_cursor,
            backlog_owed: self.backlog_owed,
            tick_backlog_waited: self.tick_backlog_waited,
            tick_attempted_any: self.tick_attempted_any,
            tick_attempted_backlog: self.tick_attempted_backlog,
            prev_enumerated: self.prev_enumerated.clone(),
            tick_newcomer_attempts: self.tick_newcomer_attempts.clone(),
            last_newcomer_attempts: self.last_newcomer_attempts.clone(),
            prev_tick_start_ns: self.prev_tick_start_ns,
            last_tick_start_ns: self.last_tick_start_ns,
        }
    }

    /// Restores H1 fairness accounting after a pressure service pass. Cooling
    /// entries stay as the transaction left them: an admission or departure
    /// it observed is a real fact, not a consumed share.
    pub(crate) fn restore_fairness(&mut self, checkpoint: FairnessCheckpoint) {
        self.over_cap_passes = checkpoint.over_cap_passes;
        self.cursor = checkpoint.cursor;
        self.reconcile_sweeps = checkpoint.reconcile_sweeps;
        self.new_view_cursor = checkpoint.new_view_cursor;
        self.retained_view_cursor = checkpoint.retained_view_cursor;
        self.first_scan_class = checkpoint.first_scan_class;
        self.tick_scan_started = checkpoint.tick_scan_started;
        self.tick_deadline_ns = checkpoint.tick_deadline_ns;
        self.under_cap_ticks = checkpoint.under_cap_ticks;
        self.poll_cursor = checkpoint.poll_cursor;
        self.backlog_cursor = checkpoint.backlog_cursor;
        self.backlog_owed = checkpoint.backlog_owed;
        self.tick_backlog_waited = checkpoint.tick_backlog_waited;
        self.tick_attempted_any = checkpoint.tick_attempted_any;
        self.tick_attempted_backlog = checkpoint.tick_attempted_backlog;
        self.prev_enumerated = checkpoint.prev_enumerated;
        self.tick_newcomer_attempts = checkpoint.tick_newcomer_attempts;
        self.last_newcomer_attempts = checkpoint.last_newcomer_attempts;
        self.prev_tick_start_ns = checkpoint.prev_tick_start_ns;
        self.last_tick_start_ns = checkpoint.last_tick_start_ns;
    }

    pub(crate) fn quantum_ns(&self) -> u64 {
        self.quantum_ns
    }

    pub(crate) fn slice_pids(&self) -> usize {
        self.slice_pids
    }

    #[cfg(test)]
    pub(crate) fn cursor_for_test(&self) -> Option<u32> {
        self.cursor()
    }

    #[cfg(test)]
    pub(crate) fn set_quantum_ns_for_test(&mut self, quantum_ns: u64) {
        self.quantum_ns = quantum_ns;
    }

    #[cfg(test)]
    pub(crate) fn set_slice_pids_for_test(&mut self, slice_pids: usize) {
        self.slice_pids = slice_pids;
    }

    #[cfg(test)]
    pub(crate) fn set_max_evictions_for_test(&mut self, max_evictions: usize) {
        self.max_evictions = max_evictions;
    }

    #[cfg(test)]
    pub(crate) fn set_cooldown_sweeps_for_test(&mut self, cooldown_sweeps: u64) {
        self.cooldown_sweeps = cooldown_sweeps;
    }

    #[cfg(test)]
    pub(crate) fn set_max_new_views_for_test(&mut self, max_new_views: usize) {
        self.max_new_views = max_new_views;
    }

    #[cfg(test)]
    pub(crate) fn set_tick_quantum_ns_for_test(&mut self, tick_quantum_ns: u64) {
        self.tick_quantum_ns = tick_quantum_ns;
    }

    #[cfg(test)]
    pub(crate) fn reconcile_sweeps_for_test(&self) -> u64 {
        self.reconcile_sweeps
    }

    #[cfg(test)]
    pub(crate) fn under_cap_ticks_for_test(&self) -> u64 {
        self.under_cap_ticks
    }

    #[cfg(test)]
    pub(crate) fn cooling_for_test(&self) -> Vec<u32> {
        let sweeps = self.reconcile_sweeps;
        let cooldown = self.cooldown_sweeps;
        self.cooling
            .iter()
            .filter(|(_, evicted_at)| sweeps.saturating_sub(**evicted_at) < cooldown)
            .map(|(pid, _)| *pid)
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn backlog_owed_for_test(&self) -> bool {
        self.backlog_owed
    }

    #[cfg(test)]
    pub(crate) fn tick_attempted_any_for_test(&self) -> bool {
        self.tick_attempted_any
    }

    #[cfg(test)]
    pub(crate) fn last_newcomer_attempts_for_test(&self) -> BTreeSet<u32> {
        self.last_newcomer_attempts.clone()
    }

    #[cfg(test)]
    pub(crate) fn new_view_cursor_for_test(&self) -> Option<u32> {
        self.new_view_cursor
    }

    /// The ordinary fairness-rotation window: the lowest `slots` pids
    /// outside `exclude` (retained views plus pending refresh pids), in
    /// pid order. Admitted pids join the excluded set, so successive
    /// passes walk the whole unscanned set; excluded pids are never
    /// returned, so rotation never displaces authoritative evidence.
    /// `pids` must be sorted ascending (`scope_pids` guarantees this).
    pub(crate) fn rotation_window(pids: &[u32], exclude: &BTreeSet<u32>, slots: usize) -> Vec<u32> {
        pids.iter()
            .copied()
            .filter(|pid| !exclude.contains(pid))
            .take(slots)
            .collect()
    }

    /// The enumerated pids rotated to start after `cursor`, wrapping past
    /// the end. A cursor for a departed pid still anchors the slice after
    /// it; `None` starts at the lowest pid. `pids` must be sorted
    /// ascending (`scope_pids` guarantees this).
    pub(crate) fn rotated_after(pids: &[u32], cursor: Option<u32>) -> Vec<u32> {
        let Some(cursor) = cursor else {
            return pids.to_vec();
        };
        let start = pids.partition_point(|pid| *pid <= cursor);
        let mut rotated = Vec::with_capacity(pids.len());
        rotated.extend_from_slice(&pids[start..]);
        rotated.extend_from_slice(&pids[..start]);
        rotated
    }
}

impl Default for DiscoveryScheduler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
