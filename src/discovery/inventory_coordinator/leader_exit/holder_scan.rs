//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/leader_exit.rs

use super::*;

/// One staging's holder-scan pool: every per-PID holder inspection
/// costs one leaf unit and 64 units are one visit credit (INV-2), so
/// the pool holds [`RESIGHT_VISITS_PER_PASS`] credits (65,536 units),
/// derived from the existing constants, never a raise. Every
/// leader-exit scan in the staging — stamping, read and re-sight
/// resolution, decide-time validation — pre-charges its whole
/// per-PID list from this pool and defers past it, so one staging
/// inspects at most 65,536 holders however hot a pid runs. Interior
/// mutability: the gate charges through a shared borrow while the
/// binder runs. Any single pid's list (at most [`DEFAULT_MAX_CALLERS`]
/// holders) fits a fresh pool, so a deferred scan always completes
/// on retry and no intra-scan cursor can strand work: the row-level
/// owed queue, the pending front and the deferred-hook queue below
/// are the cursors.
pub(in crate::discovery::engine::inventory_coordinator) struct HolderScanBudget {
    pub(in crate::discovery::engine::inventory_coordinator) spent: Cell<u64>,
    pub(in crate::discovery::engine::inventory_coordinator) deferrals: Cell<u64>,
    pub(super) queued_holds: Cell<u64>,
    pub(in crate::discovery::engine::inventory_coordinator) reserved: Cell<u64>,
    pub(super) reserved_holds: Cell<u64>,
    pub(in crate::discovery::engine::inventory_coordinator) over_limit_attempted: Cell<u64>,
}

impl HolderScanBudget {
    pub(in crate::discovery::engine::inventory_coordinator) fn new() -> Self {
        Self {
            spent: Cell::new(0),
            deferrals: Cell::new(0),
            queued_holds: Cell::new(0),
            reserved: Cell::new(0),
            reserved_holds: Cell::new(0),
            over_limit_attempted: Cell::new(0),
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn limit() -> u64 {
        RESIGHT_VISITS_PER_PASS as u64 * HOLDER_SCAN_UNITS_PER_VISIT
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn reset(&self) {
        self.spent.set(0);
        self.deferrals.set(0);
        self.queued_holds.set(0);
        self.reserved.set(0);
        self.reserved_holds.set(0);
        self.over_limit_attempted.set(0);
    }

    /// Reserve `units` of this staging's pool for the held front's
    /// decide-time revalidation: ordinary scans stop before the
    /// reservation, while the front's own charge spends past it (up
    /// to the limit), so a held front progresses even while the
    /// staging's other phases stay busy.
    pub(in crate::discovery::engine::inventory_coordinator) fn set_reservation(
        &self,
        units: usize,
    ) {
        self.reserved.set(units as u64);
    }

    /// Charge `units` holder inspections, or refuse: false past the
    /// pool minus the held front's reservation. A refusal past the
    /// pool counts one deferral for the named exhaustion gap; a
    /// refusal within the pool (held for the reservation alone)
    /// counts one reservation wait instead.
    pub(in crate::discovery::engine::inventory_coordinator) fn try_charge(
        &self,
        units: usize,
    ) -> bool {
        self.charge_against(units, Self::limit().saturating_sub(self.reserved.get()))
    }

    /// The held front's own validator charge: spends past the
    /// reservation (capped at the limit), since the reservation was
    /// set aside for exactly this scan.
    pub(in crate::discovery::engine::inventory_coordinator) fn try_charge_front(
        &self,
        units: usize,
    ) -> bool {
        self.charge_against(units, Self::limit())
    }

    fn charge_against(&self, units: usize, cap: u64) -> bool {
        let units = units as u64;
        let next = self.spent.get().saturating_add(units);
        if next > cap {
            if next > Self::limit() {
                self.note_deferral(next);
            } else {
                // Over the reservation-capped allowance but within
                // the pool: the scan waits for the held front, it
                // does not exhaust the pool.
                self.note_reserved_hold();
            }
            return false;
        }
        self.spent.set(next);
        true
    }

    /// One scan whose total actually passed the pool: counts for the
    /// budgeted exhaustion gap, keeping the largest attempted total
    /// for its payload.
    fn note_deferral(&self, attempted: u64) {
        self.deferrals.set(self.deferrals.get().saturating_add(1));
        self.over_limit_attempted
            .set(self.over_limit_attempted.get().max(attempted));
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn deferrals(&self) -> u64 {
        self.deferrals.get()
    }

    /// One scan held without charging for the held front's
    /// reservation: counts for the unbudgeted reservation-wait gap,
    /// never the exhaustion payload.
    fn note_reserved_hold(&self) {
        self.reserved_holds
            .set(self.reserved_holds.get().saturating_add(1));
    }

    pub(super) fn reserved_holds(&self) -> u64 {
        self.reserved_holds.get()
    }

    /// The largest attempted holder-scan total refused past the
    /// pool this staging (past the limit whenever a deferral
    /// counted): the exhaustion gap reports it.
    pub(in crate::discovery::engine::inventory_coordinator) fn over_limit_attempted(&self) -> u64 {
        self.over_limit_attempted.get()
    }

    /// One scan held without charging (its pid's stamps are
    /// incomplete while hooks queue): counts for the unbudgeted
    /// waiting gap, never the exhaustion payload.
    pub(in crate::discovery::engine::inventory_coordinator) fn note_queued_hold(&self) {
        self.queued_holds
            .set(self.queued_holds.get().saturating_add(1));
    }

    pub(super) fn queued_holds(&self) -> u64 {
        self.queued_holds.get()
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn spent_for_test(&self) -> u64 {
        self.spent.get()
    }
}

/// Deferred leader-exit hooks: stamps that did not fit their
/// staging's holder pool, in arrival order. The next lifecycle
/// staging drains them first on its fresh pool — at least 16
/// full-size hooks per staging, so every queued hook stamps within
/// a bounded number of stagings — while their pids' resolutions
/// hold (a hook that arrives out of order can shrink an exit the
/// partial stamps show wide, so deciding on partial stamps could
/// bind where the complete stamps refuse). Past the queue bound the
/// hook is dropped and its pid is exit-blinded: its rows fail
/// closed with their live-miss gaps under the named loss gap, and
/// past [`DEFAULT_MAX_CALLERS`] blinded pids a capture-wide latch
/// covers the rest. Bounded: the queue, the per-pid counts and the
/// blind set.
pub(in crate::discovery::engine::inventory_coordinator) const MAX_DEFERRED_EXIT_HOOKS: usize =
    1_024;

/// What one deferred-hook push decided.
pub(in crate::discovery::engine::inventory_coordinator) enum DeferredPush {
    /// Queued behind the earlier hooks.
    Queued,
    /// The queue was full: the pid just turned exit-blind (file the
    /// named loss gap).
    BlindTransition,
    /// The blind set was full: the capture-wide latch just set (file
    /// the named latch gap).
    LatchTransition,
    /// The pid was already blind: nothing to file.
    AlreadyBlind,
}

/// Whether a pid's exit stamps are usable for a resolution right
/// now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine::inventory_coordinator) enum ExitHookState {
    /// Every arrived hook stamped: scan against the pool.
    Ready,
    /// Hooks still queued: hold for the drain that stamps them.
    Deferred,
    /// Hooks were dropped (or the latch set): fail closed with no
    /// snapshot, under the named loss gap.
    Blinded,
}

pub(in crate::discovery::engine::inventory_coordinator) struct DeferredExitHooks {
    pub(in crate::discovery::engine::inventory_coordinator) queue: VecDeque<(u32, u64)>,
    pub(in crate::discovery::engine::inventory_coordinator) counts: HashMap<u32, usize>,
    blinded: HashSet<u32>,
    latched: bool,
}

impl DeferredExitHooks {
    pub(in crate::discovery::engine::inventory_coordinator) fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            counts: HashMap::new(),
            blinded: HashSet::new(),
            latched: false,
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn hook_state(
        &self,
        pid: u32,
    ) -> ExitHookState {
        if self.latched || self.blinded.contains(&pid) {
            ExitHookState::Blinded
        } else if self.counts.contains_key(&pid) {
            ExitHookState::Deferred
        } else {
            ExitHookState::Ready
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn push_deferred(
        &mut self,
        pid: u32,
        hook_ts_ns: u64,
    ) -> DeferredPush {
        if self.latched || self.blinded.contains(&pid) {
            return DeferredPush::AlreadyBlind;
        }
        if self.queue.len() >= MAX_DEFERRED_EXIT_HOOKS {
            if self.blinded.len() >= DEFAULT_MAX_CALLERS {
                self.latched = true;
                return DeferredPush::LatchTransition;
            }
            self.blinded.insert(pid);
            return DeferredPush::BlindTransition;
        }
        self.queue.push_back((pid, hook_ts_ns));
        *self.counts.entry(pid).or_default() += 1;
        DeferredPush::Queued
    }

    /// The next queued hook without consuming it: the drain stamps it
    /// only when it fits, and otherwise stops with the queue intact.
    pub(in crate::discovery::engine::inventory_coordinator) fn peek_for_drain(
        &self,
    ) -> Option<(u32, u64)> {
        self.queue.front().copied()
    }

    /// Consume the hook [`Self::peek_for_drain`] returned after it
    /// stamped (or was dropped for a blinded pid).
    pub(in crate::discovery::engine::inventory_coordinator) fn pop_drained(&mut self) {
        let Some((pid, _)) = self.queue.pop_front() else {
            return;
        };
        if let Some(count) = self.counts.get_mut(&pid) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.counts.remove(&pid);
            }
        }
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn queue_len_for_test(&self) -> usize {
        self.queue.len()
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn blinded_len_for_test(
        &self,
    ) -> usize {
        self.blinded.len()
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn latched_for_test(&self) -> bool {
        self.latched
    }
}
