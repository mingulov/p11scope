//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct HandleState {
        /// The capture-owned library-handle table: every retained library
        /// fd files here, so the concurrent-handle cap holds by
        /// construction. Engine-thread only: all mutation takes `&mut`.
        handle_table: HandleTable,
        /// Pids deferred for handles (view-collapse fix7, owner 21:10):
        /// reserve/budget/wait deferrals that owe a retry, each with its
        /// deferral mono-ns (`None` when that clock read failed — ordering
        /// unaffected, delay unmeasured). Members attempt FIRST in the next
        /// round, ahead of window order; the mark is spent on re-attempt,
        /// and departed pids prune every tick beside the scheduler's own
        /// stale set, so the map never outgrows the live scope.
        handles_deferred: BTreeMap<u32, Option<u64>>,
        /// The last measured handles-deferral-to-retry delay in mono-ns
        /// (fix7, owner 21:10): production-measured, internal scheduling
        /// evidence only, never report content. `None` until a marked pid
        /// re-attempts with both clocks readable.
        handles_last_retry_delay_ns: Option<u64>,
        /// A tick freed handles (views or library pins dropped) while a
        /// handles-deferred retry still pends: the next round runs
        /// immediately instead of at the next frame cadence (fix7, owner
        /// 21:10). One-shot, taken by the run loop beside the
        /// learned/exec-recovery takes; it grants no admission authority.
        handles_freed_frame_owed: bool,
    }
}

impl HandleState {
    /// The capture's library-handle table. The table owns its rows and its
    /// cap; every scan files its handles through it.
    pub(in crate::discovery::engine) fn table(&self) -> &HandleTable {
        &self.handle_table
    }

    /// Lends the table to a pin path, to file rows only.
    pub(in crate::discovery::engine) fn filer(&mut self) -> RowFiler<'_> {
        self.handle_table.filer()
    }

    /// Drops the rows nothing borrows any more, so that counts are exact.
    pub(in crate::discovery::engine) fn prune_closed(&mut self) {
        self.handle_table.prune(usize::MAX);
    }

    /// Whether a learned library that waited for a handle under `maps`
    /// must keep waiting.
    pub(in crate::discovery::engine) fn learned_retry_waits(&mut self, maps: &ObjectKey) -> bool {
        self.handle_table.learned_retry_waits(maps)
    }

    /// Holds rows aside for trusted inputs, at most the cap; returns the
    /// share the caller releases when it has filed.
    pub(in crate::discovery::engine) fn reserve_trusted(&mut self, wanted: usize) -> usize {
        let share = wanted.min(self.handle_table.cap());
        self.handle_table.reserve_rows(share);
        share
    }

    /// Returns a reserved share to scan admission.
    pub(in crate::discovery::engine) fn release_trusted(&mut self, share: usize) {
        self.handle_table.release_rows(share);
    }

    /// `pid` ran out of handles: it is retried first in the next round.
    pub(in crate::discovery::engine) fn defer(&mut self, pid: u32, now_ns: Option<u64>) {
        self.handles_deferred.insert(pid, now_ns);
    }

    /// A process still waits for handles.
    pub(in crate::discovery::engine) fn has_deferred(&self) -> bool {
        !self.handles_deferred.is_empty()
    }

    /// Processes gone from the scope wait for nothing.
    pub(in crate::discovery::engine) fn prune_deferred(&mut self, live: &BTreeSet<u32>) {
        self.handles_deferred.retain(|pid, _| live.contains(pid));
    }

    /// The admission window with handle-deferred processes first.
    pub(in crate::discovery::engine) fn deferred_first(&self, admitted: Vec<u32>) -> Vec<u32> {
        Engine::order_handles_deferred_first(admitted, &self.handles_deferred)
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            handle_table: HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES),
            handles_deferred: BTreeMap::new(),
            handles_last_retry_delay_ns: None,
            handles_freed_frame_owed: false,
        }
    }
}

impl Engine {
    /// The concurrent library-handle cap for this capture's scans:
    /// the lane table's cap ([`MAX_CONCURRENT_LIBRARY_HANDLES`](crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES),
    /// or the test override when one is set through
    /// [`Engine::set_table_cap_for_test`]) minus the trusted
    /// reservation. Trusted pinning admits into the cap itself.
    pub(in crate::discovery::engine) fn library_handle_cap(&self) -> usize {
        self.handles.handle_table.scan_cap()
    }

    /// Test-only cap override, repointed at the lane table: budget
    /// twins script a small cap so the deferral is drivable without
    /// holding a thousand fds.
    #[cfg(test)]
    pub(crate) fn set_table_cap_for_test(&mut self, cap: usize) {
        self.handles.handle_table.set_cap(cap);
    }

    /// Test-only filing of already-seeded fixture pins: one row per
    /// distinct open file across the recount sets, so a test cap binds
    /// on fds like production. Fixture aliases of one fd converge on
    /// one row.
    #[cfg(test)]
    pub(crate) fn file_fixture_pins_for_test(&mut self) {
        for input in self.view_table.scan_inputs.values_mut() {
            input
                .pins
                .adopt_existing_handles_into(&mut self.handles.handle_table);
        }
        for input in &mut self.inputs.manifest_inputs {
            input
                .pins
                .adopt_existing_handles_into(&mut self.handles.handle_table);
        }
        if let Some(prearm) = self.inputs.prearm_input.as_mut() {
            prearm
                .pins
                .adopt_existing_handles_into(&mut self.handles.handle_table);
        }
        self.publish
            .pinned
            .adopt_existing_handles_into(&mut self.handles.handle_table);
    }

    /// A handles-deferred pid is attempted again (fix7, owner 21:10):
    /// spend its first-in-round mark and, when both clocks read,
    /// measure the defer-to-retry delay into
    /// `handles_last_retry_delay_ns`. A failed clock read keeps the
    /// previous measurement (no measurement, no overwrite).
    pub(in crate::discovery::engine) fn note_handles_retry(&mut self, pid: u32) {
        if let Some(deferred_at) = self.handles.handles_deferred.remove(&pid)
            && let (Some(deferred), Some(now)) = (deferred_at, crate::attach::monotonic_ns())
        {
            self.handles.handles_last_retry_delay_ns = Some(now.saturating_sub(deferred));
        }
    }

    /// Handles-deferred members of the admission window first (fix7,
    /// owner 21:10), stable otherwise: the scheduler's fairness order
    /// stands within each part, and window MEMBERSHIP still follows the
    /// scheduler's bounds and rotation — this only orders the round's
    /// attempts. Applied once at admission entry, so every window path
    /// (free, scarce, selected) retries handles-deferred pids first.
    pub(in crate::discovery::engine) fn order_handles_deferred_first(
        admitted: Vec<u32>,
        deferred: &BTreeMap<u32, Option<u64>>,
    ) -> Vec<u32> {
        if deferred.is_empty() {
            return admitted;
        }
        let (mut first, rest): (Vec<u32>, Vec<u32>) = admitted
            .into_iter()
            .partition(|pid| deferred.contains_key(pid));
        first.extend(rest);
        first
    }

    /// End-of-tick handle-release observation (fix7, owner 21:10): when
    /// a handles-deferred retry still pends and this tick freed handles
    /// — fewer held library files, or fewer views (their pidfds) — owe
    /// the next round immediately instead of at the next frame cadence.
    /// The run loop takes the flag beside the learned/exec-recovery
    /// takes. Strictly release-driven: a pending retry without a freed
    /// handle waits for the next frame, never a futile immediate spin;
    /// and a release with nothing pending owes nothing. The wrapper
    /// skips the baseline count while the map is empty, so idle ticks
    /// pay one `is_empty`.
    pub(in crate::discovery::engine) fn note_tick_handle_release(
        &mut self,
        held_before: usize,
        views_before: usize,
    ) {
        if self.handles.handles_deferred.is_empty() {
            return;
        }
        // `len()` counts rows pruned lazily; the release comparison
        // needs the exact live count the old recount computed, so
        // reap first — like the baseline below, only while a retry
        // pends.
        self.handles.handle_table.prune(usize::MAX);
        if self.handles.handle_table.len() < held_before
            || self.view_table.views().len() < views_before
        {
            self.handles.handles_freed_frame_owed = true;
        }
    }

    /// Take the owed immediate round for the run loop (fix7, owner
    /// 21:10): a set flag rewinds the frame clock so the next iteration
    /// runs its frame, then clears. Mirrors [`take_learned_frame`].
    ///
    /// [`take_learned_frame`]: Engine::take_learned_frame
    pub(crate) fn take_handles_freed_frame(&mut self) -> bool {
        std::mem::take(&mut self.handles.handles_freed_frame_owed)
    }

    /// [`HandleState::reserve_trusted`], for the coordinator.
    pub(crate) fn reserve_trusted_rows(&mut self, wanted: usize) -> usize {
        self.handles.reserve_trusted(wanted)
    }

    /// [`HandleState::release_trusted`], for the coordinator.
    pub(crate) fn release_trusted_rows(&mut self, share: usize) {
        self.handles.release_trusted(share);
    }

    /// [`HandleState::filer`], for the coordinator's trusted pins.
    pub(crate) fn row_filer(&mut self) -> RowFiler<'_> {
        self.handles.filer()
    }

    /// Test-only staging of the table. Never in release bytes.
    #[cfg(test)]
    pub(crate) fn handle_table_mut(&mut self) -> &mut HandleTable {
        &mut self.handles.handle_table
    }

    /// The capture-owned handle table, shared: diagnostics render
    /// [`HandleTable::diagnostic_line`] through here.
    pub(crate) fn handle_table(&self) -> &HandleTable {
        &self.handles.handle_table
    }
}
