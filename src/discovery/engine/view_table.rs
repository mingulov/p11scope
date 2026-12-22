//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct ViewTable {
        views: Vec<ProcessView>,
        scan_inputs: BTreeMap<ProcessViewId, ScanInput>,
        // Kernel lifecycle timestamps only, bounded by pending retained views.
        // None means at least one pending EXIT has unknown ordering.
        /// Views with a matched EXEC whose PID-bound static links may be dead
        /// while still recorded as attached. At most one marker per retained
        /// view: the next refresh rearms even an unchanged plan, ordinary-delta
        /// churn or a completed rearm clears it, and view removal prunes it.
        exec_rearm_views: BTreeMap<ProcessViewId, Option<u64>>,
        /// Test-only process-view allocation/release/eviction log (R3 pressure
        /// diagnostic): every ID minted, freed or rotated, with owned/ambient
        /// and armed/unarmed state at the record time. Never in release bytes.
        /// Named `--pid` views are retained, not minted: their release logs
        /// without a matching allocation.
        #[cfg(test)]
        view_log: Vec<ViewLogEntry>,
        next_view_id: u32,
        /// Retired live-view IDs available for reuse. Allocation pops before
        /// minting, so only simultaneously live views count against the ceiling.
        retired_view_ids: Vec<u32>,
        /// Retired IDs the free list cannot hand out: each still has a
        /// committed row naming it. Maintained at the commit/release
        /// boundary ([`Self::refresh_held_view_ids`], [`Self::release_view_id`],
        /// allocation), so the scheduler arms and the allocation pick read a
        /// count without sweeping the module tables every pass (INV-2: no
        /// per-pass compute scan). Bounded by the ID space.
        held_view_ids: BTreeSet<u32>,
        /// Every view a committed row currently names (live, retired and
        /// reserved alike). Rebuilt by [`Self::refresh_held_view_ids`]
        /// beside the held set — row naming changes only where modules are
        /// assigned, so it stays exact between commits — and read by
        /// [`Self::release_view_id`] for its O(log n) held verdict, so
        /// release pays no per-release table scan either. Bounded by the
        /// committed rows.
        named_view_ids: BTreeSet<u32>,
    }
}

impl ViewTable {
    /// The retained processes.
    pub(in crate::discovery::engine) fn views(&self) -> &[ProcessView] {
        &self.views
    }

    /// What the first scan of each retained process found.
    pub(in crate::discovery::engine) fn scan_inputs(&self) -> &BTreeMap<ProcessViewId, ScanInput> {
        &self.scan_inputs
    }

    /// Views whose static links may have died in an exec, with the refresh
    /// that must hook them again.
    pub(in crate::discovery::engine) fn exec_rearm_views(
        &self,
    ) -> &BTreeMap<ProcessViewId, Option<u64>> {
        &self.exec_rearm_views
    }

    /// A process is retained from now on.
    pub(in crate::discovery::engine) fn retain(&mut self, view: ProcessView) {
        self.views.push(view);
    }

    /// Keeps what the first scan of a view found, for the first rebuild.
    pub(in crate::discovery::engine) fn keep_scan(
        &mut self,
        view: ProcessViewId,
        input: ScanInput,
    ) {
        self.scan_inputs.insert(view, input);
    }

    /// A later scan replaced what the first one found.
    pub(in crate::discovery::engine) fn forget_scan(&mut self, view: ProcessViewId) {
        self.scan_inputs.remove(&view);
    }

    /// Lets go of the views whose exits were settled, and of what their scans
    /// found. The settlement reads each view's own pidfd, so a view can only
    /// leave with the receipt that names it.
    pub(in crate::discovery::engine) fn remove(
        &mut self,
        settled: &LeaderExitsSettled,
    ) -> Vec<ProcessView> {
        for view in settled.views() {
            self.scan_inputs.remove(view);
        }
        self.views
            .extract_if(.., |view| settled.views().contains(&view.id()))
            .collect()
    }

    /// An exec was seen: the view's static links may be dead although they are
    /// still recorded as attached.
    pub(in crate::discovery::engine) fn owe_exec_rearm(
        &mut self,
        view: ProcessViewId,
        serial: Option<u64>,
    ) {
        self.exec_rearm_views.insert(view, serial);
    }

    /// A refresh with this number will pay a pending exec debt of the view.
    pub(in crate::discovery::engine) fn name_exec_rearm(
        &mut self,
        view: ProcessViewId,
        serial: u64,
    ) {
        if let Some(debt) = self.exec_rearm_views.get_mut(&view) {
            *debt = Some(serial);
        }
    }

    /// An inventory owner ended or was never committed. The inventory keeps
    /// its own account of exits, so no leader-exit receipt exists here.
    pub(in crate::discovery::engine) fn drop_inventory_owner(&mut self, owner: ProcessViewId) {
        self.views.retain(|view| view.id() != owner);
    }

    /// The refresh with this number hooked the view again. A newer exec keeps
    /// its own debt.
    pub(in crate::discovery::engine) fn settle_exec_rearm(
        &mut self,
        view: ProcessViewId,
        serial: u64,
    ) {
        if self.exec_rearm_views.get(&view) == Some(&Some(serial)) {
            self.exec_rearm_views.remove(&view);
        }
    }

    /// A record a scan filed is withdrawn from the kept scan inputs.
    pub(in crate::discovery::engine) fn withdraw_scan_skip(&mut self, record: &Skipped) {
        for input in self.scan_inputs.values_mut() {
            input.counters.object_skips.retain(|skip| skip != record);
        }
    }

    /// The kept scan inputs' retry noise was reported: counting starts anew.
    pub(in crate::discovery::engine) fn clear_scan_noise(&mut self) {
        for input in self.scan_inputs.values_mut() {
            input.counters.noise.clear();
        }
    }

    /// Retired numbers a committed row still names.
    pub(in crate::discovery::engine) fn held(&self) -> usize {
        self.held_view_ids.len()
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            views: Vec::new(),
            scan_inputs: BTreeMap::new(),
            exec_rearm_views: BTreeMap::new(),
            #[cfg(test)]
            view_log: Vec::new(),
            next_view_id: 0,
            retired_view_ids: Vec::new(),
            held_view_ids: BTreeSet::new(),
            named_view_ids: BTreeSet::new(),
        }
    }
}

impl Engine {
    /// Rebuilds [`Self::held_view_ids`] and [`Self::named_view_ids`]
    /// from committed state: every view a committed row names, and every
    /// retired ID among them. Runs once per commit (linear in modules
    /// plus retired IDs, beside the rebuild that already costs that);
    /// releases and allocations maintain the held set incrementally
    /// from the named set, and every other reader takes the count O(1).
    pub(in crate::discovery::engine) fn refresh_held_view_ids(&mut self) {
        let named: BTreeSet<u32> = self
            .publish
            .modules()
            .iter()
            .map(|module| module.scanned.view.0)
            .collect();
        self.view_table.held_view_ids = self
            .view_table
            .retired_view_ids
            .iter()
            .copied()
            .filter(|id| named.contains(id))
            .collect();
        self.view_table.named_view_ids = named;
        // A new commit epoch: committed modules/views changed, so the
        // cached carrier-drop verdict no longer qualifies.
        self.carried.note_commit();
    }

    pub(in crate::discovery::engine) fn allocate_view_id(&mut self) -> Result<ProcessViewId> {
        let id = self.allocate_view_id_inner()?;
        // A reused id names a new generation: no earlier exit proof
        // may vouch for it.
        self.retire.forget_exit_proof(id);
        #[cfg(test)]
        self.record_view_log(ViewLogKind::Allocated, id, None);
        Ok(id)
    }

    pub(in crate::discovery::engine) fn allocate_view_id_inner(&mut self) -> Result<ProcessViewId> {
        if self.inventory.is_some() {
            self.inventory_state()?;
            let Some(inventory) = self.inventory.as_mut() else {
                unreachable!("checked Inventory state");
            };
            return inventory.reserve_owner(&mut self.view_table.next_view_id);
        }
        // Recycled-ID holdback (merge-ownership spec §8 D1): a numeric ID
        // whose previous generation still has a committed row is
        // unavailable for admission — the retained row would otherwise ride
        // alongside the reused-ID generation and both would file claims
        // under one view. Carried rows ride under the reserved carrier
        // instead of naming numeric IDs, so they never hold anything
        // back; any other residual holder still holds. Held IDs stay on
        // the free list, so they become available again on their own once
        // the last naming row retires; with every free ID held, allocation
        // falls through to minting (or defers at capacity) exactly as on
        // exhaustion. The pick stays last-in-first-out among the
        // available IDs.
        let pick = self
            .view_table
            .retired_view_ids
            .iter()
            .rposition(|id| !self.view_table.held_view_ids.contains(id));
        if let Some(index) = pick {
            let reused = self.view_table.retired_view_ids.remove(index);
            // No-op by construction: the pick skipped held IDs, so the
            // reused ID is never in the set. Kept so reuse maintains the
            // set at this same boundary if the pick ever changes.
            self.view_table.held_view_ids.remove(&reused);
            return Ok(ProcessViewId(reused));
        }
        if self.view_table.next_view_id as usize >= self.turnover.scan_limit() {
            let max_scan_pids = self.turnover.scan_limit();
            bail!("capture process-view capacity {max_scan_pids} is exhausted");
        }
        let id = ProcessViewId(self.view_table.next_view_id);
        self.view_table.next_view_id = self
            .view_table
            .next_view_id
            .checked_add(1)
            .ok_or_else(|| anyhow!("process view ID space exhausted"))?;
        Ok(id)
    }

    /// Allocates a view ID for a newcomer admission, making room for a
    /// pressure-selected pid when the capture sits at view capacity
    /// (Lane-A P1). A selected transaction serves only its selected pid:
    /// when no ID is free it evicts exactly one guarded exploratory view
    /// and retries once. Ordinary ticks never evict here; without a victim
    /// the request defers exactly as before (fail-closed).
    pub(in crate::discovery::engine) fn allocate_view_id_for_newcomer(
        &mut self,
        pid: u32,
    ) -> Result<ProcessViewId> {
        match self.allocate_view_id() {
            Ok(id) => Ok(id),
            Err(error) => {
                if !self
                    .pressure
                    .selected()
                    .is_some_and(|selected| selected.pid == pid)
                {
                    return Err(error);
                }
                if !self.evict_one_exploratory_for_selected(pid) {
                    return Err(error);
                }
                self.allocate_view_id()
            }
        }
    }

    pub(in crate::discovery::engine) fn release_view_id(&mut self, id: ProcessViewId) {
        #[cfg(test)]
        let release_pid = self
            .view_table
            .views
            .iter()
            .find(|view| view.id() == id)
            .map(|view| view.pid());
        #[cfg(test)]
        self.record_view_log(ViewLogKind::Released, id, release_pid);
        // A retained collected transaction keeps its original ID: under
        // collected Finish the bookkeeping below still runs, but the ID
        // never returns to the free list (no reuse after Q; the Engine ends
        // with its Session). Ordinary behavior is otherwise unchanged (§1.5).
        self.trace.note_provider_scan(id, None);
        // Every removal path releases here: a pending exit-rescan record
        // of the view is decided by its pid and start time from now on.
        self.budget.exit_rescans_mut().release_view(id);
        // A removal path that did not retire the view's manifest getter
        // owner hands it to the next Session pass for detach; the id never
        // carries it to a later view.
        self.note_getter_unreturned(id);
        // Debt belongs to the retained view, not its recyclable numeric ID.
        // Neither a scope departure nor an exit pays it: it is named now.
        self.release_skip_debt(id);
        // Its selection bindings fail closed now, as a retirement's do: a
        // C_GetInterface selection on the released view is never reported
        // as silently covered by a hook that is about to be detached.
        if let Some(context) = self.getter.forget_view(id) {
            self.retire_context_bindings(context);
        }
        self.loader.forget_view(id);
        self.view_table.exec_rearm_views.remove(&id);
        self.refresh_queue.clear_deferred_rearm_for_view(id);
        // A filed view that left can never settle: fold its owed loader-
        // context filings into the unsettled set before the id recycles.
        self.release_loader_context_gaps(id);
        self.leader_exit.forget_view(id);
        // The tick prunes retry counts only at its start: a view released
        // mid-tick must not pass its spent budget to a newcomer admitted
        // under the reused ID in the same tick.
        self.owned_watch.forget_view(id);
        self.release_trace_seed(id);
        if let Some(inventory) = &mut self.inventory {
            inventory.release_reservation(id);
            return;
        }
        if self.graph.finishing() {
            return;
        }
        // A released ID's pin records go with it — scan custody and
        // refusal marks alike — so a reused ID never inherits the
        // previous generation's proof or refusals. Inventory and
        // collected paths above never reuse IDs.
        self.publish.forget_scan_records(id);
        self.detach_leader_exit_state_for_reuse(id);
        // Skip-if-present: a duplicate retired entry would mint one ID to
        // two live views, so a double release is a silent no-op rather than
        // a debug-only abort.
        if !self.view_table.retired_view_ids.contains(&id.0) {
            self.view_table.retired_view_ids.push(id.0);
        }
        // Maintain the held set incrementally from the maintained
        // named set: a released ID whose row still names it stays held
        // until a commit re-owns or drops that row (which refreshes both
        // sets). O(log n), no per-release table scan — and exact, so a
        // rowless release recycles at once. No removal branch: naming is
        // stable between commits, so a rowless verdict always finds the
        // ID already unheld. The empty-modules path skips consulting (no
        // row names anything); the lazy rebuild heals modules assigned
        // without a refresh (test seams only — production assigns
        // modules only beside a refresh) once per bypass.
        if !self.publish.modules().is_empty() {
            if self.view_table.named_view_ids.is_empty() {
                self.refresh_held_view_ids();
            }
            if self.view_table.named_view_ids.contains(&id.0) {
                self.view_table.held_view_ids.insert(id.0);
            }
        }
        // `exploratory_dirty` is deliberately NOT cleared here: IDs are
        // reused, and a reused dirty ID stays non-rotatable — the capture
        // budget still keys that ID's old runtime evidence, and only a
        // never-dirty ID is provably free of it. Bounded by the ID space.
    }

    pub(in crate::discovery::engine) fn retain_view_id(&mut self, id: ProcessViewId) -> Result<()> {
        if self.inventory.is_some() {
            return self.inventory_state()?.require_reserved_or_retained(id);
        }
        if id.0 as usize >= self.turnover.scan_limit() {
            let max_scan_pids = self.turnover.scan_limit();
            bail!("capture process-view capacity {max_scan_pids} is exhausted");
        }
        let next =
            id.0.checked_add(1)
                .ok_or_else(|| anyhow!("process view ID space exhausted"))?;
        self.view_table.next_view_id = self.view_table.next_view_id.max(next);
        Ok(())
    }
}
