//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/views.rs

use super::*;

impl Engine {
    /// Prove kernel-thread generations listed by initial discovery, so their
    /// exits skip the gap ledger even before the first live-tick walk runs.
    /// Newcomer bounds stay tick-owned: only the kthread ledger seeds here,
    /// bounded like the tick classifier, at the capture origin. Residual
    /// window (discovery -> end of first walk): a kernel thread born after
    /// discovery that exits before the first walk lists it is never proved,
    /// so its exit still gaps.
    pub(in crate::discovery::engine) fn seed_initial_kernel_threads(&mut self, pids: &[u32]) {
        for pid in pids {
            if self.known_kernel_threads.len() >= MAX_SCAN_PIDS {
                break;
            }
            if pid_is_kernel_thread(&self.proc_root, *pid) {
                self.known_kernel_threads.insert(*pid, 0);
            }
        }
    }

    pub(in crate::discovery::engine) fn allocate_view_id(&mut self) -> Result<ProcessViewId> {
        let id = self.allocate_view_id_inner()?;
        // A reused id names a new generation: no earlier exit proof
        // may vouch for it.
        self.exit_proven_views.remove(&id);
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
            return inventory.reserve_owner(&mut self.next_view_id);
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
            .retired_view_ids
            .iter()
            .rposition(|id| !self.held_view_ids.contains(id));
        if let Some(index) = pick {
            let reused = self.retired_view_ids.remove(index);
            // No-op by construction: the pick skipped held IDs, so the
            // reused ID is never in the set. Kept so reuse maintains the
            // set at this same boundary if the pick ever changes.
            self.held_view_ids.remove(&reused);
            return Ok(ProcessViewId(reused));
        }
        if self.next_view_id as usize >= self.max_scan_pids {
            let max_scan_pids = self.max_scan_pids;
            bail!("capture process-view capacity {max_scan_pids} is exhausted");
        }
        let id = ProcessViewId(self.next_view_id);
        self.next_view_id = self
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
                    .pressure_selected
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
        self.trace_provider_views.remove(&id);
        // Every removal path releases here: a pending exit-rescan record
        // of the view is decided by its pid and start time from now on.
        self.budget.exit_rescans_mut().release_view(id);
        // A removal path that did not retire the view's manifest getter
        // owner hands it to the next Session pass for detach; the id never
        // carries it to a later view.
        self.getter_sites_settled.remove(&id);
        self.getter_loader_views.remove(&id);
        self.note_getter_unreturned(id);
        self.startup_views.remove(&id);
        // Attempt state is generation-scoped, not ID-scoped: a newcomer
        // admitted under this recycled ID was never presented, so it
        // must not inherit the retired generation's attempted mark
        // (which would suppress the stamp its own skipped arm is owed).
        self.startup_arms_attempted.remove(&id);
        self.getter_pass_owed.remove(&id);
        // Debt belongs to the retained view, not its recyclable numeric ID.
        // A release can be a scope departure, not proof the process exited.
        self.clear_skip_debt(id);
        // Its selection bindings fail closed now, as a retirement's do: a
        // C_GetInterface selection on the released view is never reported
        // as silently covered by a hook that is about to be detached.
        if let Some(context) = self.view_getter_contexts.remove(&id) {
            self.retire_context_bindings(context);
            self.orphaned_getter_contexts.push(context);
        }
        self.pending_loader_arm_scans.retain(|key| key.view != id);
        self.exec_rearm_views.remove(&id);
        self.refresh_queue.clear_deferred_rearm_for_view(id);
        // A filed view that left can never settle: fold its owed loader-
        // context filings into the unsettled set before the id recycles.
        self.release_loader_context_gaps(id);
        self.pending_leader_exit_order.remove(&id);
        self.leader_exit_hook_ns.remove(&id);
        // The tick prunes retry counts only at its start: a view released
        // mid-tick must not pass its spent budget to a newcomer admitted
        // under the reused ID in the same tick.
        self.owned_incomplete_scans.remove(&id);
        self.owned_table_gap_scans.remove(&id);
        if let Some(seed) = self.trace_by_view.get(&id).copied() {
            if let Some(proof) = &self.trace_owner
                && let Some(candidate) = self.trace_seeds.get(&seed)
                && let TraceCandidateBody::Cgroup(registration) = &candidate.body
            {
                proof.cancel_cgroup_view(registration);
            }
            self.drop_trace_seed(seed);
        }
        if let Some(inventory) = &mut self.inventory {
            inventory.release_reservation(id);
            return;
        }
        if self.collected_finish_actions.is_some() {
            return;
        }
        // A released ID's pin records go with it — scan custody and
        // refusal marks alike — so a reused ID never inherits the
        // previous generation's proof or refusals. Inventory and
        // collected paths above never reuse IDs.
        self.pinned.clear_view_scan_records(id);
        self.detach_leader_exit_state_for_reuse(id);
        // Skip-if-present: a duplicate retired entry would mint one ID to
        // two live views, so a double release is a silent no-op rather than
        // a debug-only abort.
        if !self.retired_view_ids.contains(&id.0) {
            self.retired_view_ids.push(id.0);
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
        if !self.modules.is_empty() {
            if self.named_view_ids.is_empty() {
                self.refresh_held_view_ids();
            }
            if self.named_view_ids.contains(&id.0) {
                self.held_view_ids.insert(id.0);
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
        if id.0 as usize >= self.max_scan_pids {
            let max_scan_pids = self.max_scan_pids;
            bail!("capture process-view capacity {max_scan_pids} is exhausted");
        }
        let next =
            id.0.checked_add(1)
                .ok_or_else(|| anyhow!("process view ID space exhausted"))?;
        self.next_view_id = self.next_view_id.max(next);
        Ok(())
    }
}
