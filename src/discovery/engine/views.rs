//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    /// Whether discovery retained a live view for `pid`: the owned path
    /// proves its held child survived discovery on the run-tree scope.
    pub(crate) fn retains_pid(&self, pid: u32) -> bool {
        self.views
            .iter()
            .any(|view| view.pid() == pid && view.still_the_same())
    }
    /// The pid-scope target's retained pin, when discovery kept the named
    /// view: the original generation's pin, so a pin-bound read brackets
    /// the exe link against pid reuse instead of trusting the number.
    pub(crate) fn pid_target_pin(&self, pid: u32) -> Option<std::sync::Arc<PidPin>> {
        self.views
            .iter()
            .find(|view| view.pid() == pid)
            .map(|view| view.retained_pin_arc().clone())
    }
    /// The admission rule this capture's plan keeps for its whole lifetime
    /// (GT-5). A named process, or a capture the operator aimed with
    /// `--module` (whose scan sees only the named objects), admits
    /// first-come. Any other cgroup or system capture admits in value order,
    /// whole modules only, with a reserve for late corroborated providers.
    pub(super) fn admission_scope(&self) -> plan::AdmissionScope {
        if matches!(self.scope, Scope::Pid(_)) || !self.module_hints.is_empty() {
            plan::AdmissionScope::Named
        } else {
            plan::AdmissionScope::Shared
        }
    }
    /// Endpoints the same apply plans to attach fresh (`delta.new`).
    /// Replacements ride in the snapshot as attempts by original index and
    /// match by index, not by key: a same-index rebuild reuses the
    /// endpoint, while a pin migration reuses the index under a new key.
    pub(super) fn planned_new_keys(candidate: &LiveCandidate) -> BTreeSet<plan::AttachKey> {
        candidate
            .delta
            .new
            .iter()
            .map(plan::AttachKey::of)
            .collect()
    }
    /// Whether the scope is the whole machine: only then does a pass see
    /// every process mapping an object.
    pub(crate) fn sees_whole_system(&self) -> bool {
        matches!(self.scope, Scope::System)
    }
    /// Scopes that admit process generations over time: cgroup membership and
    /// the whole machine both track an admission ledger and count descendant
    /// gaps. PID scope names one exact generation and never admits another.
    pub(super) fn admits_generations(&self) -> bool {
        matches!(self.scope, Scope::Cgroup { .. } | Scope::System)
    }
    /// What an admission-ledger loss is filed under: the cgroup subject, or
    /// the system subject for whole-machine scope.
    pub(super) fn ingress_subject(&self) -> &'static str {
        match self.scope {
            Scope::System => "system ingress tracking",
            _ => "cgroup ingress tracking",
        }
    }
    /// What an admission-removal loss is filed under.
    pub(super) fn admission_removal_subject(&self) -> &'static str {
        match self.scope {
            Scope::System => "system admission removal",
            _ => "cgroup admission removal",
        }
    }

    /// Prove kernel-thread generations listed by initial discovery, so their
    /// exits skip the gap ledger even before the first live-tick walk runs.
    /// Newcomer bounds stay tick-owned: only the kthread ledger seeds here,
    /// bounded like the tick classifier, at the capture origin. Residual
    /// window (discovery -> end of first walk): a kernel thread born after
    /// discovery that exits before the first walk lists it is never proved,
    /// so its exit still gaps.
    pub(super) fn seed_initial_kernel_threads(&mut self, pids: &[u32]) {
        for pid in pids {
            if self.known_kernel_threads.len() >= MAX_SCAN_PIDS {
                break;
            }
            if pid_is_kernel_thread(&self.proc_root, *pid) {
                self.known_kernel_threads.insert(*pid, 0);
            }
        }
    }

    pub(super) fn allocate_view_id(&mut self) -> Result<ProcessViewId> {
        let id = self.allocate_view_id_inner()?;
        // A reused id names a new generation: no earlier exit proof
        // may vouch for it.
        self.exit_proven_views.remove(&id);
        #[cfg(test)]
        self.record_view_log(ViewLogKind::Allocated, id, None);
        Ok(id)
    }

    pub(super) fn allocate_view_id_inner(&mut self) -> Result<ProcessViewId> {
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
    pub(super) fn allocate_view_id_for_newcomer(&mut self, pid: u32) -> Result<ProcessViewId> {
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

    pub(super) fn release_view_id(&mut self, id: ProcessViewId) {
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
        // The released generation runs no further code through the hooks
        // it skipped; a later view under this id owes nothing.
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

    pub(super) fn retain_view_id(&mut self, id: ProcessViewId) -> Result<()> {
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

    /// Pass containment (P1-5): one tick's candidate or apply failing
    /// drops that pass's delta with a counted named gap, keeping the
    /// previous committed plan, pins and modules. Only pre-commit
    /// failures reach here: `apply_candidate` fails before its first
    /// link mutation (its one `?` is the pre-mutation preflight), and
    /// `inventory_candidate` builds from clones, so the committed state
    /// is untouched. The first drop records the capture's one
    /// `live inventory pass` gap; later drops (any error) only update
    /// the internal aggregates and the skip-attribution count, so the
    /// published output keeps exactly one entry however many passes drop.
    #[track_caller]
    pub(super) fn note_dropped_pass(&mut self, error: &anyhow::Error) {
        const SUBJECT: &str = "live inventory pass";
        let pass = self.inventory_passes;
        let key = format!("{error:#}");
        let aggregate = self
            .dropped_pass_gaps
            .entry(key.clone())
            .or_insert(DroppedPassAggregate {
                count: 0,
                first_pass: pass,
                last_pass: pass,
            });
        aggregate.count = aggregate.count.saturating_add(1);
        aggregate.last_pass = pass;
        if let Some(gap) = &self.dropped_pass_gap {
            // Counted for diagnostics only: the published gap and the
            // publication inputs stay unchanged.
            attribution::note(gap);
            return;
        }
        let reason = format!("pass {pass} dropped: {key}");
        self.dropped_pass_gap = Some(Skipped {
            subject: SUBJECT.into(),
            reason: reason.clone(),
        });
        self.mark_partial(SUBJECT, &reason);
    }

    /// Whether a held-back pid is still waiting for its retry pass.
    pub(super) fn held_back_waiting(&self, pid: u32) -> bool {
        self.held_back
            .get(&pid)
            .is_some_and(|hold| self.inventory_passes < hold.retry_pass)
    }

    /// Test-only: processes currently held back from admission.
    #[cfg(test)]
    pub(super) fn held_back_count_for_test(&self) -> usize {
        self.held_back.len()
    }

    /// Test-only: isolation strikes recorded for one held-back pid.
    #[cfg(test)]
    pub(super) fn held_back_strikes_for_test(&self, pid: u32) -> Option<u32> {
        self.held_back.get(&pid).map(|hold| hold.strikes)
    }

    /// Test-only: make a hold's recorded generation differ from the live
    /// process, as after PID reuse.
    #[cfg(test)]
    pub(super) fn age_held_back_start_for_test(&mut self, pid: u32) {
        if let Some(hold) = self.held_back.get_mut(&pid) {
            hold.start_time = Some(hold.start_time.map_or(1, |time| time.wrapping_add(1)));
        }
    }

    /// Test-only: processes held back over the capture.
    #[cfg(test)]
    pub(super) fn held_back_total_for_test(&self) -> u64 {
        self.held_back_total
    }

    /// A dropped tick pass: counts toward the consecutive-drop chain
    /// (batch-tail drops do not), records the gap, then escalates.
    #[track_caller]
    pub(super) fn note_dropped_tick(
        &mut self,
        error: &anyhow::Error,
        serviced: &BTreeMap<u32, u64>,
        failed: &BTreeSet<u32>,
    ) {
        self.consecutive_dropped_passes = self.consecutive_dropped_passes.saturating_add(1);
        self.note_dropped_pass(error);
        self.complete_serviced_after_repeated_drops(serviced, failed);
    }

    /// Test-only: dropped passes recorded for one error text.
    #[cfg(test)]
    pub(super) fn dropped_pass_count_for_test(&self, error: &str) -> u64 {
        self.dropped_pass_gaps.get(error).map_or(0, |gap| gap.count)
    }

    /// Test-only: first and last dropped pass numbers for one error text.
    #[cfg(test)]
    pub(super) fn dropped_pass_span_for_test(&self, error: &str) -> Option<(u64, u64)> {
        self.dropped_pass_gaps
            .get(error)
            .map(|gap| (gap.first_pass, gap.last_pass))
    }

    /// Retires one view's pins from a candidate set, or keeps them
    /// with a named gap when the generation is unreadable (fail
    /// closed: leak-then-prove beats retire-then-lose). The gap row
    /// is fixed text, so repeat deferrals dedupe to one row.
    pub(super) fn retire_view_or_keep_with_gap(
        &mut self,
        pins: &mut crate::discovery::identity::PinnedObjects,
        view: ProcessViewId,
        keep: &BTreeSet<PinnedObjectId>,
    ) {
        match self.retirement_proof_for(view) {
            Some(proof) => {
                pins.retire_view_except_proven(view, proof, keep);
            }
            None => {
                self.mark_partial(
                    "live discovery generation",
                    "a queued retirement could not verify the generation when applied; its committed pins were kept",
                );
            }
        }
    }

    /// Marks one diff-discovered newcomer's arrival (first diff wins; later
    /// diffs keep the earliest mark). Past the mark cap the mark drops and
    /// counts itself — those admissions sample clock-unknown, never zero.
    pub(super) fn mark_newcomer_arrival(&mut self, pid: u32, now_ns: Option<u64>) {
        if self.newcomer_first_seen.contains_key(&pid) {
            return;
        }
        // Kernel threads never count: a currently listed pid the
        // walks proved a kernel thread takes no arrival mark, so its
        // departure never gaps at prune or finish. Only live
        // walk-observed state judges here: departed proofs live in
        // the history below and never block a reused pid's mark.
        // Fail-closed: unknown pids mark on.
        if self.known_kernel_threads.contains_key(&pid) {
            return;
        }
        if self.newcomer_first_seen.len() >= crate::timing::MAX_NEWCOMER_MARKS {
            self.newcomer_ages.note_mark_dropped();
            return;
        }
        self.newcomer_first_seen.insert(pid, now_ns);
        // An exit drained before the mark, inside this generation's bound
        // (e.g. between the walk that listed the pid and this stamp), is
        // this generation's exit: it already counted the gap. An exit
        // already attributed to another generation (an old generation that
        // exited during the walk that pruned it) is never claimed again.
        let bound = self.newcomer_generation_bound(pid);
        let claimed = self
            .unmatched_leader_exit_events
            .range((pid, bound)..=(pid, u64::MAX))
            .find(|exit| !self.consumed_leader_exit_events.contains(exit))
            .copied();
        if let Some(exit) = claimed {
            self.consumed_leader_exit_events.insert(exit);
            self.newcomer_counted.insert(pid, NewcomerGapCount::Exit);
        }
    }

    /// Lower bound of the live generation of `pid`: the start of the last
    /// scope walk that did not list it, or 0 (capture start) when it was
    /// listed from the first walk on.
    pub(super) fn newcomer_generation_bound(&self, pid: u32) -> u64 {
        self.scope_listed_since.get(&pid).copied().unwrap_or(0)
    }

    /// Matches one drained unmatched exit for `pid` at `hook_ts` to a
    /// newcomer generation. A live mark matches when the exit is at or
    /// after its generation bound: the first such exit flags it exit
    /// matched (no longer pending); `true` when its gap was already counted.
    /// Otherwise a pruned generation whose bounds contain the exit matches
    /// and retires (`true`: counted at prune). `false`: no counted
    /// generation, so the exit gaps on its own (and stays claimable by a
    /// mark that the next walk takes for its generation). A matched exit is
    /// consumed: it belongs to that one generation only. Called right after
    /// the exit entered the ledger, so the consumed set stays a subset.
    pub(super) fn match_newcomer_exit(&mut self, pid: u32, hook_ts: u64) -> bool {
        if self.newcomer_first_seen.contains_key(&pid)
            && self.newcomer_generation_bound(pid) <= hook_ts
        {
            self.consumed_leader_exit_events.insert((pid, hook_ts));
            // The exit proves this generation ended: reclaim the dead
            // entry's bounded slot (a successor's renewal keeps it).
            // A reclaimed refresh drops its poll with it: no rescan
            // is owed for a generation that ended.
            if self.refresh_queue.reclaim_on_exit(pid, hook_ts) {
                self.polled_pids.remove(&pid);
            }
            return self
                .newcomer_counted
                .insert(pid, NewcomerGapCount::Exit)
                .is_some();
        }
        let pruned = self
            .newcomer_gap_pids
            .range((pid, 0, 0)..=(pid, hook_ts, u64::MAX))
            .find(|(_, _, upper)| hook_ts <= *upper)
            .copied();
        if let Some(entry) = pruned {
            self.newcomer_gap_pids.remove(&entry);
            self.consumed_leader_exit_events.insert((pid, hook_ts));
            return true;
        }
        false
    }

    /// Samples one newcomer admission age: first-observed-ready minus
    /// first-seen, in whole milliseconds. First-seen is the earliest known
    /// mark (a loader event can queue a refresh before the diff finds the
    /// pid, or after — either order keeps the earlier observation).
    pub(super) fn sample_newcomer_admission(&mut self, pid: u32, now_ns: Option<u64>) {
        let refresh_seen = self
            .refresh_queue
            .get(&pid)
            .and_then(|request| request.first_seen_ns);
        let mark = self.newcomer_first_seen.get(&pid).copied();
        let diff_seen = mark.flatten();
        let seen = match (refresh_seen, diff_seen) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        self.newcomer_ages
            .note_admitted(newcomer_age_ms(seen, now_ns));
        self.newcomer_first_seen.remove(&pid);
        self.newcomer_counted.remove(&pid);
    }

    /// Newcomer bookkeeping for one complete scope walk that started at
    /// `walk_start` and ended at `walk_end`, listing exactly `live`.
    /// Newcomer arrival marks track the same live scope: a departed pid's
    /// mark is arrival evidence for a generation that can never arrive.
    /// Fail-closed first: an unadmitted departed birth gaps here, so a
    /// short-lived descendant whose exit lands past the terminal drain
    /// still gaps instead of vanishing silently. Then every newly listed
    /// pid takes the start of the previous walk (which did not list it) as
    /// its generation bound, or 0 on the first walk.
    pub(super) fn note_scope_walk(
        &mut self,
        live: &BTreeSet<u32>,
        walk_start: Option<u64>,
        walk_end: Option<u64>,
    ) {
        let previous_walk = self.last_scope_walk;
        let previous_start = previous_walk.and_then(|(start, _)| start);
        self.last_scope_walk = Some((walk_start, walk_end));
        self.close_pruned_newcomer_gaps(live);
        self.newcomer_first_seen.retain(|pid, _| live.contains(pid));
        self.newcomer_counted.retain(|pid, _| live.contains(pid));
        if !self.admits_generations() {
            return;
        }
        let bound = previous_start.unwrap_or(0);
        // A failed clock sample is neither capture origin nor
        // eternity: the kthread exclusion keeps only known bounds. A
        // departure the walk observed absent is bounded above by the
        // walk end, or — when the end sample failed — by the walk
        // start the absence provably postdates; with neither sample
        // the uncertain history entry is declined (a delayed exit then
        // counts, fail-closed). Likewise a newly listed kthread earns
        // its live proof under the previous walk's start, or 0 on the
        // first walk (capture origin); a failed previous start falls
        // back to this walk's start, and with neither the live proof
        // is declined. The scope listing keeps `bound` (0 there only
        // tightens the relist guard toward counting; newcomer bounds
        // are unchanged).
        let upper = walk_end.or(walk_start);
        let proof_lower = if previous_walk.is_none() {
            Some(0)
        } else {
            previous_start.or(walk_start)
        };
        // Departed proved kthreads leave the live set for the bounded
        // history: their delayed exits still skip by interval, while a
        // later user generation reusing the pid counts. This runs after
        // the prune sweep above, so a kthread's own mark (which never
        // forms outside hand-built tests) still skips there.
        let departed: Vec<(u32, u64)> = self
            .known_kernel_threads
            .iter()
            .filter(|(pid, _)| !live.contains(pid))
            .map(|(pid, lower)| (*pid, *lower))
            .collect();
        for (pid, lower) in departed {
            self.known_kernel_threads.remove(&pid);
            if let Some(upper) = upper {
                self.remember_departed_kthread(pid, lower, upper);
            }
        }
        self.scope_listed_since.retain(|pid, _| live.contains(pid));
        for pid in live {
            if !self.scope_listed_since.contains_key(pid) {
                self.classify_newly_listed_pid(*pid, proof_lower);
            }
            self.scope_listed_since.entry(*pid).or_insert(bound);
        }
    }

    /// Classify one newly listed pid for the kernel-thread ledger
    /// exclusion: a proven kthread joins the live set under its
    /// generation bound (its exit never gaps), a user pid leaves it
    /// (PID reuse never inherits the live mark; the old generation's
    /// interval stays in the departed history for delayed exits).
    /// Fail-closed: past the bound new marks drop, and a kthread with
    /// no known generation bound earns no live proof.
    pub(super) fn classify_newly_listed_pid(&mut self, pid: u32, proof_lower: Option<u64>) {
        if pid_is_kernel_thread(&self.proc_root, pid) {
            if let Some(lower) = proof_lower
                && self.known_kernel_threads.len() < MAX_SCAN_PIDS
            {
                self.known_kernel_threads.insert(pid, lower);
            }
        } else {
            self.known_kernel_threads.remove(&pid);
        }
    }

    /// True when an exit record for `pid` at `hook_ts` belongs to a
    /// proved kthread generation: the live proof covers exits at or
    /// past its generation bound, and the departed history covers
    /// exits inside its recorded interval. A relisted pid's current
    /// generation bound rejects history matches at or past it — those
    /// exits could be the new generation, so they count
    /// (fail-closed). Unknown pids count.
    pub(super) fn is_proved_kthread_exit(&self, pid: u32, hook_ts: u64) -> bool {
        if let Some(lower) = self.known_kernel_threads.get(&pid)
            && hook_ts >= *lower
        {
            return true;
        }
        if let Some(current) = self.scope_listed_since.get(&pid)
            && hook_ts >= *current
        {
            return false;
        }
        self.departed_kernel_threads
            .range((pid, 0, 0)..=(pid, hook_ts, u64::MAX))
            .any(|(_, _, upper)| hook_ts <= *upper)
    }

    /// Records one departed proved-kthread generation for delayed-exit
    /// matching. Past the bound the oldest interval is evicted first:
    /// its delayed exit then counts (fail-closed), and departed
    /// entries never block fresh live exemptions.
    pub(super) fn remember_departed_kthread(&mut self, pid: u32, lower: u64, upper: u64) {
        if lower > upper {
            return;
        }
        if self.departed_kernel_threads.contains(&(pid, lower, upper)) {
            return;
        }
        if self.departed_kernel_threads.len() >= MAX_SCAN_PIDS
            && let Some(oldest) = self
                .departed_kernel_threads
                .iter()
                .min_by(|a, b| (a.1, a.2, a.0).cmp(&(b.1, b.2, b.0)))
                .copied()
        {
            self.departed_kernel_threads.remove(&oldest);
        }
        self.departed_kernel_threads.insert((pid, lower, upper));
    }

    /// Fail-closed births: every diff-discovered newcomer mark for a pid
    /// no longer live whose generation never admitted and never counted
    /// (by a drained exit or the end-of-run sweep) counts one descendant
    /// gap. A short-lived descendant whose exit record lands past the
    /// terminal drain still gaps here, so an unprearmed fork workload with
    /// missing calls can never read COMPLETE. The pruned marks are
    /// forgotten, so a repeated sweep never recounts; a generation counted
    /// here or at finish is remembered with its bounds, so its late exit
    /// stays single-counted while a reused pid counts its own generation.
    /// PID scope never admits generations and counts nothing.
    pub(super) fn close_pruned_newcomer_gaps(&mut self, live: &BTreeSet<u32>) {
        if !self.admits_generations() {
            return;
        }
        let upper = self
            .last_scope_walk
            .and_then(|(_, end)| end)
            .unwrap_or(u64::MAX);
        let pruned: Vec<u32> = self
            .newcomer_first_seen
            .keys()
            .filter(|pid| !live.contains(pid))
            .copied()
            .collect();
        for pid in pruned {
            self.newcomer_first_seen.remove(&pid);
            let counted = self.newcomer_counted.remove(&pid);
            if counted == Some(NewcomerGapCount::Exit) {
                continue;
            }
            // Belt-and-braces: marks never form for live proven
            // kthreads, but a mark that somehow names one still
            // never gaps.
            if self.known_kernel_threads.contains_key(&pid) {
                continue;
            }
            let bound = self.newcomer_generation_bound(pid);
            self.remember_pruned_newcomer_gap(pid, bound, upper);
            if counted.is_none() {
                self.pid_descendant_gaps = self.pid_descendant_gaps.saturating_add(1);
            }
        }
    }

    /// Records one counted pruned generation for late-exit matching. Past
    /// the bound the entry is not kept: a late exit for it may then count
    /// its birth a second time, so the overflow latches PARTIAL once.
    pub(super) fn remember_pruned_newcomer_gap(&mut self, pid: u32, bound: u64, upper: u64) {
        if self.newcomer_gap_pids.len() >= crate::timing::MAX_NEWCOMER_MARKS {
            if !self.newcomer_gap_overflow {
                self.newcomer_gap_overflow = true;
                let subject = self.ingress_subject();
                self.mark_partial(
                    subject,
                    "the bounded newcomer gap ledger overflowed; a late exit may count its birth twice",
                );
            }
            return;
        }
        self.newcomer_gap_pids.insert((pid, bound, upper));
    }

    /// End-of-run sweep: every remaining newcomer generation that never
    /// admitted and never counted (no drained exit) counts one descendant
    /// gap, so a capture that ends with a pending birth reads PARTIAL with
    /// the named gap instead of COMPLETE. Idempotent; PID scope counts
    /// nothing.
    pub(super) fn close_remaining_newcomer_gaps_at_finish(&mut self) {
        if !self.admits_generations() {
            return;
        }
        let remaining: Vec<u32> = self
            .newcomer_first_seen
            .keys()
            .filter(|pid| !self.newcomer_counted.contains_key(pid))
            .copied()
            .collect();
        for pid in remaining {
            // Belt-and-braces, like the prune sweep above.
            if self.known_kernel_threads.contains_key(&pid) {
                continue;
            }
            self.newcomer_counted.insert(pid, NewcomerGapCount::Finish);
            self.pid_descendant_gaps = self.pid_descendant_gaps.saturating_add(1);
        }
    }

    /// Test-only shorthand: every production rebuild names its tick
    /// events explicitly (`live_candidate_with_events`,
    /// `live_candidate_with_selection`), so the bare form survives only
    /// for unit-test callers. It authorizes every ridden view — exactly
    /// the old bind-everything shape.
    #[cfg(test)]
    pub(super) fn live_candidate(
        &mut self,
        pinned: PinnedObjects,
        raw_modules: Vec<ScannedModule>,
        skipped: Vec<Skipped>,
    ) -> Result<LiveCandidate> {
        let ridden: BTreeSet<ProcessViewId> =
            raw_modules.iter().map(|module| module.view).collect();
        self.live_candidate_with_pending(
            pinned,
            raw_modules,
            skipped,
            None,
            &BTreeSet::new(),
            &ridden,
            &BTreeSet::new(),
            None,
        )
    }

    /// A rebuild with explicit tick events: `fresh` names unlisted-but-live
    /// views (admitted newcomers, the scanned/observed owner), `retired`
    /// names views retiring on this tick, and `declined` names stale views
    /// with no accepted removal decision (retained view, contexts, claims,
    /// slots). The choke derives the claim authority from these plus the
    /// engine's live views (spec §3); entry points declare tick events,
    /// never suppression sets.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn live_candidate_with_events(
        &mut self,
        pinned: PinnedObjects,
        raw_modules: Vec<ScannedModule>,
        skipped: Vec<Skipped>,
        declined: &BTreeSet<ProcessViewId>,
        fresh: &BTreeSet<ProcessViewId>,
        retired: &BTreeSet<ProcessViewId>,
        pre_carriers: Option<&BTreeSet<PinnedObjectId>>,
    ) -> Result<LiveCandidate> {
        self.live_candidate_with_pending(
            pinned,
            raw_modules,
            skipped,
            None,
            declined,
            fresh,
            retired,
            pre_carriers,
        )
    }

    /// Files orphan-slot omission gaps (S5) for committed active slots
    /// the candidate dropped while pinless, published by a kept module
    /// with a live owner. Currently unreachable through
    /// `live_candidate_with_pending`: extend retains every committed
    /// slot (retiring at most), so a committed active index is always
    /// present in the candidate plan. Kept defensive with the
    /// committed-pin baseline so a future extend change that drops
    /// slots files sound windows; tested directly, since unreachable
    /// sites admit no production-path driver.
    pub(super) fn file_live_slot_omissions(
        &mut self,
        candidate_plan: &plan::AttachPlan,
        candidate_pins: &PinnedObjects,
        exited_views: &BTreeSet<ProcessViewId>,
        omission_gaps: &mut Vec<Skipped>,
    ) {
        for slot in self
            .plan
            .slots
            .iter()
            .filter(|slot| self.plan.is_active(slot.index))
        {
            if candidate_plan
                .slots
                .iter()
                .any(|kept| kept.index == slot.index)
            {
                continue;
            }
            if candidate_pins.summary(slot.object).is_some() {
                continue;
            }
            let publisher = slot
                .module_ids
                .iter()
                .find_map(|id| candidate_plan.modules.iter().find(|kept| kept.id == *id));
            let Some(publisher) = publisher else {
                continue;
            };
            if !omitted_key_has_live_owner(
                &self.views,
                candidate_pins,
                exited_views,
                &publisher.key,
            ) {
                continue;
            }
            let skip = Skipped {
                subject: PLANNED_OBJECT_WITHOUT_PIN_SUBJECT.into(),
                reason: format!(
                    "planned object '{}' lost its comparable pin before evidence rendered; its calls are unattributed",
                    crate::render::escape_controls(&slot.object_path),
                ),
            };
            let provenance = PinGapProvenance {
                module_id: publisher.id,
                object: slot.object,
                key: None,
                slot_index: Some(slot.index),
                path: slot.object_path.clone(),
            };
            // The candidate is pinless for this slot (checked above);
            // the committed slot pin it replaces is the baseline.
            let baseline = self.pinned.owned_timing_key(slot.object);
            self.capture_facts.file_pin_omission_gap(
                &self.plan,
                provenance,
                skip,
                omission_gaps,
                baseline,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn live_candidate_with_pending(
        &mut self,
        mut pinned: PinnedObjects,
        mut raw_modules: Vec<ScannedModule>,
        mut skipped: Vec<Skipped>,
        pending_selection: Option<&SelectionTableKey>,
        declined: &BTreeSet<ProcessViewId>,
        fresh: &BTreeSet<ProcessViewId>,
        retired: &BTreeSet<ProcessViewId>,
        pre_carriers: Option<&BTreeSet<PinnedObjectId>>,
    ) -> Result<LiveCandidate> {
        // The one-shot candidate-failure hook lives at this shared choke
        // (before any work, so a forced failure files nothing), covering
        // the events, selection, and test-shorthand entries alike.
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_live_candidate_for_test) {
            let reason = self
                .fail_next_live_candidate_reason_for_test
                .take()
                .unwrap_or("test-forced live candidate failure");
            bail!("{reason}");
        }
        self.loader_plan_cache = None;
        // Carrier objects with rows at rebuild entry, before the
        // row-loss arms below (rejection, binding) run. Assemblies
        // union this with their pre-normalize set (which predates
        // newly-carried rows); builders without normalize pass
        // `None` and retire purely from this snapshot. Either way
        // the post-bind prune below sees every object that had a
        // carrier row when the rebuild began.
        let mut pre_carriers: BTreeSet<PinnedObjectId> = pre_carriers.cloned().unwrap_or_default();
        pre_carriers.extend(
            raw_modules
                .iter()
                .filter(|module| module.view == Self::CARRIED_VIEW_ID)
                .filter_map(|module| pinned.id_for_scanned(module, module.key, &module.path)),
        );
        let merge_head_start = crate::attach::monotonic_ns();
        self.pending_rejected_keys
            .extend(pinned.newly_rejected_keys(&self.pinned));
        self.pending_superseded_keys
            .extend(pinned.newly_superseded_keys(&self.pinned));
        let (_, overlay_skips) = canonicalize_scanned_overlays(&mut pinned);
        skipped.extend(overlay_skips);
        if self.pinned.has_overlay_uncertainty() || pinned.has_overlay_uncertainty() {
            self.invalidate_causal_timing();
        }
        self.note_object_skips(skipped);
        // Run-persistent learned tables (E1) join every live
        // candidate ahead of the rejection filter, so they bind
        // exactly like frame-scan tables. The reserved owner view
        // is never retired, so their slots persist for the run and
        // later mappers' calls attach without frame admission.
        // Committed run-learned copies drop out here: the store
        // below is the canonical source, so without this every
        // commit would stack another copy onto the previous ones
        // and the plan inputs would grow without bound.
        raw_modules.retain(|module| module.view != Self::RUN_LEARNED_VIEW_ID);
        let raw_before_learned = raw_modules.len();
        raw_modules.extend(self.run_learned_modules.iter().cloned());
        let raw_with_learned = raw_modules.len();
        // Ridden views for the post-bind scrub, taken before the reject
        // filter: a rejected module never binds, but its view's stale
        // entries must still converge when the view is unauthorized.
        // Taken after the learned join above so the reserved owner rides
        // too (it is authorized below, so the scrub spares it).
        let ridden: BTreeSet<ProcessViewId> =
            raw_modules.iter().map(|module| module.view).collect();
        // an entry-dependency rejection never drops a live module:
        // a rejected key's raws still resolve to the kept file, so the
        // strict binder below refuses those entries while keeping the
        // module's valid ones. Only a rejected module key — the
        // module's own identity — discards the module before the bind.
        // Retired carrier rows keep the stricter filter: no live
        // prover refreshes them, so a rejected entry dependency drops
        // the stale row wholesale and its carrier-only pin reclaims.
        raw_modules.retain(|module| {
            if pinned.rejects(module.key) {
                return false;
            }
            if module.view != Self::CARRIED_VIEW_ID {
                return true;
            }
            !module
                .tables
                .iter()
                .flat_map(|table| &table.entries)
                .any(|entry| pinned.rejects(entry.object))
        });
        if crate::run::capture_diagnostics_on() && raw_with_learned > raw_before_learned {
            eprintln!(
                "p11scope: candidate scan inputs: {} frame + {} run-learned, {} survive rejects",
                raw_before_learned,
                raw_with_learned - raw_before_learned,
                raw_modules.len(),
            );
        }
        pinned.reset_derived_claims();
        // Restore the scan-owned pin layer before the rebind below appends
        // its module/entry pins; otherwise every tick stacks another pin
        // layer onto the previous tick's and RSS grows without bound.
        pinned.reset_scan_pin_claims();
        self.stage_timings.span(
            crate::timing::StageKind::Merge,
            "live_merge_head",
            merge_head_start,
            crate::attach::monotonic_ns(),
        );
        // Carried custody, enforced once at this choke (spec §3): the
        // authority derives from the engine's live views plus this
        // rebuild's tick events. Only authorized (live) views own claims;
        // carried modules still bind — their exact attached targets ride
        // into the plan — but file nothing, however their pins are
        // claimed elsewhere. The post-bind scrub converges pre-existing
        // entries a caller left behind (and anything the pre-fix bug
        // filed) instead of persisting them.
        let mut live: BTreeSet<ProcessViewId> = self.views.iter().map(ProcessView::id).collect();
        // The reserved run-learned owner is not a process generation, so
        // it is never among the engine's live views — but it is a
        // legitimate persistent owner (never retired), not a carried,
        // dropped or unknown view: authorize it, or the bind files no
        // claims for learned tables and the scrub below drops the
        // alias-filed ones (E1 persistence).
        live.insert(Self::RUN_LEARNED_VIEW_ID);
        debug_assert!(
            !retired.contains(&Self::RUN_LEARNED_VIEW_ID),
            "the reserved run-learned owner is never retired"
        );
        let authority = ClaimAuthority::candidate(&live, fresh, declined, retired);
        let bind_start = crate::attach::monotonic_ns();
        // Every scope binds strictly: an uncorroborated decode of a
        // table-mimicking provider must prove every entry is a function
        // entry (see `bind_scanned_modules_strict`) instead of planting
        // uprobes at garbage offsets. Target safety is absolute — owned
        // run, pid, system, inventory and frame scopes alike. Claims file
        // only for views the rebuild authority authorizes (spec §3).
        let (modules, binding_skips) =
            bind_scanned_modules_strict_gated(&raw_modules, &mut pinned, &authority);
        if crate::run::capture_diagnostics_on() && raw_with_learned > raw_before_learned {
            eprintln!(
                "p11scope: candidate bind: {} raw -> {} bound ({} skips)",
                raw_modules.len(),
                modules.len(),
                binding_skips.len(),
            );
            for skip in &binding_skips {
                eprintln!(
                    "p11scope: candidate bind skip: {}: {}",
                    skip.subject, skip.reason
                );
            }
        }
        self.stage_timings.span(
            crate::timing::StageKind::Bind,
            "bind_live_modules",
            bind_start,
            crate::attach::monotonic_ns(),
        );
        for view in authority.denied(&ridden, retired) {
            pinned.drop_view_claims(view);
        }
        // Every row-loss arm ran (normalize before this rebuild, the
        // rejection filter and strict binding above): reclaim
        // carrier-only pins against the final surviving rows now,
        // while the assembly still knows which rows survived. Later
        // stages only read pins and rows, never drop rows.
        self.prune_retired_carrier_pins(&mut pinned, &pre_carriers, &modules);
        let merge_mid_start = crate::attach::monotonic_ns();
        self.note_object_skips(binding_skips);
        self.stage_timings.span(
            crate::timing::StageKind::Merge,
            "live_merge_mid",
            merge_mid_start,
            crate::attach::monotonic_ns(),
        );
        let plan_start = crate::attach::monotonic_ns();
        let broad_admit = self.broad_admit;
        let counter_hint = self.counter_hint;
        // The live twin of the initial-build pre-arm join: a target mapping
        // its provider after startup files a maps-keyed scan pin beside the
        // fd-keyed pre-arm pin on pre-6.8 overlayfs. Re-file the split alias
        // onto its scan pin before resolving pieces, or the rebuilt
        // candidate bails on the same exact provider twice.
        if let Some(prearm) = self.prearm_input.as_ref() {
            for input in &prearm.inputs {
                pinned.refile_split_prearm_alias(&input.path);
            }
        }
        let prearm_pieces = resolve_prearm_pieces(self.prearm_input.as_ref(), &pinned);
        let mut rebuilt = self.plan.rebuild_from_sources_broad_with_prearm(
            &modules,
            &self.manifests,
            &prearm_pieces,
            &pinned,
            broad_admit,
            counter_hint,
        );
        // Live rebuilds keep pre-armed modules (and only create watches for
        // newly appeared ones — live interval state is never reset).
        let declared = plan::operator_target_keys(&self.manifests, &prearm_pieces, &pinned);
        self.prearm
            .create_watches(&rebuilt.modules, &declared, &pinned);
        let binding_losses = self.capture_facts.bind_plan_module_ids(
            &mut rebuilt,
            &modules,
            &self.manifests,
            &pinned,
        )?;
        for loss in &binding_losses {
            let skip = slot_binding_loss_skip(loss);
            self.mark_partial(&skip.subject, &skip.reason);
        }
        let manifest_inventory_slots = rebuilt
            .slots
            .iter()
            .map(|slot| {
                (
                    plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    },
                    slot.clone(),
                )
            })
            .collect();
        let (manifest_selection_admissions, selection_refusals) = lower_manifest_selection_tables(
            &mut rebuilt,
            &self.plan,
            &self.manifests,
            &self.manifest_ordinals,
            &pinned,
        );
        for reason in selection_refusals {
            self.mark_partial("offline interface selection", &reason);
        }
        self.stage_timings.span(
            crate::timing::StageKind::Plan,
            "rebuild_live_plan",
            plan_start,
            crate::attach::monotonic_ns(),
        );
        let mut merge_tail_start = crate::attach::monotonic_ns();
        record_object_skips(
            &mut rebuilt,
            &self.counters.object_skips,
            &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
        );
        let module_objects: BTreeSet<_> =
            rebuilt.modules.iter().map(|module| module.object).collect();
        let mut corroboration = self.counters.corroboration.clone();
        let mut invalidated_modules = BTreeSet::new();
        corroboration.retain(|(objects, _)| {
            let keep = !objects.is_empty()
                && objects.iter().all(|object| {
                    module_objects.contains(object) && pinned.summary(*object).is_some()
                });
            if !keep {
                invalidated_modules.extend(
                    self.plan
                        .modules
                        .iter()
                        .filter(|module| objects.contains(&module.object))
                        .map(|module| module.id),
                );
            }
            keep
        });
        let mut manifest_fallbacks = self.counters.manifest_fallbacks.clone();
        let mut invalidated_fallbacks = BTreeSet::new();
        manifest_fallbacks.retain(|fallback| {
            let keep = pinned.summary(fallback.replacement).is_some()
                && fallback_proof_in_plan(&fallback.proof, &rebuilt);
            if !keep {
                invalidated_fallbacks.insert((fallback.manifest, fallback.object));
            }
            keep
        });
        if !invalidated_modules.is_empty() || !invalidated_fallbacks.is_empty() {
            self.capture_facts
                .invalidate_discovery_proofs(invalidated_modules, invalidated_fallbacks);
            // Proof invalidation rewrites merge-input history mid-build.
            self.note_facts_mutated();
            // The projection below records its own span: close the merge
            // tail before it and reopen after, so stages never overlap.
            self.stage_timings.span(
                crate::timing::StageKind::Merge,
                "live_merge_tail",
                merge_tail_start,
                crate::attach::monotonic_ns(),
            );
            if self.capture_facts.staged.is_none() {
                self.project_capture_facts();
            }
            merge_tail_start = crate::attach::monotonic_ns();
            self.mark_partial(
                "live discovery evidence",
                "a late identity collision invalidated prior exact fallback or corroboration evidence",
            );
        }
        let mut selection_claims = self.selection_claims.clone();
        let active_keys: BTreeSet<_> = self
            .plan
            .slots
            .iter()
            .filter(|slot| self.plan.is_active(slot.index))
            .map(|slot| plan::AttachKey {
                object: slot.object,
                file_offset: slot.file_offset,
            })
            .collect();
        selection_claims.retain(|key, claim| {
            let Some(binding) = self.selection_bindings.get(&key.binding_id) else {
                return false;
            };
            // A declined view is retained but known-stale: its claims
            // survive like a live view's, or the rebuild below retires
            // their sole-owned endpoints with no accepted removal.
            let live_view = self.views.iter().any(|view| {
                view.id() == key.view && (declined.contains(&key.view) || view.still_the_same())
            });
            let binding_live = binding.attached
                && !binding.retired
                && binding.context.get() == key.context
                && binding.view == key.view
                && binding.object == key.hook_owner
                && self.export_context_owns_view(binding.context, key.view)
                && pinned
                    .owned_timing_key(binding.object)
                    .is_some_and(|provider| provider == key.provider)
                && pinned.summary(claim.target.object).is_some()
                && claim.target.object == key.selected_object
                && claim.target.file_offset == key.file_offset;
            let pending =
                pending_selection.is_some_and(|pending| selection_table_key(key) == *pending);
            live_view && binding_live && (pending || active_keys.contains(&claim.target))
        });
        for key in prune_selection_table_conflicts(&mut selection_claims) {
            self.refuse_selection_authority_for(
                &key,
                "conflicting selection claims shared one semantic table key",
            );
        }
        let mut selection_tables = self.selection_tables.clone();
        selection_tables.retain(|key, _| {
            self.views.iter().any(|view| {
                view.id() == key.view && (declined.contains(&key.view) || view.still_the_same())
            }) && modules.iter().any(|module| {
                module.scanned.view == key.view
                    && pinned
                        .owned_timing_key(module.object)
                        .is_some_and(|provider| provider == key.provider)
            })
        });
        let active_selection_tables = selection_tables_from_claims(&selection_claims);
        for (key, table) in active_selection_tables {
            if selection_tables.get(&key).is_some_and(|known| {
                known.object != table.object
                    || known.file_offset != table.file_offset
                    || !same_selection_target_set(&known.targets, &table.targets)
            }) {
                self.refuse_selection_authority_for(
                    &key,
                    "a live selection claim conflicted with its provider-generation table latch",
                );
                selection_claims.retain(|claim, _| selection_table_key(claim) != key);
                continue;
            }
            selection_tables
                .entry(key.clone())
                .or_insert_with(|| table.clone());
            let Some(module_id) = modules
                .iter()
                .find(|module| {
                    module.scanned.view == key.view
                        && pinned
                            .owned_timing_key(module.object)
                            .is_some_and(|provider| provider == key.provider)
                })
                .and_then(|selected| {
                    rebuilt
                        .modules
                        .iter()
                        .find(|module| module.object == selected.object)
                })
                .map(|module| module.id)
            else {
                self.record_selection_loss("a live selection claim lost its provider module");
                selection_claims.retain(|claim, _| selection_table_key(claim) != key);
                continue;
            };
            if let Err(reason) =
                rebuilt.add_selection_table(&self.plan, module_id, table.targets.clone())
            {
                self.mark_partial("live interface selection", &reason);
                self.refuse_selection_authority_for(
                    &key,
                    "a live selection table could not be admitted",
                );
                selection_claims.retain(|claim, _| selection_table_key(claim) != key);
            }
        }
        let mut candidate_plan = self.plan.clone();
        let delta = candidate_plan
            .extend_exact_with_stable_module_ids(rebuilt)
            .map_err(anyhow::Error::msg)?;
        // Strict whole-candidate identity here, not the narrowed
        // mutation-input check: every rebuild source is pin-gated
        // (strict bind; manifest lowering skips without a pin;
        // prearm pieces resolve through pins), extend takes its
        // modules verbatim from the rebuild, and pins are only read
        // between the rebuild above and this guard — so a pinless
        // committed row can only ever arrive already dropped, and the
        // two predicates coincide on every reachable state. The
        // narrowing lives at preflight, where post-build staleness
        // genuinely diverges. The omission filing below is this
        // site's degradation.
        if !candidate_identity_is_complete(&candidate_plan, &modules, &pinned) {
            bail!("live candidate mutation inputs lack exact pinned identity");
        }
        // Committed-plan rows the rebuild omitted while pinless degrade
        // here (the merge never sees them): one exact omission gap per
        // module into history losses, plus one per orphan pinless slot
        // of a kept module. Keyed insertion deduplicates across
        // batches; healthy dropped rows stay silent (normal
        // retention, nothing lost), as do rows owned only by
        // proven-exited views (an exited view makes no calls, so its
        // dropped rows are retirement, not unattributed use).
        let exited_views: BTreeSet<ProcessViewId> = self
            .views
            .iter()
            .filter(|view| self.original_exited(view.id()))
            .map(|view| view.id())
            .collect();
        let mut omission_gaps = Vec::new();
        for module in &self.plan.modules {
            if candidate_plan
                .modules
                .iter()
                .any(|kept| kept.object == module.object)
            {
                continue;
            }
            if pinned.summary(module.object).is_some() {
                continue;
            }
            if !omitted_key_has_live_owner(&self.views, &pinned, &exited_views, &module.key) {
                continue;
            }
            let skip = Skipped {
                subject: PLANNED_OBJECT_WITHOUT_PIN_SUBJECT.into(),
                reason: format!(
                    "planned object '{}' lost its comparable pin before evidence rendered; its calls are unattributed",
                    crate::render::escape_controls(&module.path),
                ),
            };
            let provenance = PinGapProvenance {
                module_id: module.id,
                object: module.object,
                key: Some(module.key),
                slot_index: None,
                path: module.path.clone(),
            };
            // The candidate is pinless for this row (checked above); the
            // committed pin it replaces is the baseline, when the
            // committed generation still holds one.
            let baseline = self.pinned.owned_timing_key(module.object);
            self.capture_facts.file_pin_omission_gap(
                &self.plan,
                provenance,
                skip,
                &mut omission_gaps,
                baseline,
            );
        }
        self.file_live_slot_omissions(&candidate_plan, &pinned, &exited_views, &mut omission_gaps);
        for gap in omission_gaps {
            self.capture_facts
                .history
                .losses
                .entry((gap.subject.clone(), gap.reason.clone()))
                .or_insert(gap);
        }
        // No rejoin sweep here: `pinned` is the candidate store, not
        // committed state, and this candidate may yet be refused
        // (stop/defer gate, stale generation, preflight) or dropped
        // (trial/isolation). Positive proof is recorded only at the
        // commit point (`finalize_candidate`), once canonical
        // pins/plan/links hold the rejoin; a refused candidate leaves
        // every loss in place. Filing above stays fail-closed by design.
        record_object_skips(
            &mut candidate_plan,
            &self.counters.object_skips,
            &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
        );
        // Reserved owners are not process generations: they must never
        // enter generation-currency checks (admission staleness, attach
        // pre/post-checks), or every candidate carrying their rows
        // aborts as stale. The cached builder filters through the same
        // predicate.
        let views = modules
            .iter()
            .map(|module| module.scanned.view)
            .filter(|view| Self::is_process_generation_view(*view))
            .collect();
        self.stage_timings.span(
            crate::timing::StageKind::Merge,
            "live_merge_tail",
            merge_tail_start,
            crate::attach::monotonic_ns(),
        );
        Ok(LiveCandidate {
            pinned,
            modules,
            plan: candidate_plan,
            delta,
            views,
            corroboration,
            manifest_fallbacks,
            selection_claims,
            selection_tables,
            selection_admission: None,
            manifest_selection_admissions,
            manifest_inventory_slots,
            loader_plan_proof: None,
            exec_preservations: Vec::new(),
            exec_completions: Vec::new(),
            built_by_full_rebuild: true,
            modules_unchanged: false,
        })
    }

    pub(super) fn conservative_candidate(
        &mut self,
        retirements: &BTreeSet<ProcessViewId>,
        keys: &BTreeSet<ObjectKey>,
    ) -> Result<LiveCandidate> {
        let assemble_start = crate::attach::monotonic_ns();
        // Generational carry, same shape as the inventory assembly but
        // owned-run only: conservative retirements are authoritative
        // departures, so retired views' modules and pins for still-attached
        // objects survive the replay only when the capture owns its run
        // tree. An owned run's member turnover is expected by design
        // (short-lived descendants dlopen between frame passes), and
        // newcomer marks race the spawn they would gate on; every other
        // scope retires natively as before (async handoff, midfinal
        // release, U-07 publication intact). Between waves the old
        // generation exits before the successor is admitted, so dropping
        // on retirement alone rebuilds a provider-less plan with no
        // removal decision and no gap.
        let carry_objects: BTreeSet<PinnedObjectId> = if self.owned_run_pid.is_some() {
            self.plan
                .slots
                .iter()
                .filter(|slot| self.plan.is_active(slot.index))
                .map(|slot| slot.object)
                .collect()
        } else {
            BTreeSet::new()
        };
        let mut pinned = self.pinned.clone();
        for view in retirements {
            self.retire_view_or_keep_with_gap(&mut pinned, *view, &carry_objects);
        }
        let skipped = pinned.reapply_rejected_keys(keys);
        let mut raw_modules: Vec<ScannedModule> = self
            .modules
            .iter()
            .filter(|module| {
                !retirements.contains(&module.scanned.view)
                    || carry_objects.contains(&module.object)
            })
            .map(|module| module.scanned.clone())
            .collect();
        // Reserved-owner carry, same shape as the inventory assembly:
        // retired views' surviving rows are re-owned by the carrier and
        // merged by file, so the numeric IDs recycle at once; riding
        // carriers drop when redundant or proven unmapped.
        let live_past_replay: BTreeSet<ProcessViewId> = self
            .views
            .iter()
            .map(ProcessView::id)
            .filter(|id| !retirements.contains(id))
            .collect();
        let absence_proven = self.carried_absence_proven();
        let pre_carriers: BTreeSet<PinnedObjectId> = raw_modules
            .iter()
            .filter(|module| module.view == Self::CARRIED_VIEW_ID)
            .filter_map(|module| pinned.id_for_scanned(module, module.key, &module.path))
            .collect();
        let overflow = normalize_carried_modules(
            &mut raw_modules,
            &pinned,
            retirements,
            &live_past_replay,
            absence_proven,
        );
        self.absorb_merge_overflow(overflow);
        self.stage_timings.span(
            crate::timing::StageKind::Merge,
            "conservative_assemble",
            assemble_start,
            crate::attach::monotonic_ns(),
        );
        // Carried views are exited: their modules ride for the still-attached
        // objects, but the views themselves must not enter currency, stale or
        // admission checks (like the inventory carry's declined-views
        // precedent). Claim authority comes from the choke (spec §3): this
        // replay retires `retirements`, and every other non-live ridden
        // view — newly retired or previously carried — is denied whether
        // or not a live co-owner claims its pins. Currency keeps the
        // original newly-retired filter below.
        let carried: BTreeSet<ProcessViewId> = self
            .modules
            .iter()
            .filter(|module| {
                retirements.contains(&module.scanned.view) && carry_objects.contains(&module.object)
            })
            .map(|module| module.scanned.view)
            .collect();
        // The pre-normalize carrier set rides into the rebuild so
        // the post-bind prune retires normalize losses together
        // with rejection and binding losses, through one path.
        let mut candidate = self.live_candidate_with_events(
            pinned,
            raw_modules,
            skipped,
            &BTreeSet::new(),
            &BTreeSet::new(),
            retirements,
            Some(&pre_carriers),
        )?;
        candidate.views.retain(|view| !carried.contains(view));
        Ok(candidate)
    }

    /// Everything a candidate can fail at, proven before its first link
    /// mutation. Post-mutation cleanup only ever drops sources, so a candidate
    /// that passes here still publishes after a conservative retirement.
    pub(super) fn preflight_candidate_publication(&self, candidate: &LiveCandidate) -> Result<()> {
        if !candidate_mutation_inputs_are_complete(
            &candidate.modules,
            &candidate.delta,
            &candidate.pinned,
        ) {
            bail!("live candidate mutation inputs lost exact pinned identity before link mutation");
        }
        // A dedicated preflight walk over the merge's fallible surface
        // (E25): proves exactly what `merge_current` would fail on without
        // cloning or walking the history. `merge_current` re-runs the same
        // checks first and keeps its own, so proof and merge agree.
        self.capture_facts.resolve_merge_inputs(
            &candidate.plan,
            &candidate.pinned,
            &candidate.modules,
            &self.manifests,
            &self.manifest_ordinals,
        )
    }

    pub(super) fn latch_candidate_ambiguity(&mut self, candidate: &plan::AttachPlan) -> bool {
        if !self.plan.latch_ambiguity_from(candidate) {
            return false;
        }
        self.note_facts_mutated();
        // The latch mutates plan state outside commits; the committed plan
        // is no longer rebuild output, so stability must not survive it.
        self.plan_rebuild_stable = false;
        self.discovery.module_ambiguous = self.plan.module_ambiguous as u64;
        true
    }

    /// Whether every object this view owns still has the pin it was pinned
    /// under: per-view physical-identity revalidation for retaining modules
    /// across an incomplete scan. Budget-free (fstat over already-open
    /// files) and side-effect-free, unlike the sticky capture-wide check.
    /// Manifest objects stay in the subset — a changed manifest fails
    /// closed into replacement.
    pub(super) fn view_pins_unchanged(&self, view: ProcessViewId) -> bool {
        let mut subset = self.pinned.clone();
        for other in self
            .views
            .iter()
            .map(ProcessView::id)
            .filter(|id| *id != view)
        {
            subset = subset.without_view(other);
        }
        subset.check_unchanged().unwrap_or(false)
    }

    /// Whether this view is the owned run child's current view: the one
    /// named generation keeps PID-scope fidelity (loader arming, sync
    /// exec-refresh detach) even under the run-tree cgroup scope, so the
    /// pause and the static links follow its exec chain as they did when
    /// runs were exact-PID captures.
    pub(super) fn owned_run_view(&self, view_id: ProcessViewId) -> bool {
        self.owned_run_pid.is_some_and(|owned| {
            self.views
                .iter()
                .any(|view| view.id() == view_id && view.pid() == owned)
        })
    }

    /// Whether a view owns a provider module or pin claim: the
    /// exploration predicate's positive half, shared by the arming
    /// gate below and the owned-child priority deferral in the tick
    /// arm loop.
    pub(super) fn view_owns_provider(&self, view_id: ProcessViewId) -> bool {
        self.modules
            .iter()
            .any(|module| module.scanned.view == view_id)
            || self.pinned.view_claims(view_id).is_some_and(|claims| {
                !(claims.tables.is_empty() && claims.targets.is_empty() && claims.pins.is_empty())
            })
    }

    /// Whether the memory scan found a file-backed function table in one
    /// of `view`'s getter manifest program objects: calls through a table
    /// the process fetched before the capture then reach the scanned
    /// table's hooks, so an unreturned getter loses nothing.
    pub(super) fn view_scan_holds_getter_table(&self, view: ProcessViewId) -> bool {
        let mut objects = BTreeSet::new();
        for manifest in &self.manifests {
            for getter in &manifest.getters {
                let Resolution::Resolved { object, .. } = &getter.resolution else {
                    continue;
                };
                if let Some(id) = capture_manifest_object_key(manifest, *object)
                    .and_then(|(key, path)| self.pinned.id_for_manifest(key, path))
                {
                    objects.insert(id);
                }
            }
        }
        self.modules.iter().any(|module| {
            module.scanned.view == view
                && objects.contains(&module.object)
                && module.scanned.tables.iter().any(|table| !table.live_return)
        })
    }

    #[track_caller]
    pub(super) fn queue_stale_views(
        &mut self,
        stale: &BTreeSet<ProcessViewId>,
        pending_views: &mut PendingViewRetirements,
    ) {
        self.queue_stale_views_within(
            stale,
            pending_views,
            &mut crate::process::leader_exit::LeaderExitReadBudget::for_final_exit_proof(),
        );
    }

    /// [`Self::queue_stale_views`] with one final-exit read budget shared by
    /// the whole batch: a spent budget answers "not ending" and the loss
    /// stays counted.
    #[track_caller]
    pub(super) fn queue_stale_views_within(
        &mut self,
        stale: &BTreeSet<ProcessViewId>,
        pending_views: &mut PendingViewRetirements,
        work: &mut crate::process::leader_exit::LeaderExitReadBudget,
    ) {
        for view in stale {
            self.queue_retirement_within(
                *view,
                RetirementCause::GenerationLost,
                pending_views,
                work,
            );
        }
    }

    /// Applies the queued conservative retirements and rejections. That
    /// candidate only removes, so it runs with its own additions closed: a
    /// property of the candidate, not of the tick. A replay that commits
    /// cleanly leaves the caller's additions as they were. Closing the tick
    /// for it stranded every newcomer the same tick admitted, published
    /// without links, whenever an ordinary process ended (U-07). A replay
    /// that does not commit cleanly still closes the tick: one that cannot be
    /// rebuilt or applied, one that is refused or retired, and one whose
    /// failed detach leaves ownership uncertain. Either way its batch never
    /// confirms pause completeness: the caller fails the closure.
    /// Marks listing pids no view admits yet, so the conservative
    /// carry gate sees successors spawned since the last admission
    /// window (getter-debt passes replay before the window marks).
    /// Cgroup scope only (matching the gate), with the admission
    /// window's own newcomer filter: admitted pids, held-back pids, and
    /// pids with no possible arrival (zombies of tracked generations,
    /// unreadable tracked pids) are never re-marked. One listing read per
    /// replay; listing failures simply mark nothing (the gate then reads
    /// last tick's marks). The walk's completeness is stashed beside the
    /// marks for the replay's own retirement proof: a partial walk keeps
    /// every carrier, and its skips file here as the named gap (the
    /// replay builds no tick `skipped` vec to carry them).
    pub(super) fn freshen_newcomer_marks(&mut self) {
        if self.module_only_active() {
            // Module-only never walks the scope for newcomer marks.
            return;
        }
        if !matches!(self.scope, Scope::Cgroup { .. }) {
            return;
        }
        let admitted: BTreeSet<u32> = self.views.iter().map(ProcessView::pid).collect();
        let (pids, skipped) = scope_pids(&self.scope);
        self.last_scope_walk_complete = skipped.is_empty();
        for skip in &skipped {
            self.mark_partial(&skip.subject, &skip.reason);
        }
        let now = crate::attach::monotonic_ns();
        for pid in pids {
            if admitted.contains(&pid) {
                continue;
            }
            if self.held_back_waiting(pid) {
                continue;
            }
            if !newcomer_arrival_possible(&self.proc_root, pid, &self.admitted_cgroup_pid_counts) {
                continue;
            }
            self.mark_newcomer_arrival(pid, now);
        }
    }

    /// Restore a handles-deferred record plus the unprocessed rest at
    /// the head of the pending FIFO in their original order, with its
    /// one counted wait gap. The restore moves, never duplicates: the
    /// next record pass dispatches the record first.
    pub(super) fn restore_handles_deferred(
        &mut self,
        queued: QueuedDiscoveryRecord,
        rest: Vec<QueuedDiscoveryRecord>,
    ) {
        let mut front = vec![queued];
        front.extend(rest);
        self.prepend_pending_records(front);
        self.file_handles_wait_gap();
    }

    /// Builds the candidate for a tick that changed nothing: no removals,
    /// rescans, admissions or declined views. The caller holds only while
    /// committed state is rebuild-stable — the last commit installed a built
    /// candidate, so rebinding the retained modules reproduces it — and the
    /// candidate carries that committed plan, modules, pins and evidence
    /// with an empty delta. The merge's real side effects run exactly as the
    /// full path runs them: skip recording, overlay invalidation, stable
    /// module-id allocation, pre-arm watches, manifest lowering and skip
    /// publication into the plan. Selection, corroboration and fallback
    /// evidence is already committed, so there is nothing to re-derive. The
    /// loader plan cache is cleared exactly as the full path clears it;
    /// the commit reseeds it when a proved transaction warrants it.
    pub(super) fn inventory_candidate_unchanged(
        &mut self,
        candidate_pins: PinnedObjects,
        skipped: Vec<Skipped>,
    ) -> Result<LiveCandidate> {
        self.pending_rejected_keys
            .extend(candidate_pins.newly_rejected_keys(&self.pinned));
        if self.pinned.has_overlay_uncertainty() || candidate_pins.has_overlay_uncertainty() {
            self.invalidate_causal_timing();
        }
        self.loader_plan_cache = None;
        self.note_object_skips(skipped);
        let prearm_pieces = resolve_prearm_pieces(self.prearm_input.as_ref(), &candidate_pins);
        let declared = plan::operator_target_keys(&self.manifests, &prearm_pieces, &candidate_pins);
        self.prearm
            .create_watches(&self.plan.modules, &declared, &candidate_pins);
        let mut lowered = self.plan.clone();
        let (manifest_selection_admissions, selection_refusals) = lower_manifest_selection_tables(
            &mut lowered,
            &self.plan,
            &self.manifests,
            &self.manifest_ordinals,
            &candidate_pins,
        );
        for reason in selection_refusals {
            self.mark_partial("offline interface selection", &reason);
        }
        let mut plan = self.plan.clone();
        let binding_losses = self.capture_facts.bind_plan_module_ids(
            &mut plan,
            &self.modules,
            &self.manifests,
            &candidate_pins,
        )?;
        for loss in &binding_losses {
            let skip = slot_binding_loss_skip(loss);
            self.mark_partial(&skip.subject, &skip.reason);
        }
        record_object_skips(
            &mut plan,
            &self.counters.object_skips,
            &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
        );
        let manifest_inventory_slots = plan
            .slots
            .iter()
            .map(|slot| {
                (
                    plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    },
                    slot.clone(),
                )
            })
            .collect();
        // Same process-generation predicate as the full builder: the
        // reserved owners name no generation and must never enter
        // currency, or preflight reports a stable reserved row as a
        // lost process generation and refuses checked-clean admissions.
        let views = self
            .modules
            .iter()
            .map(|module| module.scanned.view)
            .filter(|view| Self::is_process_generation_view(*view))
            .collect();
        Ok(LiveCandidate {
            pinned: candidate_pins,
            modules: self.modules.clone(),
            plan,
            delta: plan::AttachDelta {
                new: Vec::new(),
                replace: Vec::new(),
                retire: Vec::new(),
            },
            views,
            corroboration: self.counters.corroboration.clone(),
            manifest_fallbacks: self.counters.manifest_fallbacks.clone(),
            selection_claims: self.selection_claims.clone(),
            selection_tables: self.selection_tables.clone(),
            selection_admission: None,
            manifest_selection_admissions,
            manifest_inventory_slots,
            loader_plan_proof: None,
            exec_preservations: Vec::new(),
            exec_completions: Vec::new(),
            // The gate holds only while committed state is rebuild output,
            // so committing this candidate preserves stability.
            built_by_full_rebuild: true,
            // Rows are cloned unchanged: the commit skips the named/held
            // rebuild (see the field doc).
            modules_unchanged: true,
        })
    }

    /// Retired IDs the free list cannot hand out: a numeric ID whose
    /// previous generation still has a committed row stays held. Carried
    /// rows no longer name numeric IDs (they ride under the reserved
    /// carrier), so this is normally zero; the scheduler still deducts
    /// it so any residual holder cannot blind admission. Maintained at
    /// the commit/release boundary; reads O(1) here.
    pub(super) fn held_view_id_count(&self) -> usize {
        self.held_view_ids.len()
    }

    pub(super) fn inventory_candidate(
        &mut self,
        removed: &BTreeSet<ProcessViewId>,
        refreshed: &[(ProcessViewId, Vec<ScannedModule>, PinnedObjects)],
        new_views: &[(ProcessView, Vec<ScannedModule>, PinnedObjects)],
        mut skipped: Vec<Skipped>,
        declined: &BTreeSet<ProcessViewId>,
    ) -> Result<LiveCandidate> {
        #[cfg(test)]
        {
            self.inventory_candidate_calls_for_test += 1;
            if self.fail_inventory_candidate_call_for_test
                == Some(self.inventory_candidate_calls_for_test)
            {
                bail!("test-forced candidate failure");
            }
            if let Some(poison) = self.fail_candidate_with_pid_for_test {
                let poisoned = refreshed.iter().any(|(view, _, _)| {
                    self.views
                        .iter()
                        .find(|candidate| candidate.id() == *view)
                        .is_some_and(|candidate| candidate.pid() == poison)
                }) || new_views.iter().any(|(view, _, _)| view.pid() == poison);
                if poisoned {
                    bail!("test-forced poisoned candidate failure");
                }
            }
        }
        #[cfg(not(test))]
        let fast_path_disabled = self.force_full_candidate;
        #[cfg(test)]
        let fast_path_disabled = self.force_full_candidate || self.empty_tick_fast_path_disabled();
        if removed.is_empty()
            && refreshed.is_empty()
            && new_views.is_empty()
            && declined.is_empty()
            && self.plan_rebuild_stable
            && !fast_path_disabled
            && !self.carried_rows_would_drop()
        {
            let mut candidate_pins = self.pinned.clone();
            let (folds, lost) = canonicalize_scanned_overlays(&mut candidate_pins);
            if folds == 0 && lost.is_empty() {
                return self.inventory_candidate_unchanged(candidate_pins, skipped);
            }
            // A fold would change the pins: fall through to the full path,
            // which canonicalizes identically.
        }
        // Empty churn: removals, refreshes and admissions that carry no
        // modules (old or new) cannot change the plan, so the tick reuses
        // the committed candidate instead of running the full O(retained)
        // rebuild (hundreds of ms on system scope that starve the EVENTS
        // drain). Pins still move exactly as the full path moves them
        // (remove/replace/absorb on a clone); only the module merge, bind,
        // plan and projection work is skipped. Declined views still rebuild.
        // Pin skips stay local until the path commits, so a fold fallthrough
        // never absorbs twice. Pin-side identity consequences (rejections,
        // claim scrubs) defer at most one tick: any real pin move fails
        // pins_match_for_stability, so committing this candidate clears
        // plan_rebuild_stable and the next tick takes the full path from
        // the committed moved pins.
        //
        // Generational carry: pins for still-attached objects survive view
        // churn on both paths below. In scopes with churn and admission gaps
        // (run/cgroup/system), unscanned successors may still map the file,
        // so dropping on view exit alone retires live attachments with no
        // removal decision and no gap. Pid scope keeps plain removal so an
        // exited target retires (U-14).
        //
        // Proof-proportionate: removed views simply vanished (exit
        // unproven), so their pins carry freely; refreshed views were
        // rescanned live. Pins without modules are inert (bind needs raw
        // modules), so refreshed pins carry in cgroup scope (a closed
        // membership: turnover, not ambient churn) or while unadmitted
        // newcomers wait anywhere. Rescanned-empty modules ride only in
        // owned runs (member turnover is expected by design there, and
        // newcomer marks race the spawn they would gate on); everywhere
        // else the rescan authoritatively dropped them. The loader
        // ownership gate reads claims (dropped either way) and closes as
        // before.
        let carry_objects: BTreeSet<PinnedObjectId> = if self.admits_generations() {
            self.plan
                .slots
                .iter()
                .filter(|slot| self.plan.is_active(slot.index))
                .map(|slot| slot.object)
                .collect()
        } else {
            BTreeSet::new()
        };
        let preserve_refreshed: Vec<PinnedObjectId> =
            if matches!(self.scope, Scope::Cgroup { .. }) || !self.newcomer_first_seen.is_empty() {
                carry_objects.iter().copied().collect()
            } else {
                Vec::new()
            };
        let preserve_modules_refreshed = self.owned_run_pid.is_some();
        if declined.is_empty()
            && self.plan_rebuild_stable
            && !fast_path_disabled
            && removed.iter().all(|view| {
                !self
                    .modules
                    .iter()
                    .any(|module| module.scanned.view == *view)
            })
            && refreshed.iter().all(|(view, modules, _)| {
                modules.is_empty()
                    && !self
                        .modules
                        .iter()
                        .any(|module| module.scanned.view == *view)
            })
            && new_views.iter().all(|(_, modules, _)| modules.is_empty())
            && !self.carried_rows_would_drop()
        {
            let mut candidate_pins = self.pinned.clone();
            for view in removed {
                self.retire_view_or_keep_with_gap(&mut candidate_pins, *view, &carry_objects);
            }
            let mut pin_skipped = Vec::new();
            for (view, _, pins) in refreshed {
                pin_skipped.extend(candidate_pins.replace_view_pins_without_claims(
                    *view,
                    pins.clone(),
                    &preserve_refreshed,
                ));
            }
            for (_, _, pins) in new_views {
                pin_skipped.extend(candidate_pins.absorb(pins.clone()));
            }
            let (folds, lost) = canonicalize_scanned_overlays(&mut candidate_pins);
            if folds == 0 && lost.is_empty() {
                skipped.extend(pin_skipped);
                // The fast path skips the rebuild, so a candidate that
                // moved pins or dropped claims must not re-establish
                // rebuild stability; a pin- and ownership-identical
                // candidate changes nothing and the tick stays stable
                // tick-for-tick with a full rebuild.
                let pins_moved = !Self::pins_match_for_stability(&candidate_pins, &self.pinned)
                    || !candidate_pins.ownership_matches(&self.pinned);
                let mut candidate = self.inventory_candidate_unchanged(candidate_pins, skipped)?;
                candidate.built_by_full_rebuild = !pins_moved;
                candidate
                    .views
                    .extend(new_views.iter().map(|(view, _, _)| view.id()));
                return Ok(candidate);
            }
            // A fold would change the pins: fall through to the full path.
        }
        #[cfg(test)]
        if self.fail_full_candidate_rebuild_for_test {
            bail!("test-forced full rebuild failure");
        }
        let assemble_start = crate::attach::monotonic_ns();
        let refreshed_ids: BTreeSet<_> = refreshed.iter().map(|(view, _, _)| *view).collect();
        // `carry_objects` is hoisted above the fast path: both paths carry
        // pins for still-attached objects; the full path additionally carries
        // removed views' modules below.
        let mut candidate_pins = self.pinned.clone();
        for view in removed {
            self.retire_view_or_keep_with_gap(&mut candidate_pins, *view, &carry_objects);
        }
        let mut raw_modules: Vec<_> = self
            .modules
            .iter()
            .filter(|module| {
                !removed.contains(&module.scanned.view)
                    && !refreshed_ids.contains(&module.scanned.view)
                    || (removed.contains(&module.scanned.view)
                        && carry_objects.contains(&module.object))
                    // A rescanned-empty view's modules ride only in owned
                    // runs (see `preserve_modules_refreshed` above):
                    // elsewhere the rescan authoritatively dropped them.
                    || (preserve_modules_refreshed
                        && refreshed_ids.contains(&module.scanned.view)
                        && carry_objects.contains(&module.object))
            })
            .map(|module| module.scanned.clone())
            .collect();
        for (view, modules, pins) in refreshed {
            skipped.extend(candidate_pins.replace_view_pins_without_claims(
                *view,
                pins.clone(),
                &preserve_refreshed,
            ));
            for module in modules {
                self.merge_tables_marked(&mut raw_modules, module.clone());
            }
        }
        for (_, modules, pins) in new_views {
            skipped.extend(candidate_pins.absorb(pins.clone()));
            for module in modules {
                self.merge_tables_marked(&mut raw_modules, module.clone());
            }
        }
        // Reserved-owner carry: removed views' surviving rows are re-owned
        // by the carrier and merged by file, so the numeric IDs recycle at
        // once; riding carriers drop when redundant or proven unmapped.
        let live_past_tick: BTreeSet<ProcessViewId> = self
            .views
            .iter()
            .map(ProcessView::id)
            .filter(|id| !removed.contains(id))
            .chain(new_views.iter().map(|(view, _, _)| view.id()))
            .collect();
        let absence_proven = self.carried_absence_proven();
        let pre_carriers: BTreeSet<PinnedObjectId> = raw_modules
            .iter()
            .filter(|module| module.view == Self::CARRIED_VIEW_ID)
            .filter_map(|module| candidate_pins.id_for_scanned(module, module.key, &module.path))
            .collect();
        let overflow = normalize_carried_modules(
            &mut raw_modules,
            &candidate_pins,
            removed,
            &live_past_tick,
            absence_proven,
        );
        self.absorb_merge_overflow(overflow);
        self.stage_timings.span(
            crate::timing::StageKind::Merge,
            "inventory_assemble",
            assemble_start,
            crate::attach::monotonic_ns(),
        );
        // Carried views are exited: their modules ride for the still-attached
        // objects, but the views themselves must not enter currency, stale or
        // admission checks (like declined views below, which are retained but
        // never required). Claim authority comes from the choke (spec §3):
        // this tick retires `removed` and admits `new_views`, and every
        // other non-live ridden view — newly retired or previously
        // carried — is denied whether or not a live co-owner claims its
        // pins. Currency keeps the original newly-retired filter below.
        let carried: BTreeSet<ProcessViewId> = self
            .modules
            .iter()
            .filter(|module| {
                removed.contains(&module.scanned.view) && carry_objects.contains(&module.object)
            })
            .map(|module| module.scanned.view)
            .collect();
        let admitted: BTreeSet<ProcessViewId> =
            new_views.iter().map(|(view, _, _)| view.id()).collect();
        // The pre-normalize carrier set rides into the rebuild so
        // the post-bind prune retires normalize losses together
        // with rejection and binding losses, through one path.
        let mut candidate = self.live_candidate_with_events(
            candidate_pins,
            raw_modules,
            skipped,
            declined,
            &admitted,
            removed,
            Some(&pre_carriers),
        )?;
        #[cfg(test)]
        if let Some(poison) = self.fail_candidate_with_pid_after_bind_for_test
            && new_views.iter().any(|(view, _, _)| view.pid() == poison)
        {
            bail!("test-forced post-bind candidate failure");
        }
        candidate.views.retain(|view| !carried.contains(view));
        candidate
            .views
            .extend(new_views.iter().map(|(view, _, _)| view.id()));
        Ok(candidate)
    }

    pub(super) fn inventory_candidate_admission(
        &self,
        session: &dyn EngineSession,
        candidate: &LiveCandidate,
        removed: &BTreeSet<ProcessViewId>,
        new_views: &[(ProcessView, Vec<ScannedModule>, PinnedObjects)],
        declined: &BTreeSet<ProcessViewId>,
    ) -> CandidateAdmission {
        let targets: Vec<_> = candidate
            .delta
            .new
            .iter()
            .chain(&candidate.delta.replace)
            .cloned()
            .collect();
        // Declined views are retained but known-stale: the preflight must
        // not judge them as newly stale generations, or every deferral
        // tick would trip the stale preflight below for certain. The
        // candidate still carries their pins; only the currency check
        // skips them.
        let mut required_views = candidate.views.clone();
        required_views.retain(|view| !declined.contains(view));
        required_views.extend(
            self.views
                .iter()
                .filter(|view| !removed.contains(&view.id()) && !declined.contains(&view.id()))
                .map(ProcessView::id),
        );
        required_views.extend(new_views.iter().map(|(view, _, _)| view.id()));
        let extra_views: Vec<_> = new_views.iter().map(|(view, _, _)| view).collect();
        candidate_admission(
            &self.views,
            &extra_views,
            &required_views,
            &self.loader_registry,
            &candidate.pinned,
            &self.pinned,
            session
                .preflight_targets(&targets, &candidate.pinned)
                .is_ok(),
        )
    }

    /// The concurrent library-handle cap for this capture's scans:
    /// the lane table's cap ([`MAX_CONCURRENT_LIBRARY_HANDLES`](crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES),
    /// or the test override when one is set through
    /// [`Engine::set_table_cap_for_test`]) minus the trusted
    /// reservation. Trusted pinning admits into the cap itself.
    pub(super) fn library_handle_cap(&self) -> usize {
        self.handle_table.scan_cap()
    }

    /// Test-only cap override, repointed at the lane table: budget
    /// twins script a small cap so the deferral is drivable without
    /// holding a thousand fds.
    #[cfg(test)]
    pub(crate) fn set_table_cap_for_test(&mut self, cap: usize) {
        self.handle_table.set_cap(cap);
    }

    /// Test-only filing of already-seeded fixture pins: one row per
    /// distinct open file across the recount sets, so a test cap binds
    /// on fds like production. Fixture aliases of one fd converge on
    /// one row.
    #[cfg(test)]
    pub(crate) fn file_fixture_pins_for_test(&mut self) {
        for input in self.scan_inputs.values_mut() {
            input
                .pins
                .adopt_existing_handles_into(&mut self.handle_table);
        }
        for input in &mut self.manifest_inputs {
            input
                .pins
                .adopt_existing_handles_into(&mut self.handle_table);
        }
        if let Some(prearm) = self.prearm_input.as_mut() {
            prearm
                .pins
                .adopt_existing_handles_into(&mut self.handle_table);
        }
        self.pinned
            .adopt_existing_handles_into(&mut self.handle_table);
    }

    /// A handles-deferred pid is attempted again (fix7, owner 21:10):
    /// spend its first-in-round mark and, when both clocks read,
    /// measure the defer-to-retry delay into
    /// `handles_last_retry_delay_ns`. A failed clock read keeps the
    /// previous measurement (no measurement, no overwrite).
    pub(super) fn note_handles_retry(&mut self, pid: u32) {
        if let Some(deferred_at) = self.handles_deferred.remove(&pid)
            && let (Some(deferred), Some(now)) = (deferred_at, crate::attach::monotonic_ns())
        {
            self.handles_last_retry_delay_ns = Some(now.saturating_sub(deferred));
        }
    }

    /// Handles-deferred members of the admission window first (fix7,
    /// owner 21:10), stable otherwise: the scheduler's fairness order
    /// stands within each part, and window MEMBERSHIP still follows the
    /// scheduler's bounds and rotation — this only orders the round's
    /// attempts. Applied once at admission entry, so every window path
    /// (free, scarce, selected) retries handles-deferred pids first.
    pub(super) fn order_handles_deferred_first(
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
    pub(super) fn note_tick_handle_release(&mut self, held_before: usize, views_before: usize) {
        if self.handles_deferred.is_empty() {
            return;
        }
        // `len()` counts rows pruned lazily; the release comparison
        // needs the exact live count the old recount computed, so
        // reap first — like the baseline below, only while a retry
        // pends.
        self.handle_table.prune(usize::MAX);
        if self.handle_table.len() < held_before || self.views.len() < views_before {
            self.handles_freed_frame_owed = true;
        }
    }

    /// Take the owed immediate round for the run loop (fix7, owner
    /// 21:10): a set flag rewinds the frame clock so the next iteration
    /// runs its frame, then clears. Mirrors [`take_learned_frame`].
    ///
    /// [`take_learned_frame`]: Engine::take_learned_frame
    pub(crate) fn take_handles_freed_frame(&mut self) -> bool {
        std::mem::take(&mut self.handles_freed_frame_owed)
    }

    /// The capture-owned handle table, mutably: the coordinator lane
    /// files its trusted pins through here. Same-module callers use
    /// the field directly so their borrows can split.
    pub(crate) fn handle_table_mut(&mut self) -> &mut HandleTable {
        &mut self.handle_table
    }

    /// The capture-owned handle table, shared: diagnostics render
    /// [`HandleTable::diagnostic_line`] through here.
    pub(crate) fn handle_table(&self) -> &HandleTable {
        &self.handle_table
    }

    /// Pin one manifest for the semantic retained inputs (C3), filing
    /// into this lane's table. Splits `views`/`handle_table` here so
    /// the coordinator call sites keep their own borrows.
    pub(crate) fn pin_retained_manifest(
        &mut self,
        manifest: &Manifest,
        budget: &mut CaptureWorkBudget,
        prior_objects: usize,
        prior_bytes: u64,
    ) -> Result<ManifestPinning, ManifestPinError> {
        pin_manifest_objects_deferred_in_views_with_prior_and_filing(
            manifest,
            &self.views,
            budget,
            prior_objects,
            prior_bytes,
            Filing::Acquire(&mut self.handle_table, DeferredReason::Trusted),
        )
    }

    pub(super) fn admit_inventory_new_views(
        &mut self,
        admitted: Vec<u32>,
        ledger: &AdmissionLedger,
        max_scan_pids: usize,
        tick_now: &mut TickClock<'_>,
    ) -> (Vec<InventoryNewView>, BTreeSet<u32>, Vec<Skipped>) {
        let mut new_views = Vec::new();
        let mut failed_refresh_pids = BTreeSet::new();
        let mut skipped = Vec::new();
        // A provider-free head that would fill the last slot while a
        // pending waiter follows in this window: held aside until the
        // next pid's quantum check proves the waiter is actually
        // attempted this tick (see the scan-success arm below). At most
        // one is ever staged: every staging resolves at the very next
        // loop-top, and the last admitted pid never stages (empty tail).
        let mut staged_yield: Option<(u32, InventoryNewView)> = None;
        // Fix7: handles-deferred members attempt first in
        // this round, ahead of window order (stable otherwise).
        let admitted = Self::order_handles_deferred_first(admitted, &self.handles_deferred);
        let mut unprocessed = admitted.into_iter();
        // FD reserve (scan-1k guard), sampled once for the tick: one
        // pidfd plus the retained scan pins per admitted view cross a
        // small soft limit fast; when fewer than the reserve remains,
        // this pid and the rest defer with their requests retained,
        // exactly like the quantum-expiry tail, so fanotify/file learning
        // and later attaches never hit EMFILE. Fail open: an unreadable
        // snapshot proceeds and reports once under its fixed name, never
        // defers.
        let mut reserve_tick = crate::fd_budget::FdReserveTick::sample();
        if reserve_tick.is_none() && crate::fd_budget::note_unreadable_reported() {
            skipped.push(Skipped {
                subject: crate::fd_budget::UNREADABLE_SUBJECT.into(),
                reason: crate::fd_budget::UNREADABLE_REASON.into(),
            });
        }
        // Library-handle cap, read live from the capture-owned table:
        // at most 1000 distinct library files held at once. One prune
        // per tick keeps the O(1) `len()` pre-check below honest; the
        // in-loop `acquire()` is exact, so a stale count only ever
        // defers a pid that the next tick admits.
        let library_cap = self.library_handle_cap();
        self.handle_table.prune(usize::MAX);
        while let Some(pid) = unprocessed.next() {
            // The tick quantum stops admissions before another scan: this
            // pid and the rest defer with their requests retained. This
            // poll stays first: injected clocks count polls, so no
            // earlier poll may shift the attempt budget.
            let quantum_expired = self.scheduler.tick_expired(tick_now());
            if let Some((staged_pid, (staged_view, staged_modules, staged_pins))) =
                staged_yield.take()
            {
                if quantum_expired {
                    // The tail is never attempted: the head keeps the
                    // slot it proved, exactly as without the yield.
                    self.note_scan_observed(
                        staged_view.id(),
                        staged_view.view_admission(),
                        &staged_modules,
                    );
                    self.scheduler.note_admitted(staged_pid);
                    new_views.push((staged_view, staged_modules, staged_pins));
                } else {
                    // The waiter is attempted: the provider-free head
                    // completes without a view (the probationary outcome),
                    // so the freed slot reaches the waiter in this tick.
                    // The dropped staged pins free their rows; the next
                    // tick's prune reaps them.
                    self.release_view_id(staged_view.id());
                    self.newcomer_first_seen.remove(&staged_pid);
                    self.newcomer_counted.remove(&staged_pid);
                    self.probationary_completions = self.probationary_completions.saturating_add(1);
                }
            }
            if quantum_expired {
                // Fresh-class windowed but never attempted: keep fresh
                // priority for the next scarce tick.
                for deferred_pid in std::iter::once(pid).chain(unprocessed.by_ref()) {
                    self.mark_unattempted_fresh(deferred_pid, ledger);
                    failed_refresh_pids.insert(deferred_pid);
                }
                skipped.push(Skipped {
                    subject: "live discovery tick".into(),
                    reason: "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick"
                        .into(),
                });
                break;
            }
            // FD reserve (scan-1k guard), sampled once above: after the
            // quantum poll (which stays first: injected clocks count polls),
            // before another view opens. The tick counts its own opens
            // against the snapshot (conservative within the tick: staged
            // yields and scan-failed drops are not subtracted).
            if crate::fd_budget::reserve_defers(reserve_tick.as_ref()) {
                for deferred_pid in std::iter::once(pid).chain(unprocessed.by_ref()) {
                    self.mark_unattempted_fresh(deferred_pid, ledger);
                    // Fix7: the rest owe a handles-first
                    // retry in the next round.
                    self.note_handles_deferred(deferred_pid);
                    failed_refresh_pids.insert(deferred_pid);
                }
                skipped.push(Skipped {
                    subject: "live discovery tick".into(),
                    reason: "capture file-descriptor reserve exhausted; remaining new processes deferred to the next tick"
                        .into(),
                });
                break;
            }
            // Library-handle budget (fix6 A2, owner 20:20): past the cap
            // this pid and the rest defer with their requests retained,
            // exactly like the quantum-expiry tail, with their counted
            // named gap — never dropped.
            if crate::fd_budget::library_handle_budget_exhausted(
                self.handle_table.len(),
                library_cap,
            ) {
                for deferred_pid in std::iter::once(pid).chain(unprocessed.by_ref()) {
                    self.mark_unattempted_fresh(deferred_pid, ledger);
                    // Fix7: the rest owe a handles-first
                    // retry in the next round.
                    self.note_handles_deferred(deferred_pid);
                    failed_refresh_pids.insert(deferred_pid);
                }
                skipped.push(Skipped {
                    subject: crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT.into(),
                    reason: crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE.into(),
                });
                break;
            }
            let id = match self.allocate_view_id_for_newcomer(pid) {
                Ok(id) => id,
                Err(_) => {
                    // Lane-A P3: no slot even after the selected
                    // transaction's single eviction (or outside one). The
                    // probe is the last resort: it runs only for a pending
                    // newcomer with no evictable view anywhere — where
                    // ordinary relief cannot free a slot — and completes
                    // only provider-freedom a complete scan proved.
                    // Rotation candidates and unproven pids defer as before.
                    let mut probed = false;
                    if self.refresh_queue.contains_key(&pid)
                        && self.find_evictable_victim_for_selected(pid).is_none()
                    {
                        probed = true;
                        let (provider_free, probe_skips) = self.probe_newcomer_provider_free(pid);
                        skipped.extend(probe_skips);
                        match ledger {
                            AdmissionLedger::Free { backlog } if backlog.contains(&pid) => {
                                self.scheduler.note_backlog_attempt(pid);
                            }
                            AdmissionLedger::Scarce { backlog, .. } if backlog.contains(&pid) => {
                                self.scheduler.note_scarce_backlog_attempt(pid);
                            }
                            AdmissionLedger::Scarce { rotation, .. } if rotation.contains(&pid) => {
                                self.scheduler.note_new_view_attempt(pid);
                            }
                            _ => self.scheduler.note_newcomer_attempt(pid),
                        }
                        // Attempted at last: kept-fresh priority is spent.
                        if let Some(request) = self.refresh_queue.get_mut(&pid) {
                            request.deferred_fresh = false;
                        }
                        if provider_free {
                            self.newcomer_first_seen.remove(&pid);
                            self.newcomer_counted.remove(&pid);
                            self.probationary_completions =
                                self.probationary_completions.saturating_add(1);
                            continue;
                        }
                    }
                    // No-victim stall: ordinary relief cannot free a slot
                    // (no evictable view anywhere), so this live waiter's
                    // queue wait is named instead of silent. An exit race
                    // proves nothing waited and stays on the dead path;
                    // pressure service passes keep their episode accounting.
                    if self.pressure_selected.is_none()
                        && self.exploratory_evictable_views().is_empty()
                        && !process::generation_dead(pid)
                    {
                        self.mark_partial(CAPACITY_NO_VICTIM_SUBJECT, CAPACITY_NO_VICTIM_REASON);
                    }
                    skipped.push(Skipped {
                        subject: "process view".into(),
                        reason: format!(
                            "capture process-view capacity {max_scan_pids} was exhausted; remaining generations were not scanned"
                        ),
                    });
                    // Exhaustion drops nothing: the unprocessed pids stay
                    // queued (bounded) so a later pass with a free slot
                    // serves them instead of losing event-driven work.
                    // Unattempted fresh-class pids in the tail (and the
                    // current pid when no probe ran for it) keep fresh
                    // priority for the next scarce tick, exactly like the
                    // quantum-expiry tail.
                    if !probed {
                        self.mark_unattempted_fresh(pid, ledger);
                    }
                    failed_refresh_pids.insert(pid);
                    for deferred_pid in unprocessed.by_ref() {
                        self.mark_unattempted_fresh(deferred_pid, ledger);
                        failed_refresh_pids.insert(deferred_pid);
                    }
                    break;
                }
            };
            match ledger {
                AdmissionLedger::Free { backlog } if backlog.contains(&pid) => {
                    self.scheduler.note_backlog_attempt(pid);
                }
                AdmissionLedger::Scarce { backlog, .. } if backlog.contains(&pid) => {
                    self.scheduler.note_scarce_backlog_attempt(pid);
                }
                AdmissionLedger::Scarce { rotation, .. } if rotation.contains(&pid) => {
                    self.scheduler.note_new_view_attempt(pid);
                }
                _ => self.scheduler.note_newcomer_attempt(pid),
            }
            // Attempted at last: kept-fresh priority is spent.
            if let Some(request) = self.refresh_queue.get_mut(&pid) {
                request.deferred_fresh = false;
            }
            let open_start = crate::attach::monotonic_ns();
            let opened = ProcessView::open_with_budget(id, pid, &mut self.budget);
            self.stage_timings.span(
                crate::timing::StageKind::Scan,
                "open_view",
                open_start,
                crate::attach::monotonic_ns(),
            );
            let view = match opened {
                Ok(view) => {
                    // An admitted view is retained across passes: its
                    // owner's grant lets its mount-table read park.
                    if let Some(reserver) = &self.mount_park_reserver {
                        view.grant_mount_table_parking(reserver.share());
                    }
                    view
                }
                Err(error) => {
                    // Allocated but never admitted: the ID returns to
                    // the pool instead of burning for the capture lifetime.
                    self.release_view_id(id);
                    failed_refresh_pids.insert(pid);
                    // A zombie is an exited generation: silent like a reaped
                    // exit instead of an unreadable-member skip.
                    let gone = process::generation_dead(pid);
                    skipped.extend(unreadable_member_skip(
                        pid,
                        gone,
                        &format!("the process generation could not be retained: {error}"),
                        &mut self.counters.noise,
                    ));
                    continue;
                }
            };
            // The tick holds the new view's pidfd from here.
            if let Some(tick) = reserve_tick.as_mut() {
                tick.note_opened();
            }
            // Fix7: a handles-deferred pid re-attempted —
            // spend its first-in-round mark and measure the delay. An
            // open failure above keeps the mark (the pid retries later;
            // a departed pid prunes every tick).
            self.note_handles_retry(pid);
            let broad_admit = self.broad_admit;
            // The pin loop files through the single `acquire()`, so one
            // scan can no longer retain past the cap; shares file no
            // new row.
            let admits_before = self.handle_table.stats().admits;
            let cancel = self.cancel_flag.as_deref();
            // The scan takes this mark on entry (see the initial scan).
            self.budget
                .set_scan_view_held(self.member_stops.held.contains_key(&pid));
            let (scan_result, mut counters) = Self::scan_retained_view(
                &view,
                &self.module_hints,
                &self.hooks,
                &mut self.budget,
                broad_admit,
                &mut self.stage_timings,
                &mut self.teardown_deferral,
                cancel,
                // Fix7 F1: the tick's reserve budgets the pin loop itself
                // and takes the scan's mount-table park debit.
                reserve_tick.as_mut(),
                Filing::Acquire(&mut self.handle_table, DeferredReason::Live),
            );
            // 6.14 Option B: learn the newcomer's executable path.
            elf_needed::learn_view_exe(&mut self.extensive, &view);
            self.deep_scans = self.deep_scans.saturating_add(1);
            // Fix6 A3: snapshot the pin-open wait before the counters are
            // absorbed — a waited scan defers whole below. Fix7 F1
            // snapshots the pre-emptive-stop kind beside it for the tail.
            let pins_waited = scan_pins_waited(&counters.object_skips);
            let reserve_stop = scan_pins_waited_only_for_reserve(&counters.object_skips);
            let budget_stop = scan_pins_waited_only_for_budget(&counters.object_skips);
            // N1: the typed wait causes name the defer-whole tail;
            // taken before the counters move into the absorb below.
            let wait_causes = std::mem::take(&mut counters.pin_wait_causes);
            let skips_before = skipped.len();
            skipped.extend(self.absorb_scan_counters(counters));
            match scan_result {
                // A new view has no retained modules, so a partial first
                // scan simply attaches what it verified with the skips as
                // evidence; an owned run member also owes a bounded prompt
                // rescan (`owe_incomplete_owned_rescan`).
                Ok((modules, pins, complete)) => {
                    // Fix6 A3: handle exhaustion waits,
                    // never skips. A scan with waited pins defers whole
                    // with its request retained — the view drops and the
                    // next tick retries the scan — exactly like the
                    // reserve-expiry tail, with the wait gaps already
                    // absorbed above and the tail named below. The fd
                    // table just proved itself full, so the rest of the
                    // tick waits behind the same break.
                    if pins_waited {
                        self.release_view_id(view.id());
                        self.mark_unattempted_fresh(pid, ledger);
                        // Fix7: this pid's view deferred
                        // whole, and the break defers the unprocessed
                        // rest: all owe a handles-first retry.
                        self.note_handles_deferred(pid);
                        failed_refresh_pids.insert(pid);
                        for deferred_pid in unprocessed.by_ref() {
                            self.mark_unattempted_fresh(deferred_pid, ledger);
                            self.note_handles_deferred(deferred_pid);
                            failed_refresh_pids.insert(deferred_pid);
                        }
                        // Fix7 F1: a scan that stopped BEFORE the reserve
                        // tripped files the reserve tail — nothing filled,
                        // the guard tripped first. Fix8 F2: a scan that
                        // stopped BEFORE the handle cap files the budget
                        // tail. Any real open-exhaustion wait keeps the
                        // fd-table-exhausted tail. N1: the typed wait
                        // causes name the tail; the text classifiers stay
                        // for scans that recorded no typed causes.
                        let reason: String = if !wait_causes.is_empty() {
                            match defer_whole_tail(&wait_causes) {
                                DeferWholeTail::Reserve => {
                                    "capture file-descriptor reserve exhausted; remaining new processes deferred to the next tick"
                                        .into()
                                }
                                DeferWholeTail::Budget => {
                                    crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE.into()
                                }
                                DeferWholeTail::Handles => {
                                    "fd table exhausted while opening a library; remaining new processes deferred to the next tick"
                                        .into()
                                }
                                DeferWholeTail::Cause(cause) => format!(
                                    "{}; remaining new processes deferred to the next tick",
                                    defer_whole_cause_head(cause)
                                ),
                            }
                        } else if reserve_stop {
                            "capture file-descriptor reserve exhausted; remaining new processes deferred to the next tick"
                                .into()
                        } else if budget_stop {
                            crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE.into()
                        } else {
                            "fd table exhausted while opening a library; remaining new processes deferred to the next tick"
                                .into()
                        };
                        skipped.push(Skipped {
                            subject: "live discovery tick".into(),
                            reason,
                        });
                        break;
                    }
                    // The tick retains this scan's pins from here (staged
                    // or pushed below): debit the rows the scan newly
                    // filed before the next admission decision, or a
                    // small hard `RLIMIT_NOFILE` reaches `EMFILE`
                    // mid-tick. The reserve stays conservative (a staged
                    // yield that completes drops its pins at the next
                    // loop-top without a refund). Shares filed no row
                    // and hold no new fd.
                    if let Some(tick) = reserve_tick.as_mut() {
                        tick.note_opened_n(self.handle_table.stats().admits - admits_before);
                    }
                    // Provider-proven slot priority: a complete scan that
                    // proves provider-freedom yields the last free slot
                    // when a pending waiter follows in this window — the
                    // freed slot reaches the waiter in the same tick
                    // instead of refilling with whichever ambient process
                    // attempted first. The yield stages here and resolves
                    // at the next pid's quantum check (see the loop-top):
                    // an attempted waiter takes the slot while this pid
                    // completes like the probationary capacity path (it
                    // re-enters via enumeration as a rotation candidate
                    // when slots are no longer contested); an expired
                    // quantum attempts no waiter, so this pid keeps the
                    // slot it proved. A rotation-only tail holds no
                    // pending request and never stages, so the ordered
                    // head keeps its eviction-freed slot ahead of
                    // rotation. Partial scans prove nothing and keep the
                    // ordinary admission below.
                    let fills_last_slot = self.inventory.is_none()
                        && max_scan_pids > 0
                        && self.views.len() + new_views.len() + 1 >= max_scan_pids;
                    let waiter_follows = complete
                        && modules.is_empty()
                        && fills_last_slot
                        && unprocessed
                            .as_slice()
                            .iter()
                            .any(|tail_pid| self.refresh_queue.contains_key(tail_pid));
                    if waiter_follows {
                        debug_assert!(
                            staged_yield.is_none(),
                            "the previous staging resolved at this pid's loop-top"
                        );
                        staged_yield = Some((pid, (view, modules, pins)));
                        continue;
                    }
                    // An owned member scanned mid-map keeps its request
                    // queued, so the next tick rescans the retained view.
                    // A scan that decoded no table for a hook-bearing
                    // module keeps it on the same ground: a first decode
                    // proves no absence (frozen or racing), so the rescan
                    // re-proves it. This scan's absence rows for the owed
                    // modules withdraw (the tail only); the rescan files
                    // its own, or the render backstop names the gap if no
                    // rescan lands.
                    if self.owe_incomplete_owned_rescan(
                        view.id(),
                        complete,
                        !modules.is_empty(),
                        Self::table_gap_rescan_owed(&modules),
                    ) {
                        let mut owed_tail: Vec<Skipped> = skipped.drain(skips_before..).collect();
                        Self::retract_owed_table_gap_rows(&mut owed_tail, &modules);
                        skipped.extend(owed_tail);
                        self.request_refresh(pid, crate::attach::monotonic_ns());
                        failed_refresh_pids.insert(pid);
                    }
                    self.note_scan_observed(view.id(), view.view_admission(), &modules);
                    self.scheduler.note_admitted(pid);
                    new_views.push((view, modules, pins));
                }
                Err(error) => {
                    // Allocated but never admitted: the failed scan drops
                    // this view, so its ID returns to the pool.
                    self.release_view_id(view.id());
                    failed_refresh_pids.insert(pid);
                    // A zombie is an exited generation even when the pin fell
                    // back to /proc identity: silent like a reaped exit
                    // instead of an unreadable-member skip.
                    let gone = process::scan_failure_gone(view.original_exited() == Ok(true), pid);
                    skipped.extend(unreadable_member_skip(
                        pid,
                        gone,
                        &format!("the process generation could not be scanned: {error:#}"),
                        &mut self.counters.noise,
                    ));
                }
            }
        }
        // Unreachable: every staging resolves at the next loop-top, the
        // loop only exits via a resolving loop-top (`break`) or an
        // exhausted tail (the last pid never stages), and this function
        // has no early return. Committing keeps the proved slot rather
        // than dropping a retained view.
        debug_assert!(
            staged_yield.is_none(),
            "a staged slot yield survived the admission loop"
        );
        if let Some((staged_pid, (staged_view, staged_modules, staged_pins))) = staged_yield {
            self.note_scan_observed(
                staged_view.id(),
                staged_view.view_admission(),
                &staged_modules,
            );
            self.scheduler.note_admitted(staged_pid);
            new_views.push((staged_view, staged_modules, staged_pins));
        }
        (new_views, failed_refresh_pids, skipped)
    }

    /// Returns the IDs of views a tick opened but never admitted. Such a view
    /// is normally named by nothing else: an apply that does not retain a
    /// newcomer commits none of its modules or pin claims either (U-07). A
    /// record pass that fails after `queue_apply_outcome` can still leave a
    /// lost newcomer's retirement intent behind. Any ID that engine state
    /// still names stays allocated: a later generation that reused one would
    /// inherit the old one's modules, claims, or retirement.
    pub(super) fn release_unadmitted_views(&mut self, views: Vec<InventoryNewView>) {
        for (view, _, _) in views {
            let id = view.id();
            let still_named = self.modules.iter().any(|module| module.scanned.view == id)
                || self.pinned.view_claims(id).is_some()
                || self.retirement_intents.contains_key(&id);
            if !still_named {
                self.release_view_id(id);
            }
        }
    }

    /// Test seam: binds every plan module's object timing key to its plan
    /// module ID, as admission would have established. Hand-built fixture
    /// populations skip admission, but the plan cursor resolves a stable
    /// ID for every surviving group and refuses `Identity` without one.
    #[cfg(test)]
    pub(crate) fn bind_plan_module_ids_for_test(&mut self) {
        for module in &self.plan.modules {
            let key = self
                .pinned
                .owned_timing_key(module.object)
                .expect("plan modules have exact opened identity");
            self.capture_facts.module_ids.insert(key.clone(), module.id);
            self.capture_facts.module_keys.insert(module.id, key);
            let next = module.id.0.saturating_add(1);
            self.capture_facts.next_module_id = self.capture_facts.next_module_id.max(next);
        }
    }

    /// Unkeyed names examined by the latest `names_view_bounded` call (names test).
    #[cfg(test)]
    pub(crate) fn names_inspected_for_test(&self) -> usize {
        self.names_inspected.get()
    }

    /// Newcomer queue-age evidence with pending counts sampled at `now_ns`
    /// (the caller's clock poll, scheduler style; `None` samples pending
    /// ages unknown). Admissions and drops are cumulative; pending and the
    /// oldest pending age describe this instant.
    pub fn newcomer_stats(&self, now_ns: Option<u64>) -> crate::timing::NewcomerStats {
        let mut stats = self.newcomer_ages.clone();
        // Pending is the union of the two queues: a diff newcomer with a
        // queued refresh waits once, not twice.
        // A mark whose exit already drained is a gone generation, kept only
        // until its pid leaves the scope: it is not pending.
        let pending_mark =
            |pid: &u32| self.newcomer_counted.get(pid) != Some(&NewcomerGapCount::Exit);
        let mut pending = self
            .newcomer_first_seen
            .keys()
            .filter(|pid| pending_mark(pid))
            .count() as u64;
        for pid in self.refresh_queue.keys() {
            if !(self.newcomer_first_seen.contains_key(pid) && pending_mark(pid)) {
                pending = pending.saturating_add(1);
            }
        }
        stats.pending = pending;
        let mut oldest: Option<u64> = None;
        for seen in self
            .refresh_queue
            .values()
            .map(|request| request.first_seen_ns)
            .chain(
                self.newcomer_first_seen
                    .iter()
                    .filter(|(pid, _)| pending_mark(pid))
                    .map(|(_, seen)| *seen),
            )
            .flatten()
        {
            let age = newcomer_age_ms(Some(seen), now_ns);
            oldest = match (oldest, age) {
                (Some(known), Some(age)) => Some(known.max(age)),
                (None, age) => age,
                (known, None) => known,
            };
        }
        stats.oldest_pending_age_ms = oldest;
        stats
    }
}

#[cfg(test)]
impl Engine {
    pub(crate) fn view_log(&self) -> &[ViewLogEntry] {
        &self.view_log
    }

    pub(super) fn view_log_owner(&self, view: ProcessViewId) -> ViewLogOwner {
        if self
            .modules
            .iter()
            .any(|module| module.scanned.view == view)
        {
            ViewLogOwner::Owned
        } else {
            ViewLogOwner::Ambient
        }
    }

    pub(super) fn view_log_armed(&self, view: ProcessViewId) -> ViewLogArmed {
        if self.loader_registry.ids_for_view(view).is_empty() {
            ViewLogArmed::Unarmed
        } else {
            ViewLogArmed::Armed
        }
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewLogOwner {
    Owned,
    Ambient,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewLogArmed {
    Armed,
    Unarmed,
}

/// Named gap for live newcomers held behind exhausted view capacity with no
/// evictable view anywhere: ordinary relief cannot free a slot, so the
/// waiters stay queued until a view exits. Fixed text, so the published
/// output keeps one entry however many newcomers wait; pending still counts
/// them every tick and the end-of-run sweep counts leftovers.
pub(super) const CAPACITY_NO_VICTIM_SUBJECT: &str = "live process admission";

pub(super) const CAPACITY_NO_VICTIM_REASON: &str = "capture process-view capacity was exhausted with no evictable view; a live newcomer waited for admission";

/// Internal dropped-pass aggregate for one error text: how many passes
/// dropped with it, and the first/last pass numbers (diagnostics only).
pub(super) struct DroppedPassAggregate {
    pub(super) count: u64,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) first_pass: u64,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) last_pass: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct InventorySurfaceBase {
    pub(super) provider: PinnedTimingKey,
    pub(super) table_file_offset: u64,
    pub(super) kind: InventorySurfaceKind,
    pub(super) name: PrivateSelectionName,
    pub(super) version: SelectionVersionClass,
    pub(super) flags: u64,
    /// Address-free source identity for offline surfaces. Scan surfaces use
    /// `None`; a manifest ordinal and surface index cannot collide with a
    /// different accepted manifest.
    pub(super) manifest_identity: Option<(u32, u32)>,
}

pub(super) fn manifest_inventory_surface_key(
    provider: PinnedTimingKey,
    manifest: u32,
    index: usize,
    surface: &p11scope_manifest::manifest::SurfaceRecord,
) -> Option<InventorySurfaceKey> {
    let index = u32::try_from(index).ok()?;
    let (kind, name, flags) = match &surface.source {
        SurfaceSource::LegacyFunctionList => (
            InventorySurfaceKind::Legacy,
            PrivateSelectionName::Legacy,
            0,
        ),
        SurfaceSource::Interface {
            classification,
            flags,
            ..
        } => (
            InventorySurfaceKind::Interface,
            match classification {
                p11scope_manifest::manifest::InterfaceClassification::ExactStandard => {
                    PrivateSelectionName::ExactStandard
                }
                p11scope_manifest::manifest::InterfaceClassification::CorroboratedStandardPrefix => {
                    PrivateSelectionName::Other(Vec::new())
                }
            },
            *flags,
        ),
    };
    Some(InventorySurfaceKey {
        base: InventorySurfaceBase {
            provider,
            table_file_offset: index as u64,
            kind,
            name,
            version: surface
                .version
                .map_or(SelectionVersionClass::Other, |version| {
                    inventory_version_class((version.major, version.minor))
                }),
            flags,
            manifest_identity: Some((manifest, index)),
        },
        duplicate: 0,
    })
}

pub(super) fn canonical_inventory_keys(
    mut bases: Vec<InventorySurfaceBase>,
) -> Vec<InventorySurfaceKey> {
    bases.sort();
    let mut prior = None;
    let mut duplicate = 0u16;
    bases
        .into_iter()
        .map(|base| {
            if prior.as_ref() == Some(&base) {
                duplicate = duplicate.saturating_add(1);
            } else {
                duplicate = 0;
            }
            prior = Some(base.clone());
            InventorySurfaceKey { base, duplicate }
        })
        .collect()
}

pub(super) fn admit_inventory_keys(
    history: &mut CaptureHistory,
    keys: Vec<InventorySurfaceKey>,
) -> Vec<InventorySurfaceKey> {
    let new_surfaces = keys
        .iter()
        .filter(|key| !history.selection_surfaces.contains(*key))
        .count();
    let admit_all = history
        .selection_surfaces
        .len()
        .checked_add(new_surfaces)
        .is_some_and(|total| total <= MAX_LIVE_SELECTION_SURFACES);
    if admit_all {
        history.selection_surfaces.extend(keys.iter().cloned());
    } else {
        history.selection_truncated = true;
        insert_selection_loss(
            history,
            "the bounded selection surface inventory was truncated",
        );
    }
    keys.into_iter()
        .filter(|key| history.selection_surfaces.contains(key))
        .collect()
}

#[derive(Default)]
pub(super) struct CandidateAdmission {
    pub(super) stale_views: BTreeSet<ProcessViewId>,
    pub(super) missing_contexts: Vec<LoaderContextId>,
    pub(super) targets_ok: bool,
    pub(super) newly_rejected_keys: BTreeSet<ObjectKey>,
}

impl CandidateAdmission {
    pub(super) fn refuses_candidate(&self) -> bool {
        !self.targets_ok || !self.stale_views.is_empty() || !self.missing_contexts.is_empty()
    }

    pub(super) fn requires_conservative_apply(&self, mutation_started: bool) -> bool {
        mutation_started && self.refuses_candidate()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CandidateTableProof {
    pub(super) address: u64,
    pub(super) requirement: SurfaceRequirement,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CandidateFallbackProof {
    pub(super) module_view: ProcessViewId,
    pub(super) module_key: ObjectKey,
    pub(super) module_path: String,
    pub(super) recorded_key: ObjectKey,
    pub(super) object_path: String,
    pub(super) provenance_path: String,
    pub(super) is_module: bool,
    pub(super) replacement: PinnedObjectId,
    pub(super) tables: Vec<CandidateTableProof>,
}

/// How a marked newcomer generation's descendant gap was counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NewcomerGapCount {
    /// Its drained exit counted it (or matched an exit that did).
    Exit,
    /// The end-of-run sweep counted it while it was still pending.
    Finish,
}

/// True when `pid` is provably a kernel thread with no user address
/// space: the `PF_KTHREAD` flag in `{proc_root}/<pid>/stat` plus an
/// empty `{proc_root}/<pid>/maps` (one byte decides; a mapping-heavy
/// address space is never read whole). The single-pid twin of the
/// sweep predicate above, for pids the sweep never snapshotted, so
/// the exit/descendant-gap ledger skips kernel-thread generations at
/// the same cause. Fail-closed: any unreadable or unparsable input —
/// a reaped pid, a refused maps read, a malformed stat — answers
/// false and the caller keeps counting.
pub(crate) fn pid_is_kernel_thread(proc_root: &Path, pid: u32) -> bool {
    let stat = std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat"));
    let flagged = stat.is_ok_and(|text| {
        process::stat_flags_from_stat_text(&text)
            .is_some_and(|flags| flags & process::PF_KTHREAD != 0)
    });
    if !flagged {
        return false;
    }
    maps_is_empty(proc_root, pid)
}

/// The `discovery[]` record: what was found, where it was found, and how well
/// the two sources agreed. Identity is `{dev, ino, sha256}` — a path here is
/// only the label the source that saw it used, and for anything the scan found
/// that label lives in the *target's* mount namespace.
///
/// Total over its inputs: a planned object whose pin vanished before
/// evidence rendered (file churn between planning and publication)
/// leaves its row and files a named gap in the returned Vec instead
/// of panicking the live render path. Callers file those gaps into
/// history losses, which disclose them and force PARTIAL.
pub(super) const PLANNED_OBJECT_WITHOUT_PIN_SUBJECT: &str = "planned provider object";

/// Where one pin-omission gap came from: enough to re-identify the planned
/// object at capture end and prove nothing was lost while it was omitted.
/// Module rows anchor on the stable module id plus the plan-row key;
/// slot rows anchor on the append-only slot index plus the object id
/// (slots carry no key of their own).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PinGapProvenance {
    pub module_id: plan::ModuleId,
    pub object: PinnedObjectId,
    pub key: Option<ObjectKey>,
    pub slot_index: Option<u32>,
    pub path: String,
}

pub(super) fn remove_stale_views(
    discovered: &mut Engine,
    stale: &[ProcessViewId],
) -> Result<usize> {
    let accepted: BTreeSet<_> = discovered.views.iter().map(ProcessView::id).collect();
    let stale: BTreeSet<_> = stale
        .iter()
        .copied()
        .filter(|view| accepted.contains(view))
        .collect();
    discovered.close_cgroup_admissions_at_removal(&stale);
    discovered.settle_leader_exits_at_removal(stale.iter().copied());
    let before = discovered.views.len();
    discovered.views.retain(|view| !stale.contains(&view.id()));
    let removed = before - discovered.views.len();
    if removed == 0 {
        bail!("lifecycle check did not identify an accepted process view");
    }
    for view in stale {
        discovered.release_view_id(view);
        discovered.scan_inputs.remove(&view);
        let skipped = Skipped {
            subject: "process view".into(),
            reason: STALE_VIEW_REASON.into(),
        };
        discovered
            .base_counters
            .noise
            .note_skip(&skipped.subject, &skipped.reason);
        attribution::note(&skipped);
        discovered.base_counters.object_skips.push(skipped);
    }
    rebuild_discovered(discovered)?;
    // Stale removals happen during attach preparation, after the initial
    // report: flush their summaries now so the operator sees them before the
    // capture starts, and live accumulation starts fresh. Merged first so
    // the report keeps their counts beside the initial breakdown.
    if crate::run::capture_diagnostics_on() {
        discovered.counters.noise.report();
    }
    flush_rebuilt_noise_to_totals(discovered);
    Ok(removed)
}

/// Whether one live table preserves everything a carrier table still
/// supplies: the same stable table identity (file offset), same
/// version and walk, at least the carrier's live-return, manifest
/// and extension-impossible evidence, and every entry, NULL hole and
/// unpinned record. Entry comparison is by stable file offsets
/// (never generation-local addresses). Index order never
/// participates: a legitimate table reorder still covers, since
/// coverage is by content — but identical content at a different
/// offset is a different table (retiring on it would drop the
/// carrier's table evidence and re-attribute its interface), and a
/// table whose offset is unavailable on exactly one side fails
/// closed. Two unattributable identical tables cover: their
/// publication is observably equivalent.
pub(super) fn live_table_covers_carrier_table(
    candidate: &ScannedTable,
    table: &ScannedTable,
) -> bool {
    candidate.version == table.version
        && candidate.walk == table.walk
        && (!table.live_return || candidate.live_return)
        && (!table.manifest_supported || candidate.manifest_supported)
        && (!table.extension_impossible || candidate.extension_impossible)
        && candidate.file_offset == table.file_offset
        && table
            .entries
            .iter()
            .all(|entry| candidate.entries.contains(entry))
        && table
            .null_entries
            .iter()
            .all(|hole| candidate.null_entries.contains(hole))
        && table
            .unpinned
            .iter()
            .all(|record| candidate.unpinned.contains(record))
}

/// Mutation-input completeness: every freshly reconciled module
/// and every attach-bound delta slot (new/replace; retire detaches
/// by index and needs no pin) resolves to an exact pin.
/// Committed-plan staleness is not checked here: pinless plan rows
/// degrade at merge with named gaps instead of refusing the
/// candidate. Callers that mutate identity itself keep the strict
/// check below.
pub(crate) fn candidate_mutation_inputs_are_complete(
    modules: &[ReconciledModule],
    delta: &plan::AttachDelta,
    pinned: &PinnedObjects,
) -> bool {
    modules
        .iter()
        .all(|module| pinned.summary(module.object).is_some())
        && delta
            .new
            .iter()
            .chain(delta.replace.iter())
            .all(|slot| pinned.summary(slot.object).is_some())
}

/// Whether `key` is still raw-owned by a live view: omission gaps
/// file unless every owner is proven-exited or dropped. Pin loss keeps
/// the raw view link, so a live view's unattributed rows file; view
/// retirement drops it, so a dead view's rows retire silently. An
/// object with no recorded owner at all files while any view is
/// alive (fail closed: an unknown owner may be live), and stays
/// silent only when no live view exists — then no live owner can.
pub(super) fn omitted_key_has_live_owner(
    views: &[ProcessView],
    pinned: &PinnedObjects,
    exited_views: &BTreeSet<ProcessViewId>,
    key: &ObjectKey,
) -> bool {
    let owners = pinned.raw_owner_views(key);
    if owners.is_empty() {
        return views.iter().any(|view| !exited_views.contains(&view.id()));
    }
    owners
        .iter()
        .any(|owner| !exited_views.contains(owner) && views.iter().any(|view| view.id() == *owner))
}

#[cfg(test)]
pub(super) fn candidate_sources_without_view(
    pinned: &PinnedObjects,
    modules: &[ReconciledModule],
    view: ProcessViewId,
) -> (PinnedObjects, Vec<ScannedModule>) {
    let pinned = pinned.clone().without_view(view);
    let modules = modules
        .iter()
        .filter(|module| module.scanned.view != view)
        .map(|module| module.scanned.clone())
        .collect();
    (pinned, modules)
}
