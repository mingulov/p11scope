//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/scan_orch.rs

use super::*;

impl Engine {
    pub(in crate::discovery::engine) fn scan_inventory_views(
        &mut self,
        views: &BTreeSet<ProcessViewId>,
        failure: &str,
        tick_now: &mut TickClock<'_>,
    ) -> InventoryScanOutcome {
        let mut scans = Vec::new();
        let mut failed_pids = BTreeSet::new();
        let mut deferred_pids = BTreeSet::new();
        let mut skipped = Vec::new();
        let ids: Vec<u32> = views.iter().map(|view| view.0).collect();
        let ordered: Vec<ProcessViewId> = self
            .scheduler
            .retained_view_order(&ids)
            .into_iter()
            .map(ProcessViewId)
            .collect();
        for (index, view_id) in ordered.iter().enumerate() {
            // The tick's deep-scan quantum stops the phase before another
            // scan: the current and remaining views defer to the next tick
            // with their refresh requests retained, never dropped. A
            // deferral is not a failure: the rescan never ran, so nothing
            // about the view itself is published, and a polling rescan
            // among them stays pending until its retry settles it (F1).
            if self.scheduler.tick_expired(tick_now()) {
                for id in &ordered[index..] {
                    if let Some(view) = self.views.iter().find(|view| view.id() == *id) {
                        deferred_pids.insert(view.pid());
                    }
                }
                let record = Skipped {
                    subject: "live discovery tick".into(),
                    reason: "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
                        .into(),
                };
                // Fold owed views that are no longer retained: they can
                // never be rescanned.
                let views = &self.views;
                let before = self.tick.quantum_deferred_views.len();
                self.tick
                    .quantum_deferred_views
                    .retain(|(owed, owed_admission)| {
                        views.iter().any(|view| {
                            view.id() == *owed
                                && view.view_admission().same_allocation(owed_admission)
                        })
                    });
                if self.tick.quantum_deferred_views.len() != before {
                    self.tick.quantum_deferral_unsettled = true;
                }
                for id in &ordered[index..] {
                    let admission = self
                        .views
                        .iter()
                        .find(|view| view.id() == *id)
                        .map(ProcessView::view_admission);
                    // A deferred id no retained view backs can never be
                    // rescanned.
                    let Some(admission) = admission else {
                        self.tick.quantum_deferral_unsettled = true;
                        continue;
                    };
                    let known =
                        self.tick
                            .quantum_deferred_views
                            .iter()
                            .any(|(owed, owed_admission)| {
                                owed == id && owed_admission.same_allocation(&admission)
                            });
                    if !known {
                        self.tick.quantum_deferred_views.push((*id, admission));
                    }
                }
                if !self.tick.quantum_deferral_records.contains(&record) {
                    self.tick.quantum_deferral_records.push(record.clone());
                }
                skipped.push(record);
                break;
            }
            let Some(position) = self.views.iter().position(|view| view.id() == *view_id) else {
                // A refresh set can name a view retired after the set was
                // built (stale loader context): skip it and disclose PARTIAL
                // instead of aborting the whole capture.
                let skip = Skipped {
                    subject: format!("process view {}", view_id.0),
                    reason: format!("{failure}: inventory view is no longer retained"),
                };
                self.mark_partial(&skip.subject, &skip.reason);
                skipped.push(skip);
                continue;
            };
            self.scheduler.note_retained_view_attempt(view_id.0);
            let broad_admit = self.selection.broad_admit;
            let cancel = self.cancel_flag.as_deref();
            // The scan takes this mark on entry (see the initial scan).
            let held_pid = self.views[position].pid();
            self.budget
                .set_scan_view_held(self.member_stops.held.contains_key(&held_pid));
            let (scan_result, counters) = Self::scan_retained_view(
                &self.views[position],
                &self.module_hints,
                &self.hooks,
                &mut self.budget,
                broad_admit,
                &mut self.stage_timings,
                &mut self.teardown_deferral,
                cancel,
                None,
                Filing::Acquire(&mut self.handles.handle_table, DeferredReason::Live),
            );
            // 6.14 Option B: learn the refreshed generation's executable.
            elf_needed::learn_view_exe(&mut self.extensive, &self.views[position]);
            self.turnover.deep_scans = self.turnover.deep_scans.saturating_add(1);
            // A budget wait drops this view's rescan before it commits:
            // its pins stay retained, the refresh pends with its counted
            // gap, and the commit below never sees it — never a
            // downgrade to unknown.
            let waited_for_handles = pins_waited_for_handles_budget(&counters.object_skips);
            let hollow_ending_scan = counters.ending_suppressed_skips > 0;
            let skips_before = skipped.len();
            skipped.extend(self.absorb_scan_counters(counters));
            match scan_result {
                // Completeness never retains here: refreshed views are
                // exec refreshes whose old image may be gone, so absence
                // of the old modules is expected and retention would be
                // unsound; it only schedules an owned member's bounded
                // prompt rescan. The loader path above is where an
                // incomplete scan of a stable generation retains.
                // Replace-always is preserved: whatever the new image
                // holds replaces the old, and the rotation classifier
                // re-reads the outcome — a refreshed view with modules is
                // owned, an empty never-dirty one stays exploratory.
                Ok((modules, pins, complete)) => {
                    if waited_for_handles {
                        drop(pins);
                        let pid = self.views[position].pid();
                        self.request_refresh(pid, crate::attach::monotonic_ns());
                        self.file_handles_wait_gap();
                        // Deliberately `continue`, where the loader
                        // services `break`: this loop serves a
                        // caller-passed snapshot, so each view needs
                        // its own retry registration and outcome row,
                        // and refreshes are latency-sensitive exec
                        // events whose filed rows share without room.
                        // The loader queues persist in engine state,
                        // so ending the service at the first wait
                        // leaves the remainder safely queued.
                        continue;
                    }
                    // An owned member still mapping its provider keeps
                    // its request for another bounded prompt rescan.
                    // A scan that decoded no table for a hook-bearing
                    // module keeps it on the same ground: a first decode
                    // proves no absence (frozen or racing), so the rescan
                    // re-proves it. This scan's absence rows for the owed
                    // modules withdraw (the tail only — sibling views'
                    // rows ride); the rescan files its own, or the render
                    // backstop names the gap if no rescan lands.
                    if self.owe_incomplete_owned_rescan(
                        *view_id,
                        complete,
                        !modules.is_empty(),
                        Self::table_gap_rescan_owed(&modules),
                    ) {
                        let mut owed_tail: Vec<Skipped> = skipped.drain(skips_before..).collect();
                        Self::retract_owed_table_gap_rows(&mut owed_tail, &modules);
                        skipped.extend(owed_tail);
                        let pid = self.views[position].pid();
                        self.request_refresh(pid, crate::attach::monotonic_ns());
                        deferred_pids.insert(pid);
                    }
                    self.note_scan_observed(
                        *view_id,
                        self.views[position].view_admission(),
                        &modules,
                    );
                    // The deferred rescan ran: that exact view allocation
                    // is no longer owed. A rescan that dropped refusals
                    // because the group was already ending did not see
                    // what the deferral postponed, so like a departed
                    // view it folds into the unsettled flag instead.
                    let admission = self.views[position].view_admission();
                    let before = self.tick.quantum_deferred_views.len();
                    self.tick
                        .quantum_deferred_views
                        .retain(|(owed, owed_admission)| {
                            !(owed == view_id && owed_admission.same_allocation(&admission))
                        });
                    if hollow_ending_scan && self.tick.quantum_deferred_views.len() != before {
                        self.tick.quantum_deferral_unsettled = true;
                    }
                    scans.push((*view_id, modules, pins));
                }
                Err(error) => {
                    let pid = self.views[position].pid();
                    // A zombie is an exited generation even when the pin fell
                    // back to /proc identity: silent like a reaped exit
                    // instead of an unreadable-member skip.
                    let gone = process::scan_failure_gone(
                        self.views[position].original_exited() == Ok(true),
                        pid,
                    );
                    failed_pids.insert(pid);
                    let detail = format!("{failure}: {error:#}");
                    skipped.extend(unreadable_member_skip(
                        pid,
                        gone,
                        &detail,
                        &mut self.counters.noise,
                    ));
                }
            }
        }
        (scans, failed_pids, deferred_pids, skipped)
    }

    /// Whether the retained view is pure exploratory ballast: never
    /// contributed provider evidence, contributes none now, and owns no
    /// in-flight work that eviction would strand. Every conjunct is load-
    /// bearing — a view holding modules, loader contexts, pin claims,
    /// scan inputs with modules, selection state, retirement or exit
    /// intents, deferred-arm resume intents, queued records, or a pending
    /// refresh is authoritative or active, never exploratory. Cgroup
    /// admission-ledger entries are the one exception: they close at
    /// eviction like any other removal.
    pub(in crate::discovery::engine) fn exploratory_evictable(&self, id: ProcessViewId) -> bool {
        let Some(view) = self.views.iter().find(|view| view.id() == id) else {
            return false;
        };
        if !view.still_the_same() {
            return false;
        }
        if self.turnover.exploratory_dirty.contains(&id) {
            return false;
        }
        // Its manifest getter hooks are its only provider evidence (a
        // static program has no module or loader context): evicting it
        // would leave them attached to a view nobody owns.
        if self.getter.view_getter_contexts.contains_key(&id) {
            return false;
        }
        if self.modules.iter().any(|module| module.scanned.view == id) {
            return false;
        }
        if !self.loader_registry.ids_for_view(id).is_empty() {
            return false;
        }
        if self.pinned.view_claims(id).is_some_and(|claims| {
            !(claims.tables.is_empty() && claims.targets.is_empty() && claims.pins.is_empty())
        }) {
            return false;
        }
        if self
            .scan_inputs
            .get(&id)
            .is_some_and(|input| !input.modules.is_empty())
        {
            return false;
        }
        if self.retire.retirement_intents.contains_key(&id)
            || self.retire.pending_retirements.contains(&id)
            || self.retire.ready_expected_removals.contains(&id)
        {
            return false;
        }
        // Deferred-arm resume intents: the stride owns the owed arm, and
        // evicting the view would strand it — the release leg drops the
        // intent silently, so the arm would never run.
        if self.resume_arm.resume_arms.queue.contains_key(&id) {
            return false;
        }
        if self
            .loader
            .pending_loader_scans
            .keys()
            .any(|key| key.view == id)
        {
            return false;
        }
        let pid = view.pid();
        if self
            .pending_discovery_records
            .iter()
            .any(|queued| (queued.record.pid_tgid >> 32) as u32 == pid)
        {
            return false;
        }
        if self.refresh_queue.contains_key(&pid) {
            return false;
        }
        if self.leader_exit.pending_leader_exit_views.contains(&id)
            || self.leader_exit.counted_leader_exit_views.contains(&id)
        {
            return false;
        }
        if self.expected_exit.expected_target_exit_pending == Some(id) {
            return false;
        }
        if self
            .selection
            .selection_claims
            .keys()
            .any(|key| key.view == id)
            || self
                .selection
                .selection_tables
                .keys()
                .any(|key| key.view == id)
            || self
                .selection
                .selection_bindings
                .values()
                .any(|binding| binding.view == id)
        {
            return false;
        }
        if self
            .leader_exit
            .unmatched_leader_exit_events
            .iter()
            .any(|(event_pid, _)| *event_pid == pid)
        {
            return false;
        }
        true
    }

    /// Evictable views in deterministic rotation order: lowest pid first
    /// (view ID breaks ties). Admission prefers the lowest unscanned pid
    /// within a rarity class, and evicted pids cool down before
    /// re-selection, so lowest-first eviction plus the cooldown walks the
    /// whole unscanned set forward instead of churning one subset.
    pub(in crate::discovery::engine) fn exploratory_evictable_views(&self) -> Vec<ProcessViewId> {
        let mut victims: Vec<(u32, ProcessViewId)> = self
            .views
            .iter()
            .filter(|view| self.exploratory_evictable(view.id()))
            .map(|view| (view.pid(), view.id()))
            .collect();
        victims.sort();
        victims.into_iter().map(|(_, id)| id).collect()
    }

    /// One polling round over the enumerated pids (sorted ascending): queue
    /// a bounded number of retained exploratory views — in poll-cursor
    /// order, so the cursor round-robins them — for a same-tick refresh
    /// rescan through the normal replace-always path. Unarmed views would
    /// otherwise never re-scan a process that gains a provider; a found
    /// provider upgrades the view to owned and arms it then. Already-
    /// requested pids are skipped, so event-driven work is never
    /// double-queued. Polling can only add coverage (its targets hold
    /// nothing), never flap owned modules — owned views rely on
    /// event-driven refresh instead. While the enumeration holds unserved
    /// event-driven newcomers (pending refresh, no view yet) polls wait
    /// entirely (Lane-A): queued polls would only consume the capacity
    /// pressure is trying to free — map entries, scan quantum, and
    /// evictable victims. `pids` must be sorted ascending.
    pub(in crate::discovery::engine) fn queue_polling_rescans(&mut self, pids: &[u32]) {
        // H5 pressure: a service pass services already-accepted requests; it
        // never queues optional polls, which would only consume the capacity
        // it is trying to free (and set a frame deferral at a full map).
        if self.pressure.pressure_service_active {
            return;
        }
        // Lane-A: the same rationale for pressured ticks. Silent like the
        // pass check: rationing while newcomers are unserved, not overflow.
        // Unenumerated queue entries (stale or foreign EXECs) never block
        // polls; only members of this enumeration do.
        let known: BTreeSet<u32> = self.views.iter().map(ProcessView::pid).collect();
        if pids
            .iter()
            .any(|pid| self.refresh_queue.contains_key(pid) && !known.contains(pid))
        {
            return;
        }
        let mut polling = 0;
        let mut last_queued = None;
        for pid in self.scheduler.poll_order(pids) {
            if polling >= MAX_POLLING_RESCANS {
                break;
            }
            if self.refresh_queue.contains_key(&pid) {
                continue;
            }
            let retained_exploratory = self
                .views
                .iter()
                .any(|view| view.pid() == pid && self.exploratory_evictable(view.id()));
            if !retained_exploratory {
                continue;
            }
            // Optional polls wait for queue capacity; no producer record was
            // dropped. Keep the cursor after the last admitted poll so this
            // candidate gets its turn when capacity becomes available.
            if self.refresh_queue.len() >= MAX_PENDING_REFRESH {
                self.note_frame_deferral();
                break;
            }
            if self.request_refresh(pid, crate::attach::monotonic_ns()) {
                polling += 1;
                last_queued = Some(pid);
                self.turnover.polled_pids.insert(pid);
            }
        }
        if let Some(last) = last_queued {
            self.scheduler.advance_poll_cursor(last);
        }
        // Queuing a poll is not a loss (F1): the rescan either finds the
        // process still provider-free (nothing lost) or finds a provider it
        // gained unwatched, which the scan result publishes precisely.
        self.turnover.polling_rescans_queued = self
            .turnover
            .polling_rescans_queued
            .saturating_add(polling as u64);
    }

    /// Settles the polling rescans among `scans` (F1): a provider found in a
    /// polled, unarmed view is the one loss polling can reveal, published
    /// once per round; a poll that found nothing publishes nothing. A poll
    /// whose rescan failed was already published by the refresh-failure
    /// path, and a poll whose view retired before its rescan has nothing
    /// left to settle, so both are forgotten, never published here. A poll
    /// the tick quantum deferred never ran, so it stays pending until its
    /// retry settles it — that is why `failed_pids` carries true failures
    /// only, not quantum deferrals.
    pub(in crate::discovery::engine) fn settle_polling_rescans(
        &mut self,
        scans: &[InventoryScan],
        failed_pids: &BTreeSet<u32>,
        removed: &BTreeSet<ProcessViewId>,
    ) {
        let mut gained = false;
        for (view, modules, _) in scans {
            let Some(pid) = self
                .views
                .iter()
                .find(|candidate| candidate.id() == *view)
                .map(ProcessView::pid)
            else {
                continue;
            };
            if self.turnover.polled_pids.remove(&pid) && !modules.is_empty() {
                gained = true;
            }
        }
        for pid in failed_pids {
            self.turnover.polled_pids.remove(pid);
        }
        for view in removed {
            if let Some(pid) = self
                .views
                .iter()
                .find(|candidate| candidate.id() == *view)
                .map(ProcessView::pid)
            {
                self.turnover.polled_pids.remove(&pid);
            }
        }
        if gained {
            self.mark_live_loss("live discovery rotation", POLLED_PROVIDER_LOSS);
        }
        let retained: BTreeSet<u32> = self.views.iter().map(ProcessView::pid).collect();
        self.turnover
            .polled_pids
            .retain(|pid| retained.contains(pid));
    }

    /// Evicts exploratory views outside the retirement transaction: by the
    /// classifier they hold no modules, contexts, claims, or queued work,
    /// so there is nothing to retire — removal drops the view, its pins
    /// (shared objects survive via their other owners in `remove_view`),
    /// its view-scoped scan inputs, and its non-authoritative loader-arm
    /// classifications, then frees the ID for the newcomer admitted into
    /// the freed slot. Admission-ledger and leader-exit settlement mirror
    /// the transaction tail. Categorical evidence only: counts, never pids.
    pub(in crate::discovery::engine) fn evict_exploratory_views(
        &mut self,
        victims: &BTreeSet<ProcessViewId>,
    ) {
        let victims: BTreeSet<ProcessViewId> = victims
            .iter()
            .copied()
            .filter(|id| self.exploratory_evictable(*id))
            .collect();
        if victims.is_empty() {
            return;
        }
        // Rotation evicts views outside the candidate's `removed` set
        // (they already left `self.views` during selection), so the
        // unchanged-tick gate cannot see the displacement: committed pins
        // no longer match what a rebuild would derive. Force the full path.
        self.publish.plan_rebuild_stable = false;
        #[cfg(test)]
        {
            let logged: Vec<(ProcessViewId, Option<u32>)> = victims
                .iter()
                .map(|id| {
                    let pid = self
                        .views
                        .iter()
                        .find(|view| view.id() == *id)
                        .map(|view| view.pid());
                    (*id, pid)
                })
                .collect();
            for (id, pid) in logged {
                self.record_view_log(ViewLogKind::Evicted, id, pid);
            }
        }
        for id in &victims {
            if let Some(view) = self.views.iter().find(|view| view.id() == *id) {
                self.scheduler.note_evicted(view.pid());
            }
        }
        self.close_cgroup_admissions_at_removal(&victims);
        for id in &victims {
            // Capacity eviction is a management decision even when the
            // victim's generation is unreadable: tracking ends
            // regardless (pins follow views; re-admit re-proves).
            let proof = self
                .retirement_proof_for(*id)
                .unwrap_or(RetirementProof::OperatorRemoval);
            self.pinned.retire_view_only_if_proven_gone(*id, proof);
            self.scan_inputs.remove(id);
        }
        self.getter
            .loader_contexts
            .retain(|(view, _, _), _| !victims.contains(view));
        // Settle at the last moment before the drop (views and their
        // pidfds are intact until the retain below; nothing above
        // disturbs them): a pending leader-exit assessment can only be
        // answered from the retiring view's own pidfd.
        self.settle_leader_exits_at_removal(victims.iter().copied());
        self.views.retain(|view| !victims.contains(&view.id()));
        for id in &victims {
            self.release_view_id(*id);
        }
        self.turnover.exploratory_evictions = self
            .turnover
            .exploratory_evictions
            .saturating_add(victims.len() as u64);
        let max_scan_pids = self.turnover.max_scan_pids;
        self.mark_deferral(
            "live discovery rotation",
            skip_dedup::DeferralReason::ExploratoryEviction {
                evicted: victims.len(),
                limit: max_scan_pids,
            },
        );
    }

    /// The lowest-pid exploratory view available to a newcomer admission
    /// for `selected` (Lane-A): evictable by the classifier — no evidence,
    /// no contexts, no claims, no queued work and in particular no pending
    /// refresh — outside the parked-prefix shield, and neither the
    /// newcomer's pid nor its request owner's view. Under block-all
    /// protection the shield covers every pid, so no victim exists. The
    /// selected transaction evicts it (P1); the probationary probe runs
    /// only where it finds none (P3, the last resort).
    pub(in crate::discovery::engine) fn find_evictable_victim_for_selected(
        &self,
        selected: u32,
    ) -> Option<ProcessViewId> {
        let owner = self
            .refresh_queue
            .get(&selected)
            .and_then(|request| request.owner);
        self.exploratory_evictable_views().into_iter().find(|id| {
            let Some(view) = self.views.iter().find(|view| view.id() == *id) else {
                return false;
            };
            if view.pid() == selected || Some(*id) == owner {
                return false;
            }
            !self.pressure_view_shielded(view.pid())
        })
    }

    /// Evicts the lowest-pid exploratory view available to a selected
    /// transaction (Lane-A P1) and reports whether a slot freed.
    pub(in crate::discovery::engine) fn evict_one_exploratory_for_selected(
        &mut self,
        selected: u32,
    ) -> bool {
        let Some(victim) = self.find_evictable_victim_for_selected(selected) else {
            return false;
        };
        self.evict_exploratory_views(&BTreeSet::from([victim]));
        true
    }

    /// Over-cap candidate selection without a full maps sweep (Task 3.1b).
    /// Ordinary passes serve event-driven refresh requests plus a
    /// fairness-rotation window over unscanned pids — no maps reads, so no
    /// budget charge — and defer the rest to the reconciliation sweep with
    /// an exact categorical gap. Every Nth over-cap pass reconciles: one
    /// bounded maps slice after the cursor (wall-time quantum, generation
    /// revalidation of covered retained views) with rarity-ordered
    /// admission inside the slice. Retained views are always desired;
    /// ordinary rotation only fills free view slots and never displaces,
    /// while reconcile passes rotate exploratory (never-owned, currently
    /// empty) views to reach unscanned processes within a finite bound.
    /// Desired pids plus whether this pass evicted: the newcomer ordering
    /// below admits pending waiters first after an eviction, so freed slots
    /// reach event-driven work instead of refilling in rotation order.
    pub(in crate::discovery::engine) fn select_over_cap_desired(
        &mut self,
        pids: &[u32],
    ) -> (BTreeSet<u32>, bool) {
        let known: BTreeSet<u32> = self.views.iter().map(|view| view.pid()).collect();
        let enumerated: BTreeSet<u32> = pids.iter().copied().collect();
        let pending: BTreeSet<u32> = enumerated
            .iter()
            .copied()
            .filter(|pid| self.refresh_queue.contains_key(pid))
            .collect();
        let mut desired = known.clone();
        desired.extend(pending.iter().copied());
        let max_scan_pids = self.turnover.max_scan_pids;
        let subject = scope_label(&self.scope);
        match self.scheduler.begin_over_cap_pass() {
            InventoryCadence::Ordinary => {
                // Cooling pids sit out the rotation window (queued refresh
                // requests for them still join `desired` via `pending`).
                let exclude: BTreeSet<u32> = known
                    .union(&pending)
                    .copied()
                    .chain(
                        pids.iter()
                            .copied()
                            .filter(|pid| self.scheduler.cooling_down(*pid)),
                    )
                    // Held-back pids waiting for their retry would only be
                    // filtered out of admission: keep their rotation slots.
                    .chain(
                        pids.iter()
                            .copied()
                            .filter(|pid| self.held_back_waiting(*pid)),
                    )
                    .collect();
                // Retired-but-held IDs admit nothing, so they are not free.
                let free_slots = max_scan_pids
                    .saturating_sub(self.views.len())
                    .saturating_sub(self.held_view_id_count());
                let window = DiscoveryScheduler::rotation_window(pids, &exclude, free_slots);
                desired.extend(window.iter().copied());
                let fresh = desired.iter().filter(|pid| !known.contains(pid)).count();
                let retained = known.intersection(&enumerated).count();
                let deferred = enumerated
                    .len()
                    .saturating_sub(retained)
                    .saturating_sub(fresh);
                if deferred > 0 {
                    self.mark_deferral(
                        &subject,
                        skip_dedup::DeferralReason::ScanCap {
                            total: enumerated.len(),
                            selected: deferred,
                            limit: max_scan_pids,
                            form: skip_dedup::ScanCapForm::Deferred,
                        },
                    );
                }
                (desired, false)
            }
            InventoryCadence::Reconcile => {
                // Exploratory rotation: the slice selects into the free
                // slots plus a bounded number of evictable views, then only
                // as many victims as the selection actually needs are
                // evicted. Ordinary passes never reach this arm, so ticks
                // outside reconciliation still displace nothing. Retired-
                // but-held IDs admit nothing, so they are not free.
                let free_slots = max_scan_pids
                    .saturating_sub(self.views.len())
                    .saturating_sub(self.held_view_id_count());
                let evictable = self.exploratory_evictable_views();
                let evict_budget = evictable.len().min(self.scheduler.max_evictions_per_pass());
                let selected = self.reconcile_slice(pids, &known, free_slots + evict_budget);
                // Waiter-driven eviction: viewless enumerated waiters
                // (event-driven refresh requests with no view yet) count
                // as eviction demand even when the slice did not select
                // them, so a waiter outside the current slice still gains
                // room within a sweep instead of waiting for the cursor to
                // wrap all the way around. Demand is one slot per waiter
                // (never double-counting slice-selected waiters), bounded
                // by the eviction budget; cooling waiters sit out (their
                // bounded delay beats evict-rerequest churn), and no
                // waiter's own view is ever a victim (the classifier
                // shields requested pids).
                let selected_set: BTreeSet<u32> = selected.iter().copied().collect();
                let waiter_demand = pending
                    .iter()
                    .filter(|pid| {
                        !known.contains(*pid)
                            && !selected_set.contains(*pid)
                            && !self.scheduler.cooling_down(**pid)
                    })
                    .count();
                let need = selected
                    .len()
                    .saturating_add(waiter_demand)
                    .saturating_sub(free_slots)
                    .min(evict_budget);
                let victims: BTreeSet<ProcessViewId> = evictable.into_iter().take(need).collect();
                // Evicted pids leave the desired set with their views: they
                // were desired as retained views, and re-selecting them as
                // newcomers in the same tick would evict-and-readmit
                // without ever reaching the selected set. They rejoin
                // eligibility when their cooldown expires.
                let victim_pids: BTreeSet<u32> = victims
                    .iter()
                    .filter_map(|id| {
                        self.views
                            .iter()
                            .find(|view| view.id() == *id)
                            .map(|view| view.pid())
                    })
                    .collect();
                self.evict_exploratory_views(&victims);
                // Polling runs after eviction so victims are never polled.
                // `scope_pids` guarantees pid order for the poll cursor.
                self.queue_polling_rescans(pids);
                desired.extend(selected.iter().copied());
                desired.retain(|pid| !victim_pids.contains(pid));
                let fresh = desired.iter().filter(|pid| !known.contains(pid)).count();
                self.mark_deferral(
                    &subject,
                    scan_cap_deferral(enumerated.len(), fresh, max_scan_pids, true),
                );
                let cooling = self.scheduler.cooling_len();
                if cooling > 0 {
                    self.mark_deferral(
                        "live discovery rotation",
                        skip_dedup::DeferralReason::CoolingRotation { cooling },
                    );
                }
                (desired, !victims.is_empty())
            }
        }
    }

    /// One bounded reconciliation slice: re-read maps for the next slice of
    /// pids after the cursor (wrapping), stopping at the wall-time quantum.
    /// Retained views covered by the slice are generation-revalidated;
    /// eligible unscanned slice pids (cooling-down pids sit out) are
    /// rarity-ordered into the free view slots plus the bounded eviction
    /// allowance the caller folded in.
    /// Returns the selected new pids. The cursor advances past the last pid
    /// read; an incomplete slice publishes its exact coverage gap. Slice
    /// maps bytes are re-read every sweep, never served from a cache: only
    /// stable file-derived facts (pin-keyed ELF/inspection entries) are
    /// cached, never mappings or heap content.
    pub(in crate::discovery::engine) fn reconcile_slice(
        &mut self,
        pids: &[u32],
        known: &BTreeSet<u32>,
        free_slots: usize,
    ) -> Vec<u32> {
        let quantum_ns = self.scheduler.quantum_ns();
        let slice_pids = self.scheduler.slice_pids();
        let order = DiscoveryScheduler::rotated_after(pids, self.scheduler.cursor());
        let start = crate::attach::monotonic_ns();
        let mut slice = MapsSweep::default();
        let mut bufs = MapsReadBuffers::default();
        let mut revalidated = 0u64;
        let mut quantum_stopped = false;
        let mut clock_failed = start.is_none();
        let cold_deadline = std::time::Instant::now() + std::time::Duration::from_nanos(quantum_ns);
        for pid in order.into_iter().take(slice_pids) {
            let elapsed = match (start, crate::attach::monotonic_ns()) {
                (Some(start), Some(now)) => now.saturating_sub(start),
                // No clock, no unbounded slice: defer rather than run blind.
                _ => {
                    clock_failed = true;
                    quantum_ns
                }
            };
            if elapsed >= quantum_ns {
                quantum_stopped = true;
                break;
            }
            if known.contains(&pid)
                && self
                    .views
                    .iter()
                    .filter(|view| view.pid() == pid)
                    .all(|view| view.still_the_same())
            {
                revalidated = revalidated.saturating_add(1);
            }
            let result = std::fs::File::open(format!("/proc/{pid}/maps"))
                .map_err(|error| error.to_string())
                .and_then(|maps| {
                    read_maps_or_refuse_with_buffers(
                        maps,
                        &mut self.budget,
                        crate::attach::monotonic_ns,
                        &mut bufs,
                    )
                });
            slice.record(
                pid,
                complete_maps_snapshot(pid, result, &mut self.budget, cold_deadline),
            );
            self.scheduler.advance_cursor(pid);
        }
        let attempted = slice.attempted();
        let read = slice.read();
        let (slice, unavailable) = slice.into_selection();
        if let Some(skipped) = unavailable {
            self.mark_partial(&skipped.subject, &skipped.reason);
        }
        let enumerated = pids.len();
        if attempted < enumerated {
            let tail = if clock_failed {
                skip_dedup::ReconTail::ClockUnavailable
            } else if quantum_stopped {
                skip_dedup::ReconTail::QuantumExhausted
            } else {
                skip_dedup::ReconTail::Plain
            };
            let subject = scope_label(&self.scope);
            self.mark_deferral(
                &subject,
                skip_dedup::DeferralReason::Reconciliation {
                    read,
                    enumerated,
                    revalidated,
                    deferred: enumerated.saturating_sub(attempted),
                    tail,
                },
            );
        }
        // Cooling pids were read (and revalidated when retained) but sit
        // out selection until their cooldown expires, so rotation walks
        // forward instead of churning. Queued refresh requests for them
        // rejoin through the pending set in the caller. Cooled-but-stale
        // pids stay in the pool and sort behind never-evicted pids within
        // their rarity class (fairness tier), so every pid is covered.
        let pool: Vec<(u32, Vec<MapEntry>)> = slice
            .into_iter()
            .filter(|(pid, _)| !known.contains(pid) && !self.scheduler.cooling_down(*pid))
            .collect();
        let stale: BTreeSet<u32> = self.scheduler.stale_pids().into_iter().collect();
        select_rotation_candidates(&pool, free_slots, &stale)
    }

    /// Sentinel view ID for probationary scans (Lane-A P3): never
    /// allocated (the ID space ends at `max_scan_pids`), so a probationary
    /// view consumes no capture slot and registers nowhere. Only its
    /// scan-result emptiness is ever read; modules, pins and the ID itself
    /// are discarded.
    pub(in crate::discovery::engine) const PROBATIONARY_VIEW_ID: ProcessViewId =
        ProcessViewId(u32::MAX);

    /// Whether this ID names a real process generation. The reserved
    /// owners ([`Self::CARRIED_VIEW_ID`], [`Self::RUN_LEARNED_VIEW_ID`])
    /// and the probationary sentinel are their own typed identities:
    /// they name no generation, never a live or committed view (the
    /// probationary probe opens a transient scratch view under the
    /// sentinel and discards it after the probe), and they must never
    /// be compared as generations. Every currency set and every
    /// staleness check filters through this one predicate, so a stable
    /// reserved row can never read as a lost generation and refuse a
    /// checked-clean admission.
    pub(crate) fn is_process_generation_view(id: ProcessViewId) -> bool {
        id != Self::CARRIED_VIEW_ID
            && id != Self::RUN_LEARNED_VIEW_ID
            && id != Self::PROBATIONARY_VIEW_ID
    }

    /// Probationary provider probe for a pending newcomer with no view slot
    /// and no evictable view anywhere (Lane-A P3, the last resort). Opens
    /// the pid under the sentinel ID — a generation pin that consumes no
    /// capture slot — runs the standard newcomer scan through it, and
    /// reports whether a complete scan proved provider-freedom. The caller
    /// viewless-completes a proven-free request; a provider found, a
    /// refused/partial/truncated scan, an unreadable maps snapshot, an
    /// exited generation, or an exhausted budget all report unproven and
    /// the request defers exactly as before. Budgeted and charged as a deep
    /// scan; later EXECs renew the request's serial, so a torn read can
    /// never complete another generation's work. Returns the verdict plus
    /// the scan's skips.
    pub(in crate::discovery::engine) fn probe_newcomer_provider_free(
        &mut self,
        pid: u32,
    ) -> (bool, Vec<Skipped>) {
        let view = match ProcessView::open_with_budget(
            Self::PROBATIONARY_VIEW_ID,
            pid,
            &mut self.budget,
        ) {
            Ok(view) => view,
            Err(_) => return (false, Vec::new()),
        };
        if !view.still_the_same() {
            return (false, Vec::new());
        }
        let broad_admit = self.selection.broad_admit;
        // The probationary probe files nothing: proven pins stay as
        // `ProvedEntry`s in a dropped-at-return scratch that builds no
        // entries and inserts no rows. Modules and completeness still
        // flow for the provider-freedom verdict below.
        let cancel = self.cancel_flag.as_deref();
        // The scan takes this mark on entry (see the initial scan).
        let held_pid = view.pid();
        self.budget
            .set_scan_view_held(self.member_stops.held.contains_key(&held_pid));
        let (scan_result, counters) = Self::scan_retained_view(
            &view,
            &self.module_hints,
            &self.hooks,
            &mut self.budget,
            broad_admit,
            &mut self.stage_timings,
            &mut self.teardown_deferral,
            cancel,
            None,
            Filing::Scratch,
        );
        // 6.14 Option B: learn the probationary generation's executable.
        elf_needed::learn_view_exe(&mut self.extensive, &view);
        self.turnover.deep_scans = self.turnover.deep_scans.saturating_add(1);
        let skipped = self.absorb_scan_counters(counters);
        match scan_result {
            // The completeness flag is load-bearing: a refused, partial or
            // truncated scan yields empty modules without proving anything.
            Ok((modules, _pins, complete)) => (complete && modules.is_empty(), skipped),
            Err(_) => (false, skipped),
        }
    }

    /// Admits one tick's newcomer window: opens, scans, and stages each
    /// admitted pid as an inventory new view. The tick quantum stops
    /// admissions before another scan — the current pid and the rest defer
    /// with their requests retained, never dropped. Both windows interleave
    /// their pending classes — free slots split fresh from backlog under
    /// two cursors, scarce slots split pending fresh from pending backlog
    /// under one and append rotation after both — so a truncated attempt
    /// round defers pending proportionally while rotation waits, and the
    /// backlog keeps progressing under a steady flood. `ledger` carries
    /// the window's classification for the owed ledger. At view capacity
    /// a pressure-selected pid evicts
    /// one guarded exploratory view and retries (Lane-A P1); as the last
    /// resort, a still-unhoused pending newcomer with no evictable view
    /// anywhere completes without a view when a complete probationary scan
    /// proves provider-freedom (Lane-A P3). Returns the staged new views,
    /// the pids to keep queued (failures and deferrals alike), and the
    /// tick's skips. Extracted verbatim from the inventory tick so an
    /// injected clock can expire mid-path; production behavior is unchanged.
    /// Mark a fresh-class pid that was windowed but never attempted to
    /// keep fresh priority on the next scarce tick. The ledger names the
    /// backlog and rotation classes; every other windowed pid was
    /// fresh-class (rotation pids hold no request anyway). Used on every
    /// early exit from the admission window (quantum expiry, capacity
    /// exhaustion) so no exit path silently demotes an unattempted
    /// fresh request by arrival age alone.
    pub(in crate::discovery::engine) fn mark_unattempted_fresh(
        &mut self,
        pid: u32,
        ledger: &AdmissionLedger,
    ) {
        let backlog_or_rotation = match ledger {
            AdmissionLedger::Free { backlog } => backlog.contains(&pid),
            AdmissionLedger::Scarce { backlog, rotation } => {
                backlog.contains(&pid) || rotation.contains(&pid)
            }
        };
        if !backlog_or_rotation
            && let Some(request) = self.refresh_queue.get_mut(&pid)
            && !request.fresh_carry_spent
        {
            request.deferred_fresh = true;
        }
    }

    /// Members fully scanned into retained views by [`Engine::discover`]:
    /// the count the carved-out `--cgroup` empty line names. Read at the
    /// empty-plan site only — later ticks admit and retire views.
    pub(crate) fn scanned_view_count(&self) -> usize {
        self.views.len()
    }

    /// Deep-scan executions driven by discovery and inventory (the E06
    /// oracle alongside maps bytes).
    pub fn deep_scans(&self) -> u64 {
        self.turnover.deep_scans
    }

    /// Batch-tail publications executed vs skipped as provably redundant.
    /// Current scan-discovered modules reconciled against the
    /// aggregated per-view pins (DEMO-4 scan mint). `self.modules`
    /// is the creation-time snapshot `rebuild_discovered` froze;
    /// in a live `--system` capture it stays empty while passes
    /// maintain `scan_inputs`, so consumers that need *current*
    /// scanned tables read them here, through the same
    /// aggregation + overlay canonicalization + binding steps
    /// `rebuild_discovered` uses.
    pub(crate) fn scan_reconciled_snapshot(&self) -> (Vec<ReconciledModule>, PinnedObjects) {
        let mut scan_modules = Vec::new();
        for input in self.scan_inputs.values() {
            scan_modules.extend(input.modules.clone());
        }
        let (mut pinned, _aggregation_skips) =
            PinnedObjects::aggregate_views(self.scan_inputs.values().map(|input| &input.pins));
        let _ = canonicalize_scanned_overlays(&mut pinned);
        let (modules, _binding_skips) = bind_scanned_modules(&scan_modules, &mut pinned);
        (modules, pinned)
    }
}
