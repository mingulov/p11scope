//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/views.rs

use super::*;

impl Engine {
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
            Filing::Acquire(&mut self.handles.handle_table, DeferredReason::Trusted),
        )
    }

    pub(in crate::discovery::engine) fn admit_inventory_new_views(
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
        let admitted = Self::order_handles_deferred_first(admitted, &self.handles.handles_deferred);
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
        self.handles.handle_table.prune(usize::MAX);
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
                    self.newcomer.newcomer_first_seen.remove(&staged_pid);
                    self.newcomer.newcomer_counted.remove(&staged_pid);
                    self.turnover.probationary_completions =
                        self.turnover.probationary_completions.saturating_add(1);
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
                self.handles.handle_table.len(),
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
                            self.newcomer.newcomer_first_seen.remove(&pid);
                            self.newcomer.newcomer_counted.remove(&pid);
                            self.turnover.probationary_completions =
                                self.turnover.probationary_completions.saturating_add(1);
                            continue;
                        }
                    }
                    // No-victim stall: ordinary relief cannot free a slot
                    // (no evictable view anywhere), so this live waiter's
                    // queue wait is named instead of silent. An exit race
                    // proves nothing waited and stays on the dead path;
                    // pressure service passes keep their episode accounting.
                    if self.pressure.pressure_selected.is_none()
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
            let broad_admit = self.selection.broad_admit;
            // The pin loop files through the single `acquire()`, so one
            // scan can no longer retain past the cap; shares file no
            // new row.
            let admits_before = self.handles.handle_table.stats().admits;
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
                Filing::Acquire(&mut self.handles.handle_table, DeferredReason::Live),
            );
            // 6.14 Option B: learn the newcomer's executable path.
            elf_needed::learn_view_exe(&mut self.extensive, &view);
            self.turnover.deep_scans = self.turnover.deep_scans.saturating_add(1);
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
                        tick.note_opened_n(
                            self.handles.handle_table.stats().admits - admits_before,
                        );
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
    pub(in crate::discovery::engine) fn release_unadmitted_views(
        &mut self,
        views: Vec<InventoryNewView>,
    ) {
        for (view, _, _) in views {
            let id = view.id();
            let still_named = self.modules.iter().any(|module| module.scanned.view == id)
                || self.pinned.view_claims(id).is_some()
                || self.retire.retirement_intents.contains_key(&id);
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
        self.retire.names_inspected.get()
    }

    /// Newcomer queue-age evidence with pending counts sampled at `now_ns`
    /// (the caller's clock poll, scheduler style; `None` samples pending
    /// ages unknown). Admissions and drops are cumulative; pending and the
    /// oldest pending age describe this instant.
    pub fn newcomer_stats(&self, now_ns: Option<u64>) -> crate::timing::NewcomerStats {
        let mut stats = self.newcomer.newcomer_ages.clone();
        // Pending is the union of the two queues: a diff newcomer with a
        // queued refresh waits once, not twice.
        // A mark whose exit already drained is a gone generation, kept only
        // until its pid leaves the scope: it is not pending.
        let pending_mark =
            |pid: &u32| self.newcomer.newcomer_counted.get(pid) != Some(&NewcomerGapCount::Exit);
        let mut pending = self
            .newcomer
            .newcomer_first_seen
            .keys()
            .filter(|pid| pending_mark(pid))
            .count() as u64;
        for pid in self.refresh_queue.keys() {
            if !(self.newcomer.newcomer_first_seen.contains_key(pid) && pending_mark(pid)) {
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
                self.newcomer
                    .newcomer_first_seen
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
