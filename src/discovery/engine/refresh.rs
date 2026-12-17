//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    /// Escalation for a dropped tick: while drops stay rare the
    /// serviced requests stay queued for retry (transient recovery);
    /// once drops run consecutively past `DROPPED_PASS_RETAIN_LIMIT`,
    /// complete the serviced-but-unfailed requests through the normal
    /// failed-refresh path so later ticks serve other work instead of
    /// re-feeding the same poisoned inputs. Already-failed pids stay
    /// queued for retry either way.
    pub(super) fn complete_serviced_after_repeated_drops(
        &mut self,
        serviced: &BTreeMap<u32, u64>,
        failed: &BTreeSet<u32>,
    ) {
        if self.consecutive_dropped_passes > DROPPED_PASS_RETAIN_LIMIT {
            // Test-only provenance: this completion sheds requests
            // whose inventory transaction failed, so the ledger must
            // not mistake it for service.
            #[cfg(test)]
            self.refresh_queue.mark_next_complete_escalated_for_test();
            self.complete_refresh_requests(serviced, failed);
        }
    }

    /// Ensure retry/setup work is queued without renewing a later consumed
    /// request or counting an unperformed retry as another dropped record.
    /// `None` keeps the original arrival clock-unknown.
    pub(super) fn request_refresh(&mut self, pid: u32, now_ns: Option<u64>) -> bool {
        let accepted = self.request_refresh_with(pid, now_ns, false, None, None);
        if !accepted {
            // A retained owner's skipped setup/replacement must remain owed
            // when the PID queue cannot accept it. The existing bounded
            // retirement-intent replay waits for capacity before finishing
            // ExecRefresh. Stronger existing retirement causes still win.
            for view in self.views.iter().filter(|view| view.pid() == pid) {
                self.retirement_intents
                    .entry(view.id())
                    .and_modify(|cause| *cause = cause.merge(RetirementCause::ExecRefresh))
                    .or_insert(RetirementCause::ExecRefresh);
            }
        }
        accepted
    }

    /// Each consumed record renews pending intent while keeping its first
    /// arrival mark. A refusal at a full queue defers only when a later pass
    /// services the member; otherwise it files explicit loss evidence
    /// (`refused_refresh_retryable`). Test-only: production intake passes
    /// the record hook through [`Self::request_refresh_consumed_for_record`].
    #[cfg(test)]
    pub(super) fn request_refresh_consumed(&mut self, pid: u32, now_ns: Option<u64>) -> bool {
        self.request_refresh_with(pid, now_ns, true, None, None)
    }

    /// A consumed record's refresh with its kernel hook clock: a later
    /// pass retries the member only while its generation may still own
    /// the pid — a recorded exit at or after the hook proves reuse
    /// (`refused_refresh_retryable`). A zero hook is unknown, never proof.
    pub(super) fn request_refresh_consumed_for_record(
        &mut self,
        pid: u32,
        now_ns: Option<u64>,
        hook_ts_ns: u64,
    ) -> bool {
        let hook = (hook_ts_ns != 0).then_some(hook_ts_ns);
        self.request_refresh_with(pid, now_ns, true, None, hook)
    }

    /// The lifecycle matcher already identified this record's retained
    /// owner. Keep that identity when an original pin now proves exit:
    /// the late record still belongs to the ended group, not a replacement.
    /// Test-only hookless form of
    /// [`Self::request_refresh_consumed_for_matched`]: production
    /// matched intake always passes the record hook.
    #[cfg(test)]
    pub(super) fn request_refresh_consumed_for_view(
        &mut self,
        pid: u32,
        now_ns: Option<u64>,
        owner: ProcessViewId,
    ) -> bool {
        self.request_refresh_consumed_for_matched(pid, now_ns, owner, 0)
    }

    /// A lifecycle-matched record's refresh: the matched owner plus the
    /// record's kernel hook clock. The waiter proof checks the exact
    /// owner (never a same-pid sibling) and always runs the exit-order
    /// check. A zero hook is unknown, never proof.
    pub(super) fn request_refresh_consumed_for_matched(
        &mut self,
        pid: u32,
        now_ns: Option<u64>,
        owner: ProcessViewId,
        hook_ts_ns: u64,
    ) -> bool {
        let hook = (hook_ts_ns != 0).then_some(hook_ts_ns);
        self.request_refresh_with(pid, now_ns, true, Some(owner), hook)
    }
    pub(super) fn request_refresh_with(
        &mut self,
        pid: u32,
        now_ns: Option<u64>,
        consumed: bool,
        owner: Option<ProcessViewId>,
        record_hook_ts_ns: Option<u64>,
    ) -> bool {
        let collected_finish = self.collected_finish_actions.is_some();
        // The waiter proof is owed only when relief or refusal can run
        // (a full queue without an entry): idempotent retries and roomy
        // accepts cost no liveness read. Collected finish consumes no
        // proof (the queue returns before relief and the refusal arm
        // short-circuits to loss), so it spends none either.
        let waiter_proof = (!collected_finish
            && self.refresh_queue.get(&pid).is_none()
            && self.refresh_queue.len() >= MAX_PENDING_REFRESH)
            .then(|| self.waiter_proof(pid, owner, record_hook_ts_ns));
        match self.refresh_queue.request(
            pid,
            now_ns,
            consumed,
            owner,
            &self.views,
            collected_finish,
            waiter_proof,
        ) {
            RefreshIntake::Accepted {
                serial,
                owner,
                inserted,
            } => {
                if inserted
                    && let Some(owner) = owner
                    && let Some(marker) = self.exec_rearm_views.get_mut(&owner)
                {
                    *marker = Some(serial);
                }
                true
            }
            RefreshIntake::QueueFull { consumed } => {
                // Overflow defers only when a later pass really services
                // the member: a live retained view keeps its owed refresh,
                // and a live in-scope pid is re-listed by the pass cursor
                // (admission owner 2). Those overflows are unfinished, not
                // lost. A consumed record whose member no later pass can
                // reach — the pid is gone, or the collected finish runs no
                // service pass — is dropped work: count it as v0.7.1 did
                // (truncation, the newcomer's dropped age, the live-loss
                // row), never as unfinished (run-path audit R2).
                if consumed && !self.refused_refresh_retryable(pid, owner, record_hook_ts_ns) {
                    self.discovery_truncated = self.discovery_truncated.saturating_add(1);
                    // Diff-first arrivals retain their known dropped age.
                    let seen = self.newcomer_first_seen.get(&pid).copied().flatten();
                    self.newcomer_ages
                        .note_dropped(newcomer_age_ms(seen, now_ns));
                    self.mark_live_loss("live discovery refresh", REFRESH_QUEUE_DROPPED_REASON);
                    return false;
                }
                // Consumed and retry overflows keep their distinct rows.
                self.mark_partial(
                    "live discovery refresh",
                    if consumed {
                        "refresh requests exceeded the bounded pending queue; work remains unfinished"
                    } else {
                        "refresh retry exceeded the bounded pending queue; work remains unfinished"
                    },
                );
                false
            }
            RefreshIntake::SerialsExhausted {
                consumed,
                existing_first_seen,
            } => {
                if consumed {
                    self.discovery_truncated = self.discovery_truncated.saturating_add(1);
                    let refresh_seen = existing_first_seen;
                    let diff_seen = self.newcomer_first_seen.get(&pid).copied().flatten();
                    let seen = match (refresh_seen, diff_seen) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (Some(a), None) | (None, Some(a)) => Some(a),
                        (None, None) => None,
                    };
                    self.newcomer_ages
                        .note_dropped(newcomer_age_ms(seen, now_ns));
                    self.mark_live_loss(
                        "live discovery refresh",
                        "refresh request serials were exhausted; a consumed request was refused",
                    );
                } else {
                    self.mark_partial(
                        "live discovery refresh",
                        "refresh request serials were exhausted; retry work remains unfinished",
                    );
                }
                false
            }
        }
    }

    /// The generation proof a refresh waiter carries: relief admits a waiter, and refusal defers
    /// it, only on a live proof. An exact retained owner is pin-checked itself (its pid, start
    /// time, and generation binding come from its own pin): a dead or missing owner is never
    /// rescued by a same-pid sibling, and a pin-live owner wins even over a contradictory exit —
    /// but only on a generation-strong (pidfd-backed) pin, which is death-sensitive; a weak
    /// start-time-only pin cannot prove a generation alive (an unreaped zombie still matches), so a
    /// recorded exit of the exact identity always wins over it. The view id must name this pid. The
    /// exit-order check always runs, and for pid-wide (viewless or missing-owner) work it decides
    /// before view liveness, so a live sibling satisfies only work no exit orders away from it. A
    /// bare pid or a dead view is not a waiter.
    pub(super) fn waiter_proof(
        &self,
        pid: u32,
        owner: Option<ProcessViewId>,
        record_hook_ts_ns: Option<u64>,
    ) -> crate::discovery::refresh_queue::WaiterProof {
        use crate::discovery::refresh_queue::WaiterProof;
        let exit_proven =
            record_hook_ts_ns.is_some_and(|hook| self.recorded_exit_at_or_after(pid, hook));
        if let Some(id) = owner {
            match self
                .views
                .iter()
                .find(|view| view.id() == id && view.pid() == pid)
            {
                Some(view) if view.still_the_same() => {
                    if exit_proven && !view.retained_pin().has_pidfd() {
                        return WaiterProof::EndedGeneration;
                    }
                    return WaiterProof::LiveView;
                }
                Some(_) if exit_proven => return WaiterProof::EndedGeneration,
                Some(_) => return WaiterProof::DeadView,
                None => {}
            }
        }
        if !self.views.iter().any(|view| view.pid() == pid)
            && !self.proc_root.join(pid.to_string()).exists()
        {
            return WaiterProof::Gone;
        }
        if exit_proven {
            return WaiterProof::EndedGeneration;
        }
        if self
            .views
            .iter()
            .any(|view| view.pid() == pid && view.still_the_same())
        {
            WaiterProof::LiveView
        } else if self.views.iter().any(|view| view.pid() == pid) {
            WaiterProof::DeadView
        } else {
            WaiterProof::LivePid
        }
    }

    /// Whether a refresh refused at a full queue is retried by a later
    /// pass without a fresh record: some later service pass must run (not
    /// the collected finish), and the member must still be reachable —
    /// a live waiter proof. Fail-closed: anything else is dropped work.
    pub(super) fn refused_refresh_retryable(
        &self,
        pid: u32,
        owner: Option<ProcessViewId>,
        record_hook_ts_ns: Option<u64>,
    ) -> bool {
        self.collected_finish_actions.is_none()
            && self.waiter_proof(pid, owner, record_hook_ts_ns).is_live()
    }
    pub(super) fn clear_refresh_for_view(&mut self, view: ProcessViewId, pid: u32) {
        self.refresh_queue.clear_for_view(view, pid);
    }
    pub(super) fn refresh_request_snapshot(&self) -> BTreeMap<u32, u64> {
        self.refresh_queue.snapshot()
    }
    pub(super) fn complete_refresh_requests(
        &mut self,
        serviced: &BTreeMap<u32, u64>,
        failed: &BTreeSet<u32>,
    ) {
        self.refresh_queue.complete(serviced, failed);
    }

    /// Requests a refresh for the retained, still-current owners of a skipped replacement's
    /// deactivated slots. A replacement skipped before its links attach — the precheck's `None` arm
    /// (A1) or the `else` branch when additions already closed or the attach phase lost a
    /// generation (#1) — leaves the surviving owner's endpoints deactivated with their old links
    /// detached; a retained owner that is neither stale nor newcomer would otherwise never be
    /// rescanned. The next tick rebuilds and re-attaches them through the normal path — still no
    /// active-without-link window — and consumes the request, so one event re-requests exactly
    /// once.
    pub(super) fn request_replaced_owner_refresh(&mut self, candidate: &LiveCandidate) {
        let mut owners = BTreeSet::new();
        for slot in &candidate.delta.replace {
            for module in &slot.module_ids {
                let object = candidate
                    .plan
                    .modules
                    .iter()
                    .find(|summary| summary.id == *module)
                    .map(|summary| summary.object);
                let Some(object) = object else {
                    continue;
                };
                owners.extend(
                    candidate
                        .modules
                        .iter()
                        .filter(|reconciled| reconciled.object == object)
                        .map(|reconciled| reconciled.scanned.view),
                );
            }
        }
        let pids: Vec<_> = owners
            .iter()
            .filter_map(|view| {
                self.views
                    .iter()
                    .find(|retained| retained.id() == *view && retained.still_the_same())
                    .map(ProcessView::pid)
            })
            .collect();
        for pid in pids {
            self.request_refresh(pid, crate::attach::monotonic_ns());
        }
    }

    /// Rebuilds [`Self::held_view_ids`] and [`Self::named_view_ids`]
    /// from committed state: every view a committed row names, and every
    /// retired ID among them. Runs once per commit (linear in modules
    /// plus retired IDs, beside the rebuild that already costs that);
    /// releases and allocations maintain the held set incrementally
    /// from the named set, and every other reader takes the count O(1).
    pub(super) fn refresh_held_view_ids(&mut self) {
        let named: BTreeSet<u32> = self
            .modules
            .iter()
            .map(|module| module.scanned.view.0)
            .collect();
        self.held_view_ids = self
            .retired_view_ids
            .iter()
            .copied()
            .filter(|id| named.contains(id))
            .collect();
        self.named_view_ids = named;
        // A new commit epoch: committed modules/views changed, so the
        // cached carrier-drop verdict no longer qualifies.
        self.carried_drop_cache = None;
    }

    /// Withholds fresh attach work a declined view solely owns. A declined
    /// view is retained but unproven: its pins and modules ride the final
    /// candidate unchanged, and the currency exemption lets that unchanged
    /// coverage commit — but a previously failed endpoint retrying as
    /// `delta.new` (or `delta.replace`) must wait for a proven generation
    /// instead of attaching behind the exemption. Ownership keys on
    /// contribution to the EXACT endpoint: the planner merges one provider
    /// object into one module, so an object-level check would let a healthy
    /// view scanning the same provider authorize an endpoint its tables
    /// never contained. Withheld targets leave the delta and stay
    /// deactivated (their keys leave the index), so the next proven tick
    /// retries them through the ordinary path; newly allocated cells are
    /// excised rather than kept, so repeated deferral ticks do not
    /// consume lifetime slot capacity. A target with any live provider —
    /// a non-declined reconciled view contributing the exact endpoint, or
    /// no scanned provider at all (manifest-only) — is untouched.
    pub(super) fn withhold_declined_retry_targets(
        &mut self,
        candidate: &mut LiveCandidate,
        declined: &BTreeSet<ProcessViewId>,
    ) {
        if declined.is_empty() {
            return;
        }
        let mut exact_providers: BTreeMap<(PinnedObjectId, u64), BTreeSet<ProcessViewId>> =
            BTreeMap::new();
        for module in &candidate.modules {
            for (table, objects) in module.scanned.tables.iter().zip(&module.entry_objects) {
                for (entry, object) in table.entries.iter().zip(objects) {
                    exact_providers
                        .entry((*object, entry.file_offset))
                        .or_default()
                        .insert(module.scanned.view);
                }
            }
        }
        let solely_declined = |slot: &plan::Slot| {
            exact_providers
                .get(&(slot.object, slot.file_offset))
                .is_some_and(|providers| {
                    !providers.is_empty() && providers.iter().all(|view| declined.contains(view))
                })
        };
        let withheld: BTreeSet<u32> = candidate
            .delta
            .new
            .iter()
            .chain(&candidate.delta.replace)
            .filter(|slot| solely_declined(slot))
            .map(|slot| slot.index)
            .collect();
        if withheld.is_empty() {
            return;
        }
        // Withholding deactivates and excises cells a rebuild would derive,
        // so committing this candidate no longer installs rebuild output.
        self.plan_rebuild_stable = false;
        candidate
            .delta
            .new
            .retain(|slot| !withheld.contains(&slot.index));
        candidate
            .delta
            .replace
            .retain(|slot| !withheld.contains(&slot.index));
        for index in &withheld {
            candidate.plan.deactivate(*index);
        }
        // A withheld `delta.new` cell was allocated by this candidate and
        // never linked: excise it so repeated deferral ticks do not burn
        // the capture-lifetime slot budget. Pre-existing (`replace`)
        // cells stay deactivated in place; every withheld endpoint retries
        // through the ordinary path on the next proven tick.
        let old_to_new = candidate
            .plan
            .excise_unlinked_tail_cells(self.plan.slots.len(), &withheld);
        for slot in candidate
            .delta
            .new
            .iter_mut()
            .chain(&mut candidate.delta.replace)
            .chain(&mut candidate.delta.retire)
        {
            let new = old_to_new
                .get(slot.index as usize)
                .copied()
                .unwrap_or(u32::MAX);
            debug_assert!(
                new != u32::MAX,
                "a surviving delta slot is never an excised cell"
            );
            if new != u32::MAX {
                slot.index = new;
            }
        }
        self.mark_partial(
            "live discovery attach",
            "a declined view's fresh attach targets were withheld for a proven generation",
        );
    }

    /// One inventory tick. Every process view the tick opens waits in
    /// `new_views` until an accepted candidate moves it into `self.views`,
    /// and the tick has many earlier ways out: preflight refusals, stale
    /// generations, queued retirements, a refused apply, and every `?`.
    /// Whatever is still waiting when the tick returns was never admitted;
    /// it is settled here, once, whichever exit was taken (U-11).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn refresh_inventory(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        records: &mut Vec<QueuedDiscoveryRecord>,
        pending_views: &mut PendingViewRetirements,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
        tick_now: &mut TickClock<'_>,
    ) -> Result<bool> {
        if self.module_only_active() {
            // Module-only runs no scope walk and admits no newcomers by
            // enumeration; discovery records are drained and dropped by
            // the batch gate, and this tick is their second line.
            return Ok(false);
        }
        #[cfg(feature = "h6-reexec-diagnostic")]
        let diagnostic_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::Refresh,
                [
                    Some(self.refresh_queue.len() as u64),
                    Some(self.exec_rearm_views.len() as u64),
                    None,
                    None,
                ],
            )
        });
        let mut new_views = Vec::new();
        self.inventory_passes = self.inventory_passes.saturating_add(1);
        // One shared teardown-deferral budget for this tick: at most 1 s of
        // teardown waiting in total across every scan the tick runs.
        self.begin_teardown_pass();
        // Fix7: the handle baseline for the end-of-tick
        // release observation — only while a handles-deferred retry
        // pends, so idle ticks pay one `is_empty` for the whole round.
        let handle_baseline = if self.handles_deferred.is_empty() {
            None
        } else {
            self.handle_table.prune(usize::MAX);
            Some((self.handle_table.len(), self.views.len()))
        };
        self.in_refresh_tick = true;
        let result = self.refresh_inventory_inner(
            session,
            additions_allowed,
            records,
            pending_views,
            collect,
            closure,
            &mut new_views,
            tick_now,
        );
        self.in_refresh_tick = false;
        self.release_unadmitted_views(new_views);
        // Fix7: a release observed while a retry pends owes
        // the next round immediately — after the unadmitted drops, so
        // their freed pins count as the release they are.
        if let Some((held_before, views_before)) = handle_baseline {
            self.note_tick_handle_release(held_before, views_before);
        }
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = diagnostic_span {
            span.finish_result(&result);
        }
        // The learned-staging latch clears only where a candidate was
        // accepted (`apply_candidate`), never on an early `Ok` (pending
        // global retirement, idle or dropped tick).
        result
    }

    /// The tick itself. `refresh_inventory` owns `new_views` across its exits.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn refresh_inventory_inner(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        records: &mut Vec<QueuedDiscoveryRecord>,
        pending_views: &mut PendingViewRetirements,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
        new_views: &mut Vec<InventoryNewView>,
        tick_now: &mut TickClock<'_>,
    ) -> Result<bool> {
        self.inventory_tick_serial = self.inventory_tick_serial.wrapping_add(1);
        if !self.owned_incomplete_scans.is_empty() || !self.owned_table_gap_scans.is_empty() {
            let retained: BTreeSet<ProcessViewId> =
                self.views.iter().map(ProcessView::id).collect();
            self.owned_incomplete_scans
                .retain(|view, _| retained.contains(view));
            self.owned_table_gap_scans
                .retain(|view, _| retained.contains(view));
        }
        if self.poll_global_retirement_barrier(session).is_some() {
            closure.fail();
            return Ok(false);
        }
        // Views whose export work this pass skipped, booked by the helper
        // shared with startup attach. Declared ahead of the stride: the
        // stride's own export outcomes land here too.
        let mut export_incomplete = BTreeSet::new();
        // Option 2: one bounded resume-arm stride first, so arming gets
        // its share of every pass — including passes that bail below
        // (named-pid with no request) — and the remainder resumes next
        // pass. Every early return past here propagates stride_changed and
        // requests the views whose export work the stride skipped
        // (`stride_early_return`): none of them reaches the tail's retry.
        let stride_changed = self.serve_resume_arm_stride(
            session,
            additions_allowed,
            pending_views,
            closure,
            &mut export_incomplete,
        )?;
        // An owed getter pass needs no rescan, so it must not wait for one:
        // a quiet tick (no request, nothing new or removed) returns before
        // the export loop below, and a named-pid capture with no request
        // returns earlier still. Pay the debt first, every tick.
        if !self.getter_pass_owed.is_empty() && *additions_allowed {
            let mut getter_incomplete = BTreeSet::new();
            self.run_owed_getter_passes(
                session,
                additions_allowed,
                pending_views,
                closure,
                &mut getter_incomplete,
            );
            // A skipped pass (a refused maps read, a closed cycle) is
            // requested like the tick's skipped export work.
            self.request_skipped_export_views(&getter_incomplete);
            if !pending_views.is_empty() {
                let _ = self.process_discovery_records(
                    session,
                    records,
                    pending_views,
                    additions_allowed,
                    collect,
                    closure,
                )?;
            }
        }
        if matches!(self.scope, Scope::Pid(_)) {
            let mut stale: BTreeSet<_> = self
                .views
                .iter()
                .filter(|view| !view.still_the_same())
                .map(ProcessView::id)
                .collect();
            // `still_the_same()` is false for a generation that was lost and
            // for one that merely ended. An already-recorded `ExpectedRemoval`
            // intent settles it, but the `LEADER_EXIT` record that records one
            // is still in the ring while the retained pin is already readable —
            // so ask the pin too, the same stronger authority `queue_retirement`
            // uses. Loss stays loss whenever exit cannot be proven.
            let expected: Vec<_> = stale
                .iter()
                .copied()
                .filter(|view| {
                    self.retirement_intents.get(view) == Some(&RetirementCause::ExpectedRemoval)
                        || self.original_exited(*view)
                })
                .collect();
            for view in expected {
                stale.remove(&view);
                self.queue_retirement(view, RetirementCause::ExpectedRemoval, pending_views);
            }
            if !pending_views.is_empty() {
                let _ = self.process_discovery_records(
                    session,
                    records,
                    pending_views,
                    additions_allowed,
                    collect,
                    closure,
                )?;
            }
            // A settled expected removal whose follow-up bookkeeping
            // (ended-pid proof, loader ids, parked records) is still
            // draining: the arm proves the named exit, so the empty view
            // set is the expected end, not a vanished generation. Record
            // processing already ran this batch and runs every batch, so
            // drainage — and the latch — proceed; refresh itself has no
            // views to refresh. Without this, the first pass after the
            // settling batch bails "no longer retained", and a
            // short-lived `run` child exits 1 after writing its report.
            if self.views.is_empty()
                && (self.expected_target_exit || self.expected_target_exit_pending.is_some())
            {
                return Ok(self.stride_early_return(
                    stride_changed,
                    *additions_allowed,
                    &export_incomplete,
                ));
            }
            if !stale.is_empty() {
                self.queue_stale_views(&stale, pending_views);
                // Queueing declines contradicted/unprovable reports
                // (deferred with a partial mark, never lost); only an
                // actually recorded loss fails the named capture. An exit
                // that won the race after the initial check above queues
                // an accepted expected removal here, and an empty-ring
                // batch never reaches the record tail below — so settle
                // whatever queueing accepted before returning, or a
                // terminal drain finishes with the retirement queued.
                let loss_recorded = stale.iter().any(|view| {
                    self.retirement_intents.get(view) == Some(&RetirementCause::GenerationLost)
                });
                if !pending_views.is_empty() {
                    let _ = self.process_discovery_records(
                        session,
                        records,
                        pending_views,
                        additions_allowed,
                        collect,
                        closure,
                    )?;
                }
                if loss_recorded {
                    bail!("the named process generation changed during capture");
                }
                if self.views.is_empty() {
                    // Settling an accepted removal retired the last view:
                    // when the exit finalized this is the ordinary end of
                    // the capture, otherwise the next pass re-checks (a
                    // parked record may still finalize it). Either way this
                    // pass made its progress; the "no longer retained" bail
                    // below stays reserved for views that vanished without
                    // any retirement settling here.
                    return Ok(self.stride_early_return(
                        stride_changed,
                        *additions_allowed,
                        &export_incomplete,
                    ));
                }
            }
            if self.views.is_empty() {
                bail!("the named process generation is no longer retained");
            }
            if self.refresh_queue.is_empty() {
                return Ok(self.stride_early_return(
                    stride_changed,
                    *additions_allowed,
                    &export_incomplete,
                ));
            }
        }
        let enumerate_start = crate::attach::monotonic_ns();
        let (pids, mut skipped) = scope_pids(&self.scope);
        // The walk read every scope member (above the view cap too): only
        // such a walk proves a held pid left or was reused.
        let walk_complete = skipped.is_empty();
        let enumerate_end = crate::attach::monotonic_ns();
        let max_scan_pids = self.max_scan_pids;
        // Kernel threads never call providers: the live tick desires user
        // processes only, mirroring initial discovery (`discover_plan`). A
        // desired kthread would mark as a newcomer, defer the admission
        // window with a skip, and gap on admission — phantom loss on every
        // quiet host (public-cli metrics+system). The filter feeds the
        // desired set and the cap only: `live` below keeps the unfiltered
        // enumeration, so the scope walk still proves listed kernel threads
        // and their exits keep skipping the descendant-gap ledger. A named
        // capture still serves its exact pid. A selected transaction serves
        // its pid only while the user-process enumeration still lists it: a
        // positively identified kernel thread is never reinserted, and its
        // request resolves or stays queued through the serial/owner rules.
        let named = matches!(self.scope, Scope::Pid(_));
        let desired_pids = if named {
            pids.clone()
        } else {
            // Cached across refreshes (§8.2): one directory mtime per
            // pid instead of a stat re-read each, re-classifying from
            // the fresh stat on any guard change, with identical
            // fail-closed semantics.
            self.cached_user_process_pids(&pids)
        };
        let membership_complete = skipped.is_empty() && desired_pids.len() <= max_scan_pids;
        let enumerated = desired_pids.len();
        let over_cap = enumerated > max_scan_pids;
        // Staleness tracks the live scope: departed pids prune every tick,
        // which is what bounds the map (a reappearing pid is PID reuse, a
        // new generation, correctly fresh).
        let live: BTreeSet<u32> = pids.iter().copied().collect();
        self.scheduler.prune_stale_to_enumerated(&live);
        // Fix7: departed handles-deferred pids owe no
        // retry — prune beside the scheduler's own stale set, so the
        // map never outgrows the live scope.
        self.handles_deferred.retain(|pid, _| live.contains(pid));
        self.note_scope_walk(&live, enumerate_start, enumerate_end);
        // Ordinary ticks never sweep maps: over the cap the scheduler serves
        // queued event-driven work plus a fairness-rotation window, and only
        // the slower reconciliation pass re-reads one bounded slice (Task
        // 3.1b). Under the cap selection is the identity, so no sweep runs
        // there; over the cap membership is not authoritative, so narrowing
        // `desired` only narrows which new pids get deep-scanned. A zero cap
        // short-circuits to empty: selection could only ever take nothing,
        // so the sweep reads are skipped outright.
        let (desired, reconcile_evicted): (BTreeSet<_>, bool) =
            if let Some(selected) = self.pressure_selected {
                // Selected transaction: serve only the selected pid. No polling
                // round, no over-cap reconcile turn, no sweep: the pass neither
                // reads maps beyond this enumeration nor advances any scheduler
                // cursor of its own (H1 accounting is checkpointed around it).
                // At view capacity the selected pid still makes its own room —
                // one guarded exploratory eviction, else a probationary probe —
                // both scoped to the selection inside newcomer admission. The
                // selection must survive the user-process filter: a listed
                // kernel thread stays unserved, like a selection never listed.
                if desired_pids.contains(&selected.pid) {
                    (BTreeSet::from([selected.pid]), false)
                } else {
                    (BTreeSet::new(), false)
                }
            } else if max_scan_pids == 0 {
                (BTreeSet::new(), false)
            } else if desired_pids.len() > max_scan_pids {
                self.select_over_cap_desired(&desired_pids)
            } else {
                // Under-cap polling round, every fourth under-cap tick: retained
                // exploratory views carry no loader context, so without this a
                // process that gains a provider while the capture sits under the
                // cap would never re-scan. Queued here so the requests flow into
                // `refreshed` below and are served same-tick. The zero cap
                // short-circuits above and never polls. `scope_pids` guarantees
                // pid order for the poll cursor, and the filter preserves it.
                if self.scheduler.begin_under_cap_tick() {
                    self.queue_polling_rescans(&desired_pids);
                }
                (desired_pids.iter().copied().collect(), false)
            };
        // The absence proof's selection arm: any enumerated member left
        // outside the desired set is unscanned with no arrival mark and no
        // queued work (cooling members are the isolated shape — admitted
        // long ago, evicted since, waiting out the cooldown unmarked and
        // unqueued). Stashed once per tick beside the selection, so all
        // four paths above maintain it with no dual bookkeeping.
        self.last_selection_deferred_any = desired_pids.iter().any(|pid| !desired.contains(pid));
        // The absence proof's walk arm: only a walk that listed every
        // member can prove an unlisted one maps nothing. Stashed beside
        // the selection bit so both retirement producers (this tick and
        // the replay freshen below) carry the same verdict; the walk's
        // own skips stay in `skipped` as the named gap.
        self.last_scope_walk_complete = walk_complete;
        // Only new candidates count: known views are retained, not selected.
        // The zero-cap short-circuit keeps its exact historical skip; the
        // scheduler publishes the ordinary/reconcile gaps itself.
        if over_cap && max_scan_pids == 0 {
            skipped.push(
                scan_cap_deferral(enumerated, 0, max_scan_pids, true)
                    .skipped(&scope_label(&self.scope)),
            );
        }
        // A complete /proc sweep is authoritative membership for system scope
        // exactly as a complete cgroup walk is for cgroup scope: a retained
        // view whose pid is absent has departed. Over the cap or with skips,
        // neither scope claims authority.
        let membership_authoritative = membership_complete && self.admits_generations();
        let serviced_requests = self.refresh_request_snapshot();
        // H5 pressure: a service pass retains every request except its
        // selected one with serials and ages on every exit path, including
        // the empty-tick early return below. Only the selected request may
        // complete; unrelated requests are never cleared.
        let mut failed_refresh_pids: BTreeSet<u32> = BTreeSet::new();
        if self.pressure_service_active {
            let selected = self.pressure_selected.map(|selection| selection.pid);
            failed_refresh_pids.extend(
                self.refresh_queue
                    .keys()
                    .filter(|pid| Some(**pid) != selected)
                    .copied(),
            );
        }
        let retirement_causes: BTreeMap<_, _> = self
            .views
            .iter()
            .filter_map(|view| {
                // H5 pressure: a view the owned records name gets no cause
                // in a service pass — neither refreshed nor retired — and a
                // selected transaction scopes causes to the selected pid.
                if self.pressure_view_shielded(view.pid()) {
                    return None;
                }
                if self
                    .pressure_selected
                    .is_some_and(|selected| view.pid() != selected.pid)
                {
                    return None;
                }
                inventory_retirement_cause(
                    view.still_the_same(),
                    membership_authoritative,
                    desired.contains(&view.pid()),
                    self.refresh_queue.contains_key(&view.pid()),
                )
                .map(|cause| (view.id(), cause))
            })
            .collect();
        let stale: BTreeSet<_> = retirement_causes
            .iter()
            .filter_map(|(view, (cause, _))| {
                (*cause == RetirementCause::GenerationLost).then_some(*view)
            })
            .collect();
        let departed: BTreeSet<_> = retirement_causes
            .iter()
            .filter_map(|(view, (cause, ready))| {
                (*cause == RetirementCause::ExpectedRemoval && *ready).then_some(*view)
            })
            .collect();
        let mut removed: BTreeSet<_> = stale.union(&departed).copied().collect();
        // Stale views whose loss report `queue_retirement` declines below:
        // no accepted decision exists for them, so they stay fully
        // retained and the final preflight does not judge them as newly
        // stale. Empty until the queue call decides.
        let mut declined: BTreeSet<ProcessViewId> = BTreeSet::new();
        let refreshed: BTreeSet<_> = retirement_causes
            .iter()
            .filter_map(|(view, (cause, _))| {
                (*cause == RetirementCause::ExecRefresh).then_some(*view)
            })
            .collect();
        let known_pids: BTreeSet<_> = self
            .views
            .iter()
            .filter(|view| !removed.contains(&view.id()))
            .map(ProcessView::pid)
            .collect();
        // Held-back processes (their own data broke a candidate) wait for
        // their retry pass instead of blocking every later admission; a
        // hold ends when the pid leaves the scope or gets admitted.
        // Only a complete walk proves a pid left or was reused; a partial
        // walk keeps holds (and their backoff) as they are.
        self.held_back.retain(|pid, hold| {
            !known_pids.contains(pid)
                && (!walk_complete
                    || (live.contains(pid)
                        && hold.start_time.is_none_or(|time| {
                            crate::process::process_start_time(*pid).ok() == Some(time)
                        })))
        });
        // Admitted pids, open or closed, from the incrementally kept
        // count map: a still-listed one is the same lingering generation,
        // never a newcomer (see newcomer_arrival_possible). Closed
        // admissions stay on record after their views settle, so a readdir
        // race relisting a just-reaped pid cannot re-mark it.
        let new_pids: Vec<_> = desired
            .difference(&known_pids)
            .copied()
            .filter(|pid| !self.held_back_waiting(*pid))
            .filter(|pid| {
                newcomer_arrival_possible(&self.proc_root, *pid, &self.admitted_cgroup_pid_counts)
            })
            .collect();
        self.stage_timings.span(
            crate::timing::StageKind::Scan,
            "inventory_enumerate",
            enumerate_start,
            crate::attach::monotonic_ns(),
        );
        // Newcomer classification reads the previous tick's enumeration: a
        // candidate absent there was first observed this tick. Long runners
        // an over-cap pass deferred were enumerated before, so they are
        // backlog even though no arrival mark was ever set for them; timing
        // marks stay timing-only. Recorded every tick, even empty ones, so
        // the next tick compares against this enumeration. (A pressure
        // service pass restores this via its fairness checkpoint.)
        let newcomers: BTreeSet<u32> = self.scheduler.newcomers_in(&new_pids);
        self.scheduler.note_enumeration(&live);
        // A droppable carried row is scheduled work like any other: the
        // tick proceeds to assembly so a proven-unmapped carrier retires
        // on the next genuinely idle pass instead of waiting for
        // unrelated activity. With no carriers the check short-circuits.
        if removed.is_empty()
            && refreshed.is_empty()
            && new_pids.is_empty()
            && !self.carried_rows_would_drop()
            && export_incomplete.is_empty()
        {
            self.complete_refresh_requests(&serviced_requests, &failed_refresh_pids);
            // A tick that completed without dropping breaks the
            // consecutive-drop chain.
            self.consecutive_dropped_passes = 0;
            crate::attach::reexec_diagnostic::observe!(session, |diag| {
                diag.note(
                    DiagnosticPhase::SettleRequest,
                    DiagnosticOutcome::Ok,
                    [
                        Some(serviced_requests.len() as u64),
                        Some(failed_refresh_pids.len() as u64),
                        Some(self.refresh_queue.len() as u64),
                        Some(self.exec_rearm_views.len() as u64),
                    ],
                );
            });
            // No tick queued anything (a queued poll would have made a
            // retirement cause), so any pending poll is stale: forget it
            // with the requests rather than leaking it into a later tick.
            // A selected transaction never touches ordinary polls: it
            // queued none and settles none.
            if self.pressure_selected.is_none() {
                self.polled_pids.clear();
            }
            for skip in skipped {
                self.mark_partial(&skip.subject, &skip.reason);
            }
            return Ok(stride_changed);
        }

        // The tick's deep-scan phase starts here: refreshed rescans plus
        // new-view admissions share one wall-time quantum and one admission
        // count bound. Direct scan calls outside this tick stay unbounded.
        self.scheduler.begin_deep_scan_tick(tick_now());
        // Per-tick admission bound: rotate past the last attempted newcomer
        // before selecting this tick's window. Failed opens/scans must not
        // consume the same first window forever and starve later processes.
        // Deferred requests and their explicit evidence are retained.
        // Newcomers first: with free slots, candidates absent from the
        // previous enumeration sort ahead of backlog up to a bounded share;
        // while view slots are scarce — a reconcile pass that just evicted
        // still counts as scarce — pending pids requested after the
        // previous tick started sort ahead of pending backlog up to the
        // same share, with rotation candidates appended after both
        // pending classes. Both windows interleave their pending classes
        // (leading backlog when the previous tick owed it one), so a
        // quantum-truncated round defers pending proportionally while
        // rotation waits; eviction-freed slots still reach pending waiters
        // first instead of refilling with never-touched long runners
        // ahead of them.
        let max_new_views = self.scheduler.max_new_views_per_tick();
        let scarce = self.views.len() >= self.max_scan_pids || reconcile_evicted;
        let (admitted, deferred, ledger) = if scarce {
            let pending: BTreeSet<u32> = serviced_requests.keys().copied().collect();
            // Scarce newcomer classification reads the refresh request's
            // first-seen mark against the previous tick's start: a pid
            // first requested after the previous admission window opened
            // could not have been served then, so it is a newcomer now.
            // Unmarked requests — or none newer than a known previous
            // tick — stay backlog, exactly today's pending order.
            let prev_tick = self.scheduler.prev_tick_start_ns();
            let mut fresh = Vec::new();
            let mut backlog_pids = Vec::new();
            let mut rotation = Vec::new();
            for pid in new_pids.iter().copied() {
                if !pending.contains(&pid) {
                    rotation.push(pid);
                } else if self.refresh_queue.get(&pid).is_some_and(|request| {
                    (request.deferred_fresh && !request.fresh_carry_spent)
                        || request
                            .first_seen_ns
                            .is_some_and(|seen| prev_tick.is_some_and(|prev| seen > prev))
                }) {
                    fresh.push(pid);
                } else {
                    backlog_pids.push(pid);
                }
            }
            let (admitted, deferred) = self.scheduler.scarce_window_pending_newcomers_first(
                &fresh,
                &backlog_pids,
                &rotation,
                max_new_views,
                MAX_NEWCOMER_ADMISSIONS_PER_TICK,
            );
            // Kept-fresh priority is consumed by this classification:
            // every fresh member's carry-over is spent now, so a pid
            // still unattempted after its extra tick demotes to backlog
            // instead of bloating the fresh class. Marking below and in
            // the admission loop re-earns the flag only for requests
            // whose carry-over was not already spent (genuinely new
            // arrivals), never for this tick's carry-over spenders.
            for pid in fresh.iter() {
                if let Some(request) = self.refresh_queue.get_mut(pid)
                    && request.deferred_fresh
                {
                    request.deferred_fresh = false;
                    request.fresh_carry_spent = true;
                }
            }
            // A fresh pid the window itself deferred was never attempted:
            // it keeps fresh priority next tick instead of demoting by age.
            let fresh_set: BTreeSet<u32> = fresh.iter().copied().collect();
            for pid in deferred.iter().filter(|pid| fresh_set.contains(pid)) {
                if let Some(request) = self.refresh_queue.get_mut(pid)
                    && !request.fresh_carry_spent
                {
                    request.deferred_fresh = true;
                }
            }
            let backlog: BTreeSet<u32> = backlog_pids.into_iter().collect();
            let rotation_set: BTreeSet<u32> = rotation.into_iter().collect();
            (
                admitted,
                deferred,
                AdmissionLedger::Scarce {
                    backlog,
                    rotation: rotation_set,
                },
            )
        } else {
            let backlog: BTreeSet<u32> = new_pids
                .iter()
                .copied()
                .filter(|pid| !newcomers.contains(pid))
                .collect();
            let (admitted, deferred) = self.scheduler.new_view_window_newcomers_first(
                &new_pids,
                &newcomers,
                max_new_views,
                MAX_NEWCOMER_ADMISSIONS_PER_TICK,
            );
            (admitted, deferred, AdmissionLedger::Free { backlog })
        };
        // Arrival marks in processing order (first diff wins; the admitted
        // window marks first so cap pressure lands on the deferred tail).
        let arrival_now = crate::attach::monotonic_ns();
        for pid in admitted.iter().chain(deferred.iter()) {
            self.mark_newcomer_arrival(*pid, arrival_now);
        }
        failed_refresh_pids.extend(deferred.iter().copied());
        if !deferred.is_empty() {
            skipped.push(Skipped {
                subject: "live discovery tick".into(),
                reason: "new processes pending beyond the tick admission limit; deferred to the next tick"
                    .into(),
            });
        }
        let newcomers_first = self
            .scheduler
            .newcomers_first(!refreshed.is_empty(), !admitted.is_empty());
        #[cfg(feature = "h6-reexec-diagnostic")]
        let initial_scan_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::Scan,
                [Some(refreshed.len() as u64), None, None, None],
            )
        });
        let (refresh_outcome, admission_outcome) = if newcomers_first {
            let admission =
                self.admit_inventory_new_views(admitted, &ledger, max_scan_pids, &mut *tick_now);
            let refresh = self.scan_inventory_views(
                &refreshed,
                "a requested inventory refresh failed",
                &mut *tick_now,
            );
            (refresh, admission)
        } else {
            let refresh = self.scan_inventory_views(
                &refreshed,
                "a requested inventory refresh failed",
                &mut *tick_now,
            );
            // Admissions keep their own quantum: a rescan phase that spent
            // the first quantum must not leave every newcomer unattempted.
            self.scheduler.extend_tick_deadline_for_admissions();
            let admission =
                self.admit_inventory_new_views(admitted, &ledger, max_scan_pids, &mut *tick_now);
            (refresh, admission)
        };
        let (mut refreshed_scans, failed_scan_pids, deferred_scan_pids, refresh_skips) =
            refresh_outcome;
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = initial_scan_span {
            span.finish(
                if failed_scan_pids.is_empty() && deferred_scan_pids.is_empty() {
                    DiagnosticOutcome::Ok
                } else {
                    DiagnosticOutcome::Incomplete
                },
            );
        }
        failed_refresh_pids.extend(failed_scan_pids.iter().copied());
        failed_refresh_pids.extend(deferred_scan_pids);
        skipped.extend(refresh_skips);
        self.settle_polling_rescans(&refreshed_scans, &failed_scan_pids, &removed);
        let (admitted_views, failed_admission_pids, admission_skips) = admission_outcome;
        new_views.extend(admitted_views);
        failed_refresh_pids.extend(failed_admission_pids);
        skipped.extend(admission_skips);
        for (view, _, _) in new_views.iter() {
            if !view.still_the_same() {
                skipped.push(Skipped {
                    subject: "process view".into(),
                    reason: STALE_VIEW_REASON.into(),
                });
            }
        }
        let mut new_view_pids: BTreeSet<_> =
            new_views.iter().map(|(view, _, _)| view.pid()).collect();
        let mut deferred_new_view_records = Vec::new();
        let mut refreshed_ok: BTreeSet<_> =
            refreshed_scans.iter().map(|(view, _, _)| *view).collect();
        // Trial builds in newcomer isolation must not leak rejected keys:
        // remember the set the first build starts from.
        let saved_rejected_keys = self.pending_rejected_keys.clone();
        let saved_superseded_keys = self.pending_superseded_keys.clone();
        // First-candidate reuse fences: the inputs the First build is
        // about to consume, the pin-set generation it clones, and the
        // changed-latch flags it clones (a `Cell` latch bumps no
        // version). The Final build may reuse the First candidate only
        // if every fence still matches there.
        #[cfg(not(test))]
        let reuse_enabled = true;
        #[cfg(test)]
        let reuse_enabled = self.candidate_reuse_enabled();
        let first_removed = removed.clone();
        let first_declined = declined.clone();
        let first_new_view_ids: Vec<_> = new_views.iter().map(|(view, _, _)| view.id()).collect();
        let first_pinned_fence = (self.pinned.revision(), self.pinned.copy_version());
        let first_pinned_changed = self.pinned.changed_flags_snapshot();
        let (candidate, first_direct) = match inventory_candidate_observed(
            session,
            InventoryDiagnosticPass::First,
            || {
                [
                    Some(removed.len() as u64),
                    Some(refreshed_scans.len() as u64),
                    Some(new_views.len() as u64),
                    None,
                ]
            },
            || {
                self.inventory_candidate(
                    &removed,
                    &refreshed_scans,
                    new_views,
                    skipped.clone(),
                    &declined,
                )
            },
        ) {
            Ok(candidate) => (candidate, true),
            Err(error) => match self.isolate_broken_newcomers(
                &removed,
                &refreshed_scans,
                new_views,
                &mut skipped,
                &declined,
                saved_rejected_keys,
                saved_superseded_keys,
                &mut *tick_now,
            ) {
                Some(isolation) => {
                    new_view_pids.retain(|pid| {
                        !isolation.held.contains(pid) && !isolation.deferred.contains(pid)
                    });
                    failed_refresh_pids.extend(isolation.deferred.iter().copied());
                    (isolation.candidate, false)
                }
                None => {
                    self.note_dropped_tick(&error, &serviced_requests, &failed_refresh_pids);
                    *additions_allowed = false;
                    closure.fail();
                    return Ok(self.stride_early_return(
                        stride_changed,
                        *additions_allowed,
                        &export_incomplete,
                    ));
                }
            },
        };
        let admission_start = crate::attach::monotonic_ns();
        let admission = inventory_admission_observed(
            session,
            InventoryDiagnosticPass::First,
            || {
                [
                    Some(candidate.delta.new.len() as u64),
                    Some(candidate.delta.replace.len() as u64),
                    Some(candidate.views.len() as u64),
                    None,
                ]
            },
            || {
                self.inventory_candidate_admission(
                    session, &candidate, &removed, new_views, &declined,
                )
            },
        );
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "candidate_admission",
            admission_start,
            crate::attach::monotonic_ns(),
        );
        let mut changed =
            if matches!(self.scope, Scope::Pid(_)) && !self.exec_rearm_views.is_empty() {
                false // The final candidate latches only after its preservation check.
            } else {
                self.latch_candidate_ambiguity(&candidate.plan)
            };
        changed |= stride_changed;
        // The latch above is the one post-First-build plan mutation reuse
        // must see: a latched ambiguity changes the plan the Final build
        // would clone, so a changed latch disables reuse below.
        let first_latch_changed = changed;
        self.pending_rejected_keys
            .extend(admission.newly_rejected_keys.iter().copied());
        if !admission.stale_views.is_empty() {
            let retained_ids: BTreeSet<_> = self.views.iter().map(ProcessView::id).collect();
            let retained_stale: BTreeSet<_> = admission
                .stale_views
                .intersection(&retained_ids)
                .copied()
                .collect();
            let generation_lost =
                self.inventory_preflight_lost_generation(&retained_stale, &admission.stale_views);
            self.queue_stale_views(&retained_stale, pending_views);
            for (view, _, _) in new_views.iter() {
                if admission.stale_views.contains(&view.id()) {
                    self.request_refresh(view.pid(), crate::attach::monotonic_ns());
                    failed_refresh_pids.insert(view.pid());
                }
            }
            if generation_lost {
                self.mark_live_loss(
                    "live inventory generation",
                    "an exact retained or newly opened process generation changed during inventory preflight",
                );
            } else {
                self.invalidate_causal_timing();
            }
            changed |= self.process_discovery_records(
                session,
                records,
                pending_views,
                additions_allowed,
                collect,
                closure,
            )?;
            return Ok(changed);
        }
        if !admission.targets_ok && admission.missing_contexts.is_empty() {
            self.mark_partial(
                "live inventory transaction",
                "candidate preflight failed; canonical identity, plan, and links were unchanged",
            );
            changed |= self.process_discovery_records(
                session,
                records,
                pending_views,
                additions_allowed,
                collect,
                closure,
            )?;
            return Ok(changed);
        }

        // State fences for First-candidate reuse, captured after the
        // First admission and its latch: the committed plan fence, the
        // candidate-input facts state, and the counter rows the
        // candidate tail cloned from. The candidate itself is held
        // back for reuse only
        // when it came from the direct build and the latch moved
        // nothing; every early return above drops it unused, exactly as
        // the trial candidate is dropped today.
        let first_plan_fence = plan::PlanFence::snapshot(&self.plan).ok();
        // The candidate tail reads the stable module-id registry and the
        // scan-gap tombstones, and branches on staged facts — fence
        // those exactly. The facts *revision* is a publication fence
        // (every scan bumps it), not a candidate-input fence.
        let first_facts_fence = (
            self.capture_facts.next_module_id,
            self.capture_facts.module_ids.len(),
            self.capture_facts
                .visible_history()
                .scan_gap_tombstones
                .len(),
            self.capture_facts.staged.is_none(),
        );
        // The fence compares the skip rows themselves, not their
        // count: an upsert can replace a row's reason (newest count)
        // without changing the length, and a reused candidate built
        // from the older text must not survive that.
        let first_counter_fence = (
            self.counters.object_skips.clone(),
            self.counters.corroboration.len(),
            self.counters.manifest_fallbacks.len(),
        );
        let mut reusable_first =
            (reuse_enabled && first_direct && !first_latch_changed).then_some(candidate);
        for context_id in &admission.missing_contexts {
            let Some(context) = self.loader_registry.context(*context_id) else {
                continue;
            };
            let view = context.spec.view;
            if !removed.contains(&view) {
                refreshed_ok.insert(view);
            }
            if let Some(pid) = self
                .views
                .iter()
                .find(|candidate| candidate.id() == view)
                .map(ProcessView::pid)
            {
                self.request_refresh(pid, crate::attach::monotonic_ns());
            }
        }

        let mut mutation_started = false;
        let mut failed_retirements = BTreeSet::new();
        let mut context_retirements = BTreeSet::new();
        let mut no_terminal_selection_handoffs = TerminalSelectionHandoffs::new();
        let mut retirement_views: BTreeSet<_> = removed.union(&refreshed_ok).copied().collect();
        self.queue_inventory_retirements(&retirement_views, &stale, &departed, pending_views);
        // Accepted decisions govern the removal sets: a stale view with no
        // recorded intent was declined (a contradicted or unprovable
        // report), so it stays fully retained — view, contexts, claims,
        // slots — and the next pass re-checks. A sticky earlier intent
        // still stands. Departed and refreshed views are never declined.
        declined = stale
            .iter()
            .filter(|view| !self.retirement_intents.contains_key(*view))
            .copied()
            .collect();
        if !declined.is_empty() {
            removed.retain(|view| !declined.contains(view));
            retirement_views.retain(|view| !declined.contains(view));
            // The declined pids were excluded from `known_pids` above, so a
            // newcomer may already wait for one: cull it (its ID returns to
            // the pool) instead of shadowing the retained view with a
            // duplicate. The serviced request still completes below.
            let declined_pids: BTreeSet<u32> = declined
                .iter()
                .filter_map(|view| {
                    self.views
                        .iter()
                        .find(|candidate| candidate.id() == *view)
                        .map(ProcessView::pid)
                })
                .collect();
            let mut culled = Vec::new();
            new_views.retain(|(view, _, _)| {
                let shadowed = declined_pids.contains(&view.pid());
                if shadowed {
                    culled.push(view.id());
                }
                !shadowed
            });
            for id in culled {
                self.release_view_id(id);
            }
            // The culled newcomers never existed: forget their pids, or
            // the tick below would defer their records and fail their
            // serviced requests as if real admissions had stalled.
            new_view_pids.retain(|pid| !declined_pids.contains(pid));
        }
        for view in &retirement_views {
            // H5 pressure: a view the parked records name is never retired
            // by the direct path either; its request is retained for retry
            // after the parked prefix is dispatched.
            if let Some(pid) = self
                .views
                .iter()
                .find(|candidate| candidate.id() == *view)
                .map(ProcessView::pid)
                .filter(|pid| self.pressure_view_shielded(*pid))
            {
                failed_retirements.insert(*view);
                failed_refresh_pids.insert(pid);
                self.request_refresh(pid, crate::attach::monotonic_ns());
                continue;
            }
            if !self.loader_registry.ids_for_view(*view).is_empty() {
                mutation_started = true;
                context_retirements.insert(*view);
            }
            #[cfg(feature = "h6-reexec-diagnostic")]
            let retirement_span = session
                .reexec_diagnostic()
                .filter(|d| d.active())
                .map(|d| d.begin(DiagnosticPhase::ContextRetire, [Some(1), None, None, None]));
            let retirement_result = self.retire_loader_contexts(
                *view,
                &mut no_terminal_selection_handoffs,
                session,
                additions_allowed,
                pending_views,
                collect,
                closure,
            );
            #[cfg(feature = "h6-reexec-diagnostic")]
            if let Some(span) = retirement_span {
                span.finish_result(&retirement_result);
            }
            let (retirement_changed, complete) = retirement_result?;
            changed |= retirement_changed;
            mutation_started |= retirement_changed;
            if !complete {
                failed_retirements.insert(*view);
                if let Some(pid) = self
                    .views
                    .iter()
                    .find(|candidate| candidate.id() == *view)
                    .map(ProcessView::pid)
                {
                    failed_refresh_pids.insert(pid);
                    self.request_refresh(pid, crate::attach::monotonic_ns());
                }
            }
        }
        removed.retain(|view| !failed_retirements.contains(view));
        refreshed_ok.retain(|view| !failed_retirements.contains(view));
        // Only a view that is actually leaving queues the conservative
        // replay: that candidate drops every pin the view owns, which is
        // right for a generation that is gone and wrong for a retained
        // view whose loader contexts merely retired for a refresh (the
        // ExecRefresh rule at the other queueing site). A refreshed live
        // holder queued here would have its provider re-pinned under a
        // fresh object id on the next build, retiring its whole slot
        // generation and allocating a duplicate one, so its calls would
        // fall in detach/reattach windows and never count.
        // The complement the replay skips: retained live contexts the
        // rescan below must settle first (same files keep their pins).
        // Only a rescan that does not complete falls back to the
        // conservative cleanup, after it.
        let rescan_contexts: BTreeSet<_> = context_retirements
            .iter()
            .copied()
            .filter(|view| {
                !removed.contains(view)
                    && self
                        .views
                        .iter()
                        .find(|candidate| candidate.id() == *view)
                        .is_some_and(ProcessView::still_the_same)
            })
            .collect();
        let completed_retirements =
            completed_retirement_intent(&removed, &context_retirements, &failed_retirements);
        self.pending_retirements
            .extend(completed_retirements.iter().copied().filter(|view| {
                removed.contains(view)
                    || !self
                        .views
                        .iter()
                        .find(|candidate| candidate.id() == *view)
                        .is_some_and(ProcessView::still_the_same)
            }));
        let mut pre_candidate_records = Vec::new();
        for queued in std::mem::take(records) {
            if new_view_pids.contains(&((queued.record.pid_tgid >> 32) as u32)) {
                deferred_new_view_records.push(queued);
            } else {
                pre_candidate_records.push(queued);
            }
        }
        *records = pre_candidate_records;
        let pre_candidate_result = self.process_discovery_records(
            session,
            records,
            pending_views,
            additions_allowed,
            collect,
            closure,
        );
        records.extend(deferred_new_view_records);
        changed |= pre_candidate_result?;
        if !self.pending_retirements.is_empty() || !self.pending_rejected_keys.is_empty() {
            // The tick stops here and a later rebuild finishes the cleanup.
            // When all it postpones is the cleanup of groups that exited or
            // are in their final exit — no newcomer, no refreshed live view,
            // no rejected retry — nothing observable waits: those groups can
            // never call again. Anything else is a disclosed postponement.
            if self.postpones_only_ending_cleanup(new_views.is_empty(), refreshed_ok.is_empty()) {
                self.invalidate_causal_timing();
            } else {
                self.mark_partial(
                    "live inventory transaction",
                    "completed conservative retirement remains queued for a later current-state rebuild",
                );
            }
            return Ok(changed);
        }
        #[cfg(feature = "h6-reexec-diagnostic")]
        let rescan_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::Scan,
                [Some(refreshed_ok.len() as u64), None, None, None],
            )
        });
        let (rescanned, failed_rescan_pids, deferred_rescan_pids, rescan_skips) = self
            .scan_inventory_views(
                &refreshed_ok,
                "a post-retirement inventory refresh failed",
                &mut *tick_now,
            );
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = rescan_span {
            span.finish(
                if failed_rescan_pids.is_empty() && deferred_rescan_pids.is_empty() {
                    DiagnosticOutcome::Ok
                } else {
                    DiagnosticOutcome::Incomplete
                },
            );
        }
        failed_refresh_pids.extend(failed_rescan_pids);
        failed_refresh_pids.extend(deferred_rescan_pids);
        // On the reuse path the rescan skips are recorded directly (the
        // skipped Final build would have recorded them); keep a copy.
        let rescan_skips_replay = if reusable_first.is_some() {
            rescan_skips.clone()
        } else {
            Vec::new()
        };
        skipped.extend(rescan_skips);
        let first_refreshed_scans = std::mem::replace(&mut refreshed_scans, rescanned);
        refreshed_ok = refreshed_scans.iter().map(|(view, _, _)| *view).collect();
        refreshed_ok.retain(|view| !failed_retirements.contains(view));
        let unscanned_contexts: Vec<_> = rescan_contexts
            .iter()
            .filter(|view| !failed_retirements.contains(view) && !refreshed_ok.contains(view))
            .copied()
            .collect();
        if !unscanned_contexts.is_empty() {
            self.pending_retirements.extend(unscanned_contexts);
            self.mark_partial(
                "live inventory transaction",
                "completed conservative retirement remains queued for a later current-state rebuild",
            );
            return Ok(changed);
        }
        refreshed_scans.retain(|(view, _, _)| refreshed_ok.contains(view));
        // Test-only staging for the reuse twin: latch the committed
        // changed flags here, after the First build cloned clean pins
        // and before the Final build (or its reuse) reads them —
        // exactly where a between-builds `check_unchanged` detection
        // would land. The fence below must see this latch.
        #[cfg(test)]
        if self.latch_pinned_changed_between_builds_for_test {
            self.pinned.latch_changed_for_test();
        }
        // Test-only staging for the reuse twin: file the staged typed deferral between the First
        // snapshot and the Final fence check (same shape, new counts).
        #[cfg(test)]
        if let Some((subject, reason)) = self.restage_deferral_between_builds_for_test.take() {
            self.mark_deferral(&subject, reason);
        }
        // Reuse the First candidate as the Final one only when the Final
        // build would consume identical inputs against identical state:
        // same removed/declined/new-view sets, rescans with identical
        // module and pin content, an unchanged committed plan, pin set
        // and changed-latch flags, facts revision and counters, and no
        // selection state for the candidate tail to re-derive against
        // the live loader registry. Anything else rebuilds exactly as
        // before.
        let reuse_first = reusable_first.is_some()
            && !self.force_full_candidate
            && removed == first_removed
            && declined == first_declined
            && new_views
                .iter()
                .map(|(view, _, _)| view.id())
                .eq(first_new_view_ids.iter().copied())
            && (self.pinned.revision(), self.pinned.copy_version()) == first_pinned_fence
            && self.pinned.changed_flags_snapshot() == first_pinned_changed
            && first_plan_fence.is_some_and(|fence| fence.check(&self.plan).is_ok())
            && (
                self.capture_facts.next_module_id,
                self.capture_facts.module_ids.len(),
                self.capture_facts
                    .visible_history()
                    .scan_gap_tombstones
                    .len(),
                self.capture_facts.staged.is_none(),
            ) == first_facts_fence
            && (
                self.counters.object_skips.clone(),
                self.counters.corroboration.len(),
                self.counters.manifest_fallbacks.len(),
            ) == first_counter_fence
            && self.selection_claims.is_empty()
            && self.selection_tables.is_empty()
            && refreshed_scans_equal(&first_refreshed_scans, &refreshed_scans);
        let mut candidate = match inventory_candidate_observed(
            session,
            InventoryDiagnosticPass::Final,
            || {
                [
                    Some(removed.len() as u64),
                    Some(refreshed_scans.len() as u64),
                    Some(new_views.len() as u64),
                    None,
                ]
            },
            || {
                if reuse_first {
                    self.note_object_skips(rescan_skips_replay);
                    Ok(reusable_first
                        .take()
                        .expect("reuse was fenced on a held First candidate"))
                } else {
                    self.inventory_candidate(
                        &removed,
                        &refreshed_scans,
                        new_views,
                        skipped,
                        &declined,
                    )
                }
            },
        ) {
            Ok(candidate) => candidate,
            Err(error) => {
                self.note_dropped_tick(&error, &serviced_requests, &failed_refresh_pids);
                *additions_allowed = false;
                closure.fail();
                return Ok(changed);
            }
        };
        // Declined views stay in the candidate's pins and modules (the
        // apply carries them over unchanged) but leave its currency set:
        // the apply reads `candidate.views` raw for its admission,
        // attach, and finalize staleness checks, and a known-stale
        // deferral must not trip any of them.
        candidate.views.retain(|view| !declined.contains(view));
        // Exec-refreshed views whose rescan re-accepted the same static
        // PID targets force them through detach/replace: PID-bound links may
        // be dead while still recorded as attached. Global file links remain
        // governed by the ordinary delta. Lowered before admission so
        // the forced targets are preflighted like any other replacement.
        self.lower_registered_retries(session, &mut candidate);
        let lowered_exec_rearms =
            self.lower_exec_rearms(session, &mut candidate, &refreshed_ok, &serviced_requests);
        // Declined views keep their retained coverage but mint no fresh
        // links: withhold their sole-owned retries before admission, so the
        // currency exemption below cannot attach them unproven.
        self.withhold_declined_retry_targets(&mut candidate, &declined);
        let admission_start = crate::attach::monotonic_ns();
        let admission = inventory_admission_observed(
            session,
            InventoryDiagnosticPass::Final,
            || {
                [
                    Some(candidate.delta.new.len() as u64),
                    Some(candidate.delta.replace.len() as u64),
                    Some(candidate.views.len() as u64),
                    None,
                ]
            },
            || {
                self.inventory_candidate_admission(
                    session, &candidate, &removed, new_views, &declined,
                )
            },
        );
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "candidate_admission",
            admission_start,
            crate::attach::monotonic_ns(),
        );
        if candidate.has_exec_receipts()
            && (!admission.targets_ok
                || !admission.stale_views.is_empty()
                || !admission.missing_contexts.is_empty())
        {
            self.continuity_deferred = true;
            *additions_allowed = false;
            self.mark_partial("live exec continuity", "preservation candidate lost its preflight or original custody; refresh remains pending before static mutation");
            return Ok(changed);
        }
        if !candidate.has_exec_receipts() {
            changed |= self.latch_candidate_ambiguity(&candidate.plan);
        }
        self.pending_rejected_keys
            .extend(admission.newly_rejected_keys.iter().copied());
        let conservative_only = admission.requires_conservative_apply(mutation_started);
        if !admission.stale_views.is_empty() || !admission.missing_contexts.is_empty() {
            let retained_ids: BTreeSet<_> = self.views.iter().map(ProcessView::id).collect();
            let retained_stale: BTreeSet<_> = admission
                .stale_views
                .intersection(&retained_ids)
                .copied()
                .collect();
            let generation_lost =
                self.inventory_preflight_lost_generation(&retained_stale, &admission.stale_views);
            let retained_lost = self.retained_generation_lost(&retained_stale);
            for (view, _, _) in new_views.iter() {
                if admission.stale_views.contains(&view.id()) {
                    self.request_refresh(view.pid(), crate::attach::monotonic_ns());
                    failed_refresh_pids.insert(view.pid());
                }
            }
            if generation_lost {
                self.mark_live_loss(
                    "live inventory generation",
                    "an exact retained or newly opened process generation changed during post-retirement preflight",
                );
            } else if !admission.stale_views.is_empty() {
                self.invalidate_causal_timing();
            }
            let outcome = ApplyOutcome {
                stale_views: retained_stale,
                missing_contexts: admission.missing_contexts,
                ..ApplyOutcome::default()
            };
            self.queue_apply_outcome(&outcome, pending_views);
            changed |= self.process_discovery_records(
                session,
                records,
                pending_views,
                additions_allowed,
                collect,
                closure,
            )?;
            if conservative_only {
                *additions_allowed = false;
            }
            self.close_cgroup_admissions_at_removal(&removed);
            self.settle_leader_exits_at_removal(removed.iter().copied());
            let released: Vec<_> = self
                .views
                .iter()
                .map(ProcessView::id)
                .filter(|id| removed.contains(id))
                .collect();
            self.views.retain(|view| !removed.contains(&view.id()));
            for id in released {
                self.release_view_id(id);
            }
            for view in removed.iter().chain(&refreshed_ok) {
                self.scan_inputs.remove(view);
            }
            if matches!(self.scope, Scope::Pid(_)) && retained_lost {
                bail!("the named process generation changed during inventory preflight");
            }
            return Ok(changed);
        }
        if !admission.targets_ok {
            self.mark_partial(
                "live inventory transaction",
                "post-retirement candidate preflight failed; conservative retirements were committed and additions were blocked",
            );
            if mutation_started {
                *additions_allowed = false;
            }
            return Ok(changed);
        }

        let extra_views: Vec<_> = new_views.iter().map(|(view, _, _)| view).collect();
        let completed_rearms = candidate
            .exec_completions
            .iter()
            .map(|prepared| (prepared.view, prepared.serial))
            .collect();
        let outcome =
            match self.apply_candidate(session, candidate, additions_allowed, true, &extra_views) {
                Ok(outcome) => outcome,
                Err(error) => {
                    self.note_dropped_tick(&error, &serviced_requests, &failed_refresh_pids);
                    *additions_allowed = false;
                    closure.fail();
                    return Ok(changed);
                }
            };
        self.record_apply_timing(&outcome);
        if outcome.disposition == ApplyDisposition::Deferred {
            // Retain exact original request serials, ages, newcomers and exec
            // markers. The fresh frame will reopen and rescan these views.
            self.queue_apply_outcome(&outcome, pending_views);
            closure.fail();
            self.pending_discovery_records.append(records);
            return Ok(changed || outcome.changed);
        }
        if !outcome.retains_intent() {
            // The apply completed: forced PID slots detached/replaced, or were
            // deactivated for a `delta.new` retry, and global markers settled
            // with the context/ordinary-delta refresh, so their markers are
            // consumed. A refusal mutated nothing — like the stale-view and
            // preflight exits above — and keeps every marker for the retry
            // the retained request owns.
            crate::attach::reexec_diagnostic::observe!(session, |diag| {
                diag.note(
                    DiagnosticPhase::SettleMarker,
                    DiagnosticOutcome::Begin,
                    [
                        Some(lowered_exec_rearms.len() as u64),
                        Some(self.exec_rearm_views.len() as u64),
                        None,
                        None,
                    ],
                );
            });
            self.settle_applied_exec_rearms(lowered_exec_rearms, &completed_rearms, &outcome);
            crate::attach::reexec_diagnostic::observe!(session, |diag| {
                diag.note(
                    DiagnosticPhase::SettleMarker,
                    DiagnosticOutcome::Ok,
                    [
                        Some(self.exec_rearm_views.len() as u64),
                        Some(self.refresh_queue.len() as u64),
                        None,
                        None,
                    ],
                );
            });
        }
        // Only a published newcomer is retained and armed. An unpublished one
        // committed nothing, so it stays in `new_views` for release and is
        // requested again, like a newcomer lost to a stale preflight (U-07).
        let new_view_ids: BTreeSet<_> = if conservative_only {
            BTreeSet::new()
        } else {
            new_views
                .iter()
                .map(|(view, _, _)| view.id())
                .filter(|view| !outcome.unpublished_views.contains(view))
                .collect()
        };
        let new_view_pids: Vec<_> = new_view_pids.into_iter().collect();
        for view in outcome.stale_views.iter().chain(&outcome.unpublished_views) {
            if let Some(pid) = new_views
                .iter()
                .find(|(candidate, _, _)| candidate.id() == *view)
                .map(|(view, _, _)| view.pid())
            {
                self.request_refresh(pid, crate::attach::monotonic_ns());
                failed_refresh_pids.insert(pid);
            }
        }
        if outcome.accepted() && !conservative_only {
            let (admitted, unpublished): (Vec<_>, Vec<_>) = std::mem::take(new_views)
                .into_iter()
                .partition(|(view, _, _)| new_view_ids.contains(&view.id()));
            *new_views = unpublished;
            // First-observed-ready: the accepted newcomers join the retained
            // set here, so their queue ages sample now, just before the
            // tick's event drain.
            let admission_now = crate::attach::monotonic_ns();
            let admitted_any = !admitted.is_empty();
            for (view, _, _) in admitted {
                self.sample_newcomer_admission(view.pid(), admission_now);
                self.views.push(view);
            }
            // Same-tick newcomers join `self.views` only here, after the
            // apply committed their scans: promote parked retires they
            // map (a short-lived mapper that exits before the next tick
            // still discloses) and close what re-attached.
            if admitted_any && self.promote_remapped_coverage_retires() {
                self.close_revived_coverage_windows();
            }
            self.record_cgroup_view_admissions(new_view_ids.iter().copied());
            self.coalesce_pre_admission_exits(records, &new_view_ids);
        }
        self.queue_apply_outcome(&outcome, pending_views);
        closure.observe_apply(&outcome);
        changed |= outcome.changed;
        changed |= self.process_discovery_records(
            session,
            records,
            pending_views,
            additions_allowed,
            collect,
            closure,
        )?;
        if !outcome.accepted() {
            return Ok(changed);
        }
        if matches!(self.scope, Scope::Pid(_)) && self.physical_gap.open {
            let failed_views: BTreeSet<_> = self
                .modules
                .iter()
                .filter_map(|module| {
                    self.pinned
                        .owned_timing_key(module.object)
                        .filter(|key| outcome.static_failures.contains(key))
                        .map(|_| module.scanned.view)
                })
                .collect();
            let retry_pids: Vec<_> = self
                .views
                .iter()
                .filter(|view| failed_views.contains(&view.id()) && view.still_the_same())
                .map(ProcessView::pid)
                .collect();
            for pid in retry_pids {
                failed_refresh_pids.insert(pid);
                self.request_refresh(pid, crate::attach::monotonic_ns());
            }
        }
        if conservative_only || !*additions_allowed {
            failed_refresh_pids.extend(retirement_views.iter().filter_map(|view| {
                self.views
                    .iter()
                    .find(|candidate| candidate.id() == *view)
                    .map(ProcessView::pid)
            }));
            failed_refresh_pids.extend(new_view_pids);
        }
        self.close_cgroup_admissions_at_removal(&removed);
        self.settle_leader_exits_at_removal(removed.iter().copied());
        let released: Vec<_> = self
            .views
            .iter()
            .map(ProcessView::id)
            .filter(|id| removed.contains(id))
            .collect();
        self.views.retain(|view| !removed.contains(&view.id()));
        for id in released {
            self.release_view_id(id);
        }
        for view in removed.iter().chain(&refreshed_ok) {
            self.scan_inputs.remove(view);
        }
        #[cfg(feature = "h6-reexec-diagnostic")]
        let setup_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::Setup,
                [
                    Some(refreshed_ok.len() as u64),
                    Some(new_view_ids.len() as u64),
                    None,
                    None,
                ],
            )
        });
        // Priority lane (scan-1k guard): this tick's arming order serves
        // late arrivals before the refreshed backlog, so a view admitted
        // for a brand-new provider file does not wait behind the initial
        // backlog. Membership is the unchanged refreshed-or-new set; the
        // snapshot also feeds the export loop below (ids, stable across
        // retirements during arming).
        let tick_view_ids: Vec<ProcessViewId> = self.views.iter().map(ProcessView::id).collect();
        let mut tick_arm_order =
            order_tick_arms_newcomers_first(&tick_view_ids, &refreshed_ok, &new_view_ids);
        // Owned runs arm the direct child first: its re-arm after exec
        // must not starve behind provider-free descendants' arming
        // lift. When the child is scheduled this tick it moves to the
        // front, and provider-free descendants defer — requested, so
        // the next tick rescans and arms them, exactly like an H-1
        // deferral but without booking frame exhaustion. Descendants
        // spared last tick still arm, so a repeatedly-rescheduled
        // child cannot starve them.
        let child_priority = self.owned_child_arm_priority(&tick_view_ids, &mut tick_arm_order);
        let mut child_priority_deferred = BTreeSet::new();
        #[cfg(test)]
        let skip_arm = self.skip_tick_arm_for_test;
        #[cfg(not(test))]
        let skip_arm = false;
        let arms_ran = *additions_allowed && !skip_arm;
        let arm_result = if arms_ran {
            arm_refreshed_views_with(&tick_arm_order, |position| {
                // H-1: a spent live frame arms no more views; each one left
                // records a resume intent, so the next pass arms it
                // without forcing a rescan (validated at serve time).
                if self.frame_work_exhausted() {
                    self.note_frame_deferral();
                    self.record_resume_arm(tick_view_ids[position]);
                    return Ok(false);
                }
                if let Some(child) = child_priority
                    && tick_view_ids[position] != child
                    && !self
                        .child_priority_spared
                        .contains(&tick_view_ids[position])
                    && !self.view_owns_provider(tick_view_ids[position])
                {
                    child_priority_deferred.insert(tick_view_ids[position]);
                    let pid = self.views[position].pid();
                    failed_refresh_pids.insert(pid);
                    self.request_refresh(pid, crate::attach::monotonic_ns());
                    return Ok(false);
                }
                // Presented to the arm phase, whatever the outcome,
                // including nested startup-service ticks: the final
                // startup attach must treat this view as attempted.
                // Post-startup ticks also record; the set is only read
                // by initial export attach, and release prunes it.
                if let Some(view_id) = tick_view_ids.get(position).copied() {
                    self.startup_arms_attempted.insert(view_id);
                }
                self.arm_loader_or_partial(position, session, additions_allowed, pending_views)
            })
        } else {
            Ok(false)
        };
        // A tick that closed additions skipped every loader arm — that is
        // the typed never-attempted set for this pass — but the export
        // loop below still runs: without the typed mark its attach would
        // file a permanent no-context gap for an arm that never ran, a
        // stale PARTIAL skip beside exact counts (the re-arm lands on the
        // next open tick and attaches). Stamp the deferred re-arm each
        // skipped arm owes, so the attach retries on the existing typed
        // path; the U-07 sweep below re-requests these views and the next
        // arm attempt consumes the mark. Stride-exhausted candidates defer
        // past the export loop with their refresh already queued.
        let skipped: Vec<(ProcessViewId, u32, bool)> = if arms_ran {
            Vec::new()
        } else {
            tick_arm_order
                .iter()
                .filter_map(|position| {
                    self.views
                        .get(*position)
                        .map(|view| (view.id(), view.pid(), view.uses_pidfd_pin()))
                })
                .collect()
        };
        #[cfg(test)]
        let stamp_stride = self.stamp_stride_for_test.unwrap_or(GRAPH_STRIDE);
        #[cfg(not(test))]
        let stamp_stride = GRAPH_STRIDE;
        let stamp_deferred = self.stamp_skipped_arm_marks(&skipped, stamp_stride);
        self.child_priority_spared = child_priority_deferred;
        let fatal = match arm_result {
            Ok(arm_changed) => {
                changed |= arm_changed;
                // The same priority lane for the export attach: newcomers
                // first, by id (a view retired during arming simply has no
                // modules left to attach).
                let export_order: Vec<ProcessViewId> = tick_arm_order
                    .iter()
                    .map(|position| tick_view_ids[*position])
                    .collect();
                // Released getter owners detach every tick, not only when a
                // refreshed view runs a getter pass.
                if !self.detach_orphaned_getter_contexts(session, additions_allowed) {
                    closure.fail();
                }
                for view in export_order {
                    // H-1: export attach left for the next frame is requested
                    // the way skipped export work already is.
                    if self.frame_work_exhausted() {
                        self.note_frame_deferral();
                        export_incomplete.insert(view);
                        continue;
                    }
                    // Stride deferral mirrors H-1: the stamp pass spent its
                    // per-pass budget before this never-armed view, whose
                    // refresh is already queued; skipping its attach leaves
                    // no gap for an arm that never ran, and the next pass
                    // re-evaluates it.
                    if stamp_deferred.contains(&view) {
                        export_incomplete.insert(view);
                        continue;
                    }
                    let outcome = self.attach_refreshed_exports(view, session, additions_allowed);
                    self.getter_pass_owed.remove(&view);
                    self.note_export_attach_outcome(
                        view,
                        outcome,
                        pending_views,
                        closure,
                        &mut export_incomplete,
                    );
                }
                self.run_owed_getter_passes(
                    session,
                    additions_allowed,
                    pending_views,
                    closure,
                    &mut export_incomplete,
                );
                None
            }
            Err(error) => Some(error),
        };
        // A closed tick skips arming: the whole phase when the closure came
        // after the apply, and every view after the one that raised it inside
        // the phase. Keep a serviced request until that setup finishes, and
        // request any newly admitted owner the closed tick left unarmed.
        // Without that intent its loader would never be armed and its
        // dynamic exports never attached (U-07): once it owns modules polling
        // never rescans it. The next open tick rescans and arms it.
        if !*additions_allowed {
            let unarmed: Vec<_> = self
                .views
                .iter()
                .filter(|view| {
                    (new_view_ids.contains(&view.id()) || refreshed_ok.contains(&view.id()))
                        && view.still_the_same()
                        && self.loader_registry.ids_for_view(view.id()).is_empty()
                        && !self.loader_arming_gated(view.id())
                })
                .map(ProcessView::pid)
                .collect();
            for pid in unarmed {
                failed_refresh_pids.insert(pid);
                self.request_refresh(pid, crate::attach::monotonic_ns());
            }
            // The unarmed filter above cannot see an armed view whose export
            // work the closed tick skipped. Request it too, with the helper
            // shared with startup attach.
            self.request_skipped_export_views(&export_incomplete);
        }
        if *additions_allowed && self.frame_deferred {
            // Intent-covered views ride the stride's arm+export retry,
            // not the refresh flow: excluding them keeps their serviced
            // requests completed instead of retained.
            let export_retry: BTreeSet<ProcessViewId> = export_incomplete
                .iter()
                .filter(|view| !self.resume_arms.queue.contains_key(view))
                .copied()
                .collect();
            self.request_skipped_export_views(&export_retry);
        }
        failed_refresh_pids.extend(self.views.iter().filter_map(|view| {
            (export_incomplete.contains(&view.id())
                && !self.resume_arms.queue.contains_key(&view.id()))
            .then_some(view.pid())
        }));
        let cleanup = self.process_discovery_records(
            session,
            records,
            pending_views,
            additions_allowed,
            collect,
            closure,
        );
        if let Some(error) = fatal {
            return Err(error);
        }
        changed |= cleanup?;
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = setup_span {
            span.finish(DiagnosticOutcome::Ok);
        }
        self.complete_refresh_requests(&serviced_requests, &failed_refresh_pids);
        // A tick that completed without dropping breaks the
        // consecutive-drop chain.
        self.consecutive_dropped_passes = 0;
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            diag.note(
                DiagnosticPhase::SettleRequest,
                DiagnosticOutcome::Ok,
                [
                    Some(serviced_requests.len() as u64),
                    Some(failed_refresh_pids.len() as u64),
                    Some(self.refresh_queue.len() as u64),
                    Some(self.exec_rearm_views.len() as u64),
                ],
            );
        });
        Ok(changed)
    }
}

/// Consecutive drops that keep serviced requests queued for retry
/// before a further drop completes them: two retries cover transient
/// faults, then the capture degrades instead of stalling.
pub(super) const DROPPED_PASS_RETAIN_LIMIT: u64 = 2;

/// The live-loss row for a consumed refresh request refused at a full
/// queue that no later pass can service (v0.7.1 wording, run-path R2).
pub(super) const REFRESH_QUEUE_DROPPED_REASON: &str =
    "refresh requests exceeded the bounded pending queue; excess requests were dropped";

#[derive(Clone, Copy)]
pub(super) enum InventoryDiagnosticPass {
    First,
    Final,
}

#[cfg(feature = "h6-reexec-diagnostic")]
impl InventoryDiagnosticPass {
    pub(super) fn candidate_phase(self) -> DiagnosticPhase {
        match self {
            Self::First => DiagnosticPhase::CandidateFirst,
            Self::Final => DiagnosticPhase::CandidateFinal,
        }
    }

    pub(super) fn admission_phase(self) -> DiagnosticPhase {
        match self {
            Self::First => DiagnosticPhase::AdmissionFirst,
            Self::Final => DiagnosticPhase::AdmissionFinal,
        }
    }
}

pub(super) fn inventory_candidate_observed<T>(
    _session: &dyn EngineSession,
    _pass: InventoryDiagnosticPass,
    _counts: impl FnOnce() -> [Option<u64>; 4],
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    crate::attach::reexec_diagnostic::evaluate!(
        _session,
        _pass.candidate_phase(),
        _counts(),
        operation,
        |result: &Result<T>| {
            if result.is_ok() {
                DiagnosticOutcome::Ok
            } else {
                DiagnosticOutcome::Error
            }
        }
    )
}

pub(super) fn inventory_admission_observed(
    _session: &dyn EngineSession,
    _pass: InventoryDiagnosticPass,
    _counts: impl FnOnce() -> [Option<u64>; 4],
    operation: impl FnOnce() -> CandidateAdmission,
) -> CandidateAdmission {
    crate::attach::reexec_diagnostic::evaluate!(
        _session,
        _pass.admission_phase(),
        _counts(),
        operation,
        |result: &CandidateAdmission| {
            if result.refuses_candidate() {
                DiagnosticOutcome::Refused
            } else {
                DiagnosticOutcome::Ok
            }
        }
    )
}

/// One tick's loader-arm/export order, newcomers first (scan-1k guard
/// priority lane): every view in `new_view_ids` — late arrivals, possibly
/// carrying a brand-new provider file — before every other view in
/// `refreshed` (the initial backlog), views order within each tier. Indices
/// into `view_order`; ids missing from it (retired before the tick) are
/// skipped. Membership is the unchanged refreshed-or-new set; with no
/// newcomers the order is the unchanged FIFO.
pub(super) const STALE_VIEW_REASON: &str = "accepted process generation changed during attach preparation; its discovery claims were removed";

/// Whether two inventory scan rounds produced identical candidate
/// inputs: same views in the same order, equal scanned modules, and pin
/// sets with identical identity content (scan-local pin ids aside).
pub(super) fn refreshed_scans_equal(
    first: &[(ProcessViewId, Vec<ScannedModule>, PinnedObjects)],
    second: &[(ProcessViewId, Vec<ScannedModule>, PinnedObjects)],
) -> bool {
    first.len() == second.len()
        && first.iter().zip(second).all(
            |(
                (first_view, first_modules, first_pins),
                (second_view, second_modules, second_pins),
            )| {
                first_view == second_view
                    && first_modules == second_modules
                    && first_pins.same_pin_content(second_pins)
            },
        )
}

pub(super) fn completed_retirement_intent(
    removed: &BTreeSet<ProcessViewId>,
    context_views: &BTreeSet<ProcessViewId>,
    failed: &BTreeSet<ProcessViewId>,
) -> BTreeSet<ProcessViewId> {
    removed
        .union(context_views)
        .filter(|view| !failed.contains(view))
        .copied()
        .collect()
}

pub(super) fn inventory_retirement_cause(
    original_current: bool,
    membership_authoritative: bool,
    still_in_scope: bool,
    refresh_requested: bool,
) -> Option<(RetirementCause, bool)> {
    if membership_authoritative && !still_in_scope {
        Some((RetirementCause::ExpectedRemoval, true))
    } else if !original_current {
        Some((RetirementCause::GenerationLost, false))
    } else if refresh_requested {
        Some((RetirementCause::ExecRefresh, false))
    } else {
        None
    }
}
