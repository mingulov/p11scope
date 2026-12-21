//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

// Returning the actual owned phase on every error prevents a failed callback
// from dropping Raw/H8/report/frame custody or replaying its earlier phase.
macro_rules! retain_on_refusal {
    ($phase:expr, $result:expr) => {
        match $result {
            Ok(value) => value,
            Err(_) => return ($phase, Err(SemanticRefusal::Unavailable)),
        }
    };
}

impl LiveJointMachine {
    #[allow(clippy::too_many_arguments)] // Disjoint canonical owners plus one finite shared budget.
    #[allow(clippy::result_large_err)] // Native callbacks return the original proof/frame without allocating.
    #[allow(clippy::too_many_arguments)] // The acquisition handle joins the existing borrowed authority set.
    pub(super) fn advance<I: JointMachineIo>(
        &mut self,
        phase: Phase,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
        q: Option<&CollectedFinishQ>,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> (Phase, Result<Step, SemanticRefusal>) {
        if !matches!(phase, Phase::Idle) {
            // A non-Idle poll ends any Idle episode: the next Idle
            // episode re-scans absence from scratch (new births,
            // bindings, targets or scopes may have arrived outside Idle).
            self.absence_done = false;
        }
        match phase {
            phase @ (Phase::FinishStopReady(_) | Phase::FinishStopReport { .. }) => {
                self.advance_finish_stop(phase, lane, coordinator, io, budget, q)
            }
            phase @ Phase::PendingQ { .. } => {
                self.merge_pending_q_phase(phase, lane, coordinator, budget)
            }
            Phase::Idle => {
                let reserve = coordinator.registry().semantic_storage_reserver();
                // A direct binder can admit between Idle polls without
                // staging EVENTS or entering a non-Idle phase. Any move in
                // the admission revision or required-target count since the
                // last Idle poll invalidates the completed flag and restarts
                // a partial scan from scratch, so the new caller is examined
                // before collection. Unchanged inputs keep skipping.
                let cur_revision = coordinator.semantic_absence_revision();
                let cur_required = lane.subset().required().len();
                let inputs_moved =
                    cur_revision != self.absence_revision || cur_required != self.absence_required;
                if inputs_moved {
                    self.absence_done = false;
                    self.absence_binding = 0;
                    self.absence_after = None;
                    self.absence_entry = 0;
                }
                self.absence_revision = cur_revision;
                self.absence_required = cur_required;
                // No collection, binder or New can precede this scan. One
                // accepted current image is paired with one real attached
                // target per action; no Mapped-only selector/cross-product.
                // A sliced recovery that just completed continues its
                // pre-void visit below (void check, then collection on
                // the honest remainder) instead of restarting the
                // scan: the next visit scans normally. The skip never
                // skips new inputs: when the revision or required set
                // moved (an admission during the drain), the rescan
                // runs before any collection.
                let skip_absence = std::mem::take(&mut self.skip_absence_once) && !inputs_moved;
                // An Idle episode whose absence scan already completed
                // skips the re-scan and runs the void every poll.
                let scan_open =
                    !skip_absence && q.is_none() && self.grant.is_some() && !self.absence_done;
                if scan_open
                    && let Some((binding, adapter)) =
                        coordinator.joint_absence_parts(self.absence_binding)
                {
                    let target = match self.absence_after {
                        Some(after) => lane
                            .subset()
                            .required()
                            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                            .next(),
                        None => lane.subset().required().iter().next(),
                    }
                    .map(|(object, slots)| (*object, slots.first().copied()));
                    budget.spend(1);
                    let Some((object, slot)) = target else {
                        self.absence_binding += 1;
                        self.absence_after = None;
                        self.absence_entry = 0;
                        return (Phase::Idle, Ok(Step::Continue));
                    };
                    if !binding.scope_current() || binding.domain() != lane.domain() {
                        self.absence_after = Some(object);
                        self.absence_entry = 0;
                        return (Phase::Idle, Ok(Step::Continue));
                    }
                    // The retained table is inspected one entry per shared
                    // action. A budget-one retry resumes its exact position,
                    // rather than rescanning every prior witness/negative.
                    if let Some(matches) = self.births.subject_at(
                        self.absence_entry,
                        binding,
                        lane.subset().pins(),
                        object,
                    ) {
                        if matches {
                            self.absence_after = Some(object);
                            self.absence_entry = 0;
                        } else {
                            self.absence_entry += 1;
                        }
                        return (Phase::Idle, Ok(Step::Continue));
                    }
                    let Some(slot) = slot else {
                        return (
                            Phase::Idle,
                            Err(SemanticRefusal::Attachment(
                                AttachmentSite::JointAbsenceSlot,
                            )),
                        );
                    };
                    let Some(nested) = lane
                        .subset()
                        .pins()
                        .retained_target_copy_allocation_charge(object)
                    else {
                        return (Phase::Idle, Err(SemanticRefusal::ProviderStorage));
                    };
                    let Some(query_bytes) = io.absence_query_storage_bytes(lane, object, nested)
                    else {
                        return (Phase::Idle, Err(SemanticRefusal::ProviderStorage));
                    };
                    let slot_storage = match self.births.reserve_for(&reserve, nested) {
                        Ok(storage) => storage,
                        Err(()) => return (Phase::Idle, Err(SemanticRefusal::ProviderStorage)),
                    };
                    let query_storage = match reserve.reserve(query_bytes) {
                        Ok(storage) => storage,
                        Err(_) => return (Phase::Idle, Err(SemanticRefusal::ProviderStorage)),
                    };
                    let acquired = io.acquire_absence(lane, binding, slot, adapter);
                    // Native maps/parsed paths/confirmation/watch temporaries
                    // have dropped. The returned negative's original watched
                    // copy remains covered by slot_storage's nested lease.
                    drop(query_storage);
                    match acquired {
                        Ok(negative) => {
                            if !negative.matches_binding_target(
                                binding,
                                lane.subset().pins(),
                                object,
                            ) || slot_storage.retain_absence(negative).is_err()
                            {
                                return (Phase::Idle, Err(SemanticRefusal::Unavailable));
                            }
                            self.absence_after = Some(object);
                            self.absence_entry = 0;
                            return (Phase::Idle, Ok(Step::Yield));
                        }
                        Err(_) => {
                            // No absence authority was acquired. The actual
                            // later New may still choose only its real Exec
                            // path; this does not manufacture a negative.
                            self.absence_after = Some(object);
                            self.absence_entry = 0;
                            return (Phase::Idle, Ok(Step::Continue));
                        }
                    }
                } else if scan_open {
                    // The scan ran out of bindings: mark it complete for
                    // this Idle episode and reset the cursors for the next
                    // episode's fresh scan.
                    self.absence_done = true;
                    self.absence_binding = 0;
                    self.absence_after = None;
                    self.absence_entry = 0;
                }
                // A Joint fault never stops S1: a linked stream broken
                // while ingesting fences the consumed history and
                // re-syncs above it on this collect, refusing no key.
                // The void returns no seal failure, so it names its own
                // ending here; the break quantum's seal gap and the
                // fenced keys' later seals are disclosed separately.
                // A void the semantic pool cannot pay for yet is retried on
                // later running Idle ticks (it is idempotent and
                // all-or-nothing): the tick yields instead of refusing, so
                // a briefly short pool never takes the disposition gate.
                // The wait is bounded: the pool may be full of the very
                // custody the void would free, and collection waits behind
                // it, so after MAX_UNPAID_VOID_YIELDS consecutive yields
                // the void takes the named disposition path as before. A
                // finish keeps the refusal, so a stop never waits on the
                // pool.
                //
                // A started void with reservation sweep work holds the
                // machine in Phase::Voiding (at most 64 leaf units per
                // credit, INV-2), deferring the drop, gap disclosure and
                // collection below until the sweep completes. Small voids
                // finish inside the start and take the immediate path.
                if coordinator.joint_capture().void_cleanup_pending() {
                    return (Phase::Voiding, Ok(Step::Continue));
                }
                if self.producers.journal_linked() {
                    // The void runs sliced through resumable phases:
                    // the start only begins it, and sweep or recovery
                    // slices run in Phase::Voiding (progressing, not
                    // unpaid) before disposal and collection.
                    let started = match coordinator.joint_capture_mut().start_void_ingest_break() {
                        Ok(started) => {
                            self.unpaid_void_yields = 0;
                            started
                        }
                        Err(RawQuantumRefusal::Resource(_))
                            if q.is_none() && self.unpaid_void_yields < MAX_UNPAID_VOID_YIELDS =>
                        {
                            self.unpaid_void_yields += 1;
                            return (Phase::Idle, Ok(Step::Yield));
                        }
                        Err(_) => return (Phase::Idle, Err(SemanticRefusal::Unavailable)),
                    };
                    if started && coordinator.joint_capture().void_cleanup_pending() {
                        // The transition credit pays the stream void's
                        // synchronous start work; a begun scoped
                        // recovery charges exactly per entry in its
                        // slices, so it takes no credit here.
                        if !coordinator.joint_capture().scoped_recovery_pending() {
                            budget.spend(1);
                        }
                        return (Phase::Voiding, Ok(Step::Continue));
                    }
                    if started {
                        // An idle void strands staged-but-unreduced
                        // calls: a Joint feed's seal can wait
                        // (BoundNotReady) behind a long call from the
                        // same process that is still running, so its
                        // completed calls stay staged while the frame
                        // finishes normally — no failure, no floor.
                        // The void wipes their H8 and claims, and the
                        // next frame's fallback verification would
                        // trip over them, so dispose them as counted
                        // history, preserving their observed
                        // completions, in the resumable staged phase
                        // below (at most 64 leaf units per credit).
                        // A no-op unless calls were staged. Pinned by
                        // the held-call twin and the long-bucket twin.
                        // (A stashed pre-void outcome is instead
                        // retained as plain S1 with a counted gap and
                        // the lane continues; see the N1 twin.) A
                        // scoped void strands nothing more: the
                        // re-arm already discarded the stuck session,
                        // and healthy history survived the void
                        // itself. One that published inside its start
                        // files the void's gap here and collects
                        // without the staged phase; a sliced recovery
                        // takes the same skip at Voiding completion.
                        let scoped = matches!(
                            coordinator.joint_capture_mut().take_last_void_scope(),
                            Some(
                                crate::semantics_objects::journal::joint_driver::JointVoidScope::Scoped
                            )
                        );
                        if scoped {
                            coordinator.note_scope_gap(
                                crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                                format!(
                                    "joint_void_{}_history_loss",
                                    crate::semantics_objects::journal::joint_driver::INGEST_BREAK_VOID_GAP
                                        .label()
                                ),
                            );
                            // Stream voids return no seal failure, so no
                            // delivery queues their reseed: queue the live
                            // Joint feeds the void ends here, so the Births
                            // phase re-arms them for one more birth.
                            coordinator.queue_reseed_for_joint_feeds();
                        } else {
                            coordinator.start_staged_disposal();
                            // Same reseed queue as the scoped path: the
                            // void ended feeds here too, and staged
                            // disposal does not re-arm them.
                            coordinator.queue_reseed_for_joint_feeds();
                            budget.spend(1);
                            return (Phase::VoidingStaged, Ok(Step::Continue));
                        }
                    }
                }
                // Recompute the collection allowance after recovery:
                // the void above spent from this same budget, so a
                // pre-recovery allowance is stale. A tick with no
                // budget left yields before I/O; collection resumes
                // next tick.
                let work = budget.remaining_actions.min(MAX_PENDING);
                if work == 0 {
                    return (Phase::Idle, Ok(Step::Yield));
                }
                let collected = match q {
                    Some(q) => io.collect_raw_at_q(
                        lane,
                        coordinator.joint_capture_mut().adapter_mut(),
                        &reserve,
                        q,
                        RAW_CAPACITY,
                        work,
                    ),
                    None => io.collect_raw(
                        lane,
                        coordinator.joint_capture_mut().adapter_mut(),
                        &reserve,
                        RAW_CAPACITY,
                        work,
                    ),
                };
                let (raw, poll) = retain_on_refusal!(Phase::Idle, collected);
                let poll = poll.expect("positive initial work actually polls the original cursor");
                budget.spend(poll.attempted.max(1));
                let Some(ledger) = raw.ledger_binding() else {
                    return (
                        Phase::Collecting(Collected {
                            raw,
                            attempted: poll.attempted,
                            poll,
                            reports: None,
                            request_pulled: false,
                            h0_idle_passes: 0,
                            h0_guard_trip: None,
                            pregrant_first_poll: Some(Instant::now()),
                        }),
                        Err(SemanticRefusal::Unavailable),
                    );
                };
                self.ledger = Some(ledger);
                (
                    Phase::Collecting(Collected {
                        raw,
                        attempted: poll.attempted,
                        poll,
                        reports: None,
                        request_pulled: false,
                        h0_idle_passes: 0,
                        h0_guard_trip: None,
                        pregrant_first_poll: Some(Instant::now()),
                    }),
                    Ok(Step::Continue),
                )
            }
            Phase::Voiding => {
                // One resumable void credit: at most 64 leaf units of
                // slot/link sweep, debiting one action — or one scoped
                // recovery slice, debiting exactly what it drove (per
                // entry, like the bounded seam, so collection behind
                // it sees the honest remainder; an empty completion
                // spends nothing but still needs the live budget).
                // Collection and publication stay deferred until the
                // sweep completes and the owner publishes the fenced
                // void. Shared by running and Finish (both arrive here
                // from Idle).
                if !budget.available() {
                    return (Phase::Voiding, Ok(Step::Yield));
                }
                let scoped = coordinator.joint_capture().scoped_recovery_pending();
                let units = if scoped {
                    budget.remaining_actions.min(64)
                } else {
                    64
                };
                let (done, spent) = coordinator.joint_capture_mut().poll_void_cleanup(units);
                budget.spend(if scoped { spent } else { 1 });
                if !done {
                    return (Phase::Voiding, Ok(Step::Continue));
                }
                // Sweep/recovery complete: the owner published the
                // fenced void. A scoped void strands nothing more
                // (the re-arm already discarded the stuck session),
                // so it files the void's gap and returns to Idle to
                // collect, skipping the staged phase; a stream void
                // starts the resumable staged disposal below,
                // retaining the failure and exact per-feed reduction
                // state while deferring gap disclosure and collection
                // until disposal completes, then back to Idle to
                // collect above the fence. Pinned by the held-call
                // twin and the long-bucket twin.
                let scoped = matches!(
                    coordinator.joint_capture_mut().take_last_void_scope(),
                    Some(crate::semantics_objects::journal::joint_driver::JointVoidScope::Scoped)
                );
                if scoped {
                    coordinator.note_scope_gap(
                        crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                        format!(
                            "joint_void_{}_history_loss",
                            crate::semantics_objects::journal::joint_driver::INGEST_BREAK_VOID_GAP
                                .label()
                        ),
                    );
                    // Stream voids return no seal failure, so no
                    // delivery queues their reseed: queue the live
                    // Joint feeds the void ends here, so the Births
                    // phase re-arms them for one more birth. Same call
                    // as the synchronous Idle completion above; a void
                    // completes in exactly one of the two places.
                    coordinator.queue_reseed_for_joint_feeds();
                    self.skip_absence_once = true;
                    return (Phase::Idle, Ok(Step::Continue));
                }
                coordinator.start_staged_disposal();
                // Same reseed queue as the scoped path, before staged
                // disposal drains: the void ended feeds here, and the
                // disposal never re-arms them.
                coordinator.queue_reseed_for_joint_feeds();
                (Phase::VoidingStaged, Ok(Step::Continue))
            }
            Phase::VoidingStaged => {
                // One resumable disposal credit: at most 64 leaf units
                // of feed visits, staged heads and link walks, debiting
                // one action. The published fenced failure and per-feed
                // reduction state stay retained; collection and gap
                // disclosure wait until disposal completes. Shared by
                // running and Finish (both arrive here from Voiding or
                // Idle's immediate path).
                if !budget.available() {
                    return (Phase::VoidingStaged, Ok(Step::Yield));
                }
                let (done, _spent) = coordinator.poll_staged_disposal(64);
                budget.spend(1);
                if !done {
                    return (Phase::VoidingStaged, Ok(Step::Continue));
                }
                coordinator.note_scope_gap(
                    crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                    format!(
                        "joint_void_{}_history_loss",
                        crate::semantics_objects::journal::joint_driver::INGEST_BREAK_VOID_GAP
                            .label()
                    ),
                );
                (Phase::Idle, Ok(Step::Continue))
            }
            Phase::Collecting(mut original) => {
                // The H0 leaf accepts at most MAX_PENDING ordinary records.
                // Total wire capacity and actual ordinary/H0 room are
                // independent. BEGIN-only prefixes may cross wire1024.
                // While reservations outside this quantum share the
                // ledger's table, a backlog closes at the table's room: its
                // later records wait on the wire for the next quantum,
                // never refused for want of a reservation.
                let shared_full = original
                    .raw
                    .shared_intake_room(coordinator.joint_capture().ledger())
                    == Some(0);
                if !original.poll.backlog
                    || original.attempted >= RAW_CAPACITY
                    || original.raw.pending_h0_records() >= MAX_PENDING
                    || shared_full
                {
                    let failed = retain_on_refusal!(
                        Phase::Collecting(original),
                        original.raw.h0_input(lane.domain(), MAX_PENDING)
                    )
                    .1;
                    let requested =
                        q.is_some() || matches!(self.demand, Some(Demand::Requested { .. }));
                    let unrequested_empty = original.attempted == 0 && !requested;
                    let needs_first_end = original.attempted != 0
                        && original.raw.pending_h0_records() == 0
                        && self.grant.is_none()
                        && !failed
                        && !requested
                        && original.attempted < RAW_CAPACITY
                        && !shared_full;
                    // Pre-grant extension on a linked lane: a quantum with
                    // an in-flight journaled START, or with only count-only
                    // setup calls among its H0 records, stays open for the
                    // late rows — within the capacity, table and wall-time
                    // bounds, and never past a failed collection, a
                    // request, or Q.
                    #[cfg(test)]
                    let posed_pregrant_timeout = self.pose_pregrant_close_timeout;
                    #[cfg(not(test))]
                    let posed_pregrant_timeout = false;
                    let pregrant_timed_out = || {
                        posed_pregrant_timeout
                            || original.pregrant_first_poll.is_none_or(|since| {
                                Instant::now().duration_since(since) >= PREGRANT_CLOSE_TIMEOUT
                            })
                    };
                    // Short-circuit: the expensive inputs (the
                    // open-START and count-only scans, the wall-time
                    // read) evaluate only behind the cheap gate, so
                    // unlinked, post-grant, failed and requested lanes
                    // pay nothing here. The inputs are retained for
                    // the close-reason counter below.
                    let pre_grant = self.grant.is_none();
                    let journal_linked = self.producers.journal_linked();
                    let cheap_open = pre_grant && journal_linked && !failed && !requested;
                    let pregrant_inputs = cheap_open.then(|| PregrantExtendInputs {
                        pre_grant,
                        journal_linked,
                        failed,
                        requested,
                        attempted: original.attempted,
                        pending_h0: original.raw.pending_h0_records(),
                        begin_table_full_or_refused: original.raw.begin_table_full_or_refused()
                            || shared_full,
                        hold_open: original.raw.has_open_affecting_start()
                            || original.raw.h0_records_all_count_only(lane.subset().plan()),
                        timed_out: pregrant_timed_out(),
                    });
                    let pregrant_extend = pregrant_inputs.is_some_and(should_extend);
                    if !unrequested_empty && !needs_first_end && !pregrant_extend {
                        // A requested transaction must not bind on a stale
                        // no-backlog poll: rows may have landed since idle
                        // services last pulled. The finish's first advance
                        // is requested too (it carries Q), so it takes the
                        // same one fresh pull past the begin; the flag keeps
                        // the quiet case to a single wasted pull per
                        // transaction.
                        if requested && original.attempted == 0 && !original.request_pulled {
                            original.request_pulled = true;
                        } else {
                            // F4: count the pre-grant linked close under
                            // its first failing conjunct. Behind the
                            // cheap gate the retained inputs name it;
                            // before the gate only the cheap facts can
                            // have failed.
                            if pre_grant && journal_linked {
                                let reason = match pregrant_inputs {
                                    Some(inputs) => pregrant_close_reason(inputs, q.is_some())
                                        .expect("a declined extension names its cause"),
                                    None if failed => PregrantCloseReason::Custody,
                                    None => {
                                        debug_assert!(requested, "the cheap gate names its cause");
                                        if q.is_some() {
                                            PregrantCloseReason::Q
                                        } else {
                                            PregrantCloseReason::Request
                                        }
                                    }
                                };
                                self.note_pregrant_close(reason);
                            }
                            budget.spend(1);
                            return (Phase::Binding(original), Ok(Step::Continue));
                        }
                    }
                }
                let work = budget
                    .remaining_actions
                    .min(MAX_PENDING)
                    .min(RAW_CAPACITY - original.attempted)
                    .min(MAX_PENDING - original.raw.pending_h0_records());
                if work == 0 {
                    return (Phase::Collecting(original), Ok(Step::Yield));
                }
                let continued = match q {
                    Some(q) => io.continue_raw_at_q(
                        lane,
                        &mut original.raw,
                        coordinator.joint_capture_mut().adapter_mut(),
                        q,
                        work,
                    ),
                    None => io.continue_raw(
                        lane,
                        &mut original.raw,
                        coordinator.joint_capture_mut().adapter_mut(),
                        work,
                    ),
                };
                let poll = retain_on_refusal!(Phase::Collecting(original), continued);
                original.attempted += poll.attempted;
                original.poll = poll;
                budget.spend(poll.attempted.max(1));
                let step = if poll.attempted == 0 {
                    Step::Yield
                } else {
                    Step::Continue
                };
                (Phase::Collecting(original), Ok(step))
            }
            Phase::Binding(mut original) => {
                let reserve = coordinator.registry().semantic_storage_reserver();
                let reports = match CollectedReports::new(lane, &original.raw, &reserve) {
                    Ok(reports) => reports,
                    Err(reason) => return (Phase::Binding(original), Err(reason)),
                };
                original.reports = Some(reports);
                let bound = match q {
                    Some(q) => {
                        let discovery = match io.finish_discovery_domain() {
                            Ok(domain) => domain.clone(),
                            Err(reason) => return (Phase::Binding(original), Err(reason)),
                        };
                        super::super::bind_collected_semantic_callers_at_q(
                            coordinator,
                            lane,
                            &mut original.raw,
                            &self.producers,
                            &discovery,
                            q,
                        )
                    }
                    None => super::super::bind_collected_semantic_callers(
                        coordinator,
                        lane,
                        &mut original.raw,
                        &self.producers,
                    ),
                };
                retain_on_refusal!(Phase::Binding(original), bound);
                budget.spend(1);
                (Phase::AwaitH0(original), Ok(Step::Continue))
            }
            Phase::AwaitH0(mut original) => {
                let ticked = match q {
                    Some(q) => io.tick_collected_at_q(
                        lane,
                        coordinator.semantic_bindings_mut().bindings_for_tick(),
                        &mut original.raw,
                        q,
                    ),
                    None => io.tick_collected(
                        lane,
                        coordinator.semantic_bindings_mut().bindings_for_tick(),
                        &mut original.raw,
                    ),
                };
                let batch = retain_on_refusal!(Phase::AwaitH0(original), ticked);
                // A successful at-Q tick can declare loss while still
                // permitting Finish. Keep that declaration on the lane
                // before any fallible merge; later healthy ticks and
                // retries cannot turn it into a lossless final drain.
                if q.is_some()
                    && batch.outcomes().iter().any(|outcome| {
                        matches!(outcome, TickOutcome::Invalidation(loss)
                            if matches!(loss.scope(), InvalidationScope::CoverageFailed))
                    })
                {
                    lane.finish_window_loss = true;
                }
                budget.spend(1);
                let before = original.h0_accumulated();
                let has_pending_scans = batch.has_pending_scans();
                let has_future_job = batch.awaited_jobs_pending();
                let has_hold = batch.awaited_hold_pending();
                let complete = match original
                    .reports
                    .as_mut()
                    .expect("prepaid before New")
                    .merge(batch)
                {
                    Ok(complete) => complete,
                    Err(reason) => {
                        self.note_merge_refused_births(&original);
                        return (Phase::AwaitH0(original), Err(reason));
                    }
                };
                if !complete {
                    if original.note_h0_merge(before, has_pending_scans, has_future_job, has_hold) {
                        original.h0_guard_trip = Some("h0_no_progress_no_job_no_hold_expired");
                        let expired =
                            match io.expire_collected_h0_for_guard(lane, &mut original.raw) {
                                Ok(expired) => expired,
                                Err(reason) => {
                                    return (Phase::AwaitH0(original), Err(reason));
                                }
                            };
                        let complete = match original
                            .reports
                            .as_mut()
                            .expect("prepaid before New")
                            .merge(expired)
                        {
                            Ok(complete) => complete,
                            Err(reason) => {
                                self.note_merge_refused_births(&original);
                                return (Phase::AwaitH0(original), Err(reason));
                            }
                        };
                        if !complete {
                            return (Phase::AwaitH0(original), Err(SemanticRefusal::Unavailable));
                        }
                        let batch = original
                            .reports
                            .as_mut()
                            .expect("same reports")
                            .batch
                            .take()
                            .expect("stage once");
                        coordinator.stage_semantic_batch(batch);
                        return (Phase::Preparing(original), Ok(Step::Continue));
                    }
                    return (Phase::AwaitH0(original), Ok(Step::Yield));
                }
                let batch = original
                    .reports
                    .as_mut()
                    .expect("same reports")
                    .batch
                    .take()
                    .expect("stage once");
                coordinator.stage_semantic_batch(batch);
                (Phase::Preparing(original), Ok(Step::Continue))
            }
            Phase::Preparing(mut original) => {
                let identity = original.raw.h0_identity();
                self.prepared_base = coordinator.registry().published_revision();
                let changed = match self.demand {
                    Some(Demand::Requested { engine_changed }) => {
                        // Attempt recorded before the engine/cgroup callback.
                        self.demand = Some(Demand::Bound {
                            original: identity,
                            base_revision: self.prepared_base,
                        });
                        engine_changed
                    }
                    _ => false,
                };
                budget.spend(1);
                let prepared = match q {
                    Some(q) => io.prepare_publication_at_q_with_acquisition(
                        lane,
                        coordinator,
                        &mut original.raw,
                        changed,
                        q,
                        acquisition,
                    ),
                    None => io.prepare_publication_with_acquisition(
                        lane,
                        coordinator,
                        &mut original.raw,
                        changed,
                        acquisition,
                    ),
                };
                retain_on_refusal!(Phase::PreparationAttempted(original), prepared);
                if q.is_some() && original.attempted == 0 && coordinator.collected_stop_candidate()
                {
                    (Phase::FinishStopReady(original), Ok(Step::Yield))
                } else {
                    (Phase::PreparingAdmissions(original), Ok(Step::Continue))
                }
            }
            Phase::PreparationAttempted(original) => (
                Phase::PreparationAttempted(original),
                Err(SemanticRefusal::Unavailable),
            ),
            Phase::PreparingAdmissions(mut original) => {
                budget.spend(1);
                retain_on_refusal!(
                    Phase::PreparingAdmissions(original),
                    coordinator.prepare_staged_semantic_batch(lane, None)
                );
                // The actual prepared entry/current lease now owns the nested
                // buffers. Refund the overlapping original-report allowance.
                drop(original.reports.take());
                (
                    Phase::BindingKeys {
                        original,
                        cursor: 0,
                    },
                    Ok(Step::Continue),
                )
            }
            Phase::BindingKeys {
                mut original,
                mut cursor,
            } => {
                let Some((prepared, owner)) = coordinator.prepared_joint_parts() else {
                    return (
                        Phase::BindingKeys { original, cursor },
                        Err(SemanticRefusal::Unavailable),
                    );
                };
                if cursor == prepared.entry_count() {
                    budget.spend(1);
                    return (Phase::Ingesting(original), Ok(Step::Continue));
                }
                if let Some(input) = prepared.admission_at(cursor) {
                    if self.grant.is_none()
                        && let Some(q) = q
                    {
                        let discovery = retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            io.finish_discovery_domain()
                        );
                        // A later association comes only from this machine's
                        // real prepared original, never Q's optional metadata.
                        retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            original
                                .raw
                                .validate_preparation(owner.adapter(), &self.producers)
                        );
                        retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            original
                                .raw
                                .validate_collected_q(&self.producers, discovery, q)
                        );
                    }
                    if owner.adapter_mut().bind_admitted_key(input).is_ok() && self.grant.is_none()
                    {
                        let grant = retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            SessionDrainGrant::observe(&self.producers, input)
                        );
                        retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            owner.adapter_mut().bind_session_drain(&grant)
                        );
                        self.grant = Some(grant);
                    }
                    if crate::kinds::function_id(&input.s1_facts().function)
                        .and_then(crate::semantics_objects::journal::endpoint_class)
                        == Some(EndpointClass::ProvedIrrelevant)
                    {
                        retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            original.raw.classify_ordinary(input)
                        );
                    }
                }
                cursor += 1;
                budget.spend(1);
                (Phase::BindingKeys { original, cursor }, Ok(Step::Continue))
            }
            Phase::Ingesting(original) => {
                budget.spend(1);
                let identity = original.raw.h0_identity();
                // Retained COMPLETE/claims need actual ingestion even when
                // no new wire arrived. A canonically quiet original may use
                // the existing negative-only path and its mandatory audit.
                let empty_disposition = if self.grant.is_some() {
                    retain_on_refusal!(
                        Phase::Ingesting(original),
                        original.raw.can_dispose_empty(
                            coordinator.joint_capture().adapter(),
                            &self.producers,
                        )
                    )
                } else {
                    false
                };
                if self.grant.is_none() || empty_disposition {
                    let cause = if self.grant.is_none() {
                        crate::discovery::engine::inventory_coordinator::semantics::BirthDisposeCause::SkippedNoGrant
                    } else {
                        crate::discovery::engine::inventory_coordinator::semantics::BirthDisposeCause::SkippedEmpty
                    };
                    coordinator.dispose_prepared_claims_s1_for_cause(cause);
                    return (Phase::StagingNegative(original), Ok(Step::Continue));
                }
                let result = original.raw.ingest(
                    coordinator.joint_capture_mut().adapter_mut(),
                    &self.producers,
                    self.grant.as_ref().expect("real retained admission grant"),
                );
                match result {
                    Ok(ingested) => (
                        Phase::Claiming {
                            original: ingested,
                            identity,
                            base: self.prepared_base,
                        },
                        Ok(Step::Continue),
                    ),
                    Err((raw, _)) => (
                        Phase::Ingesting(Collected { raw, ..original }),
                        Err(SemanticRefusal::Unavailable),
                    ),
                }
            }
            Phase::StagingNegative(original) => {
                budget.spend(1);
                if coordinator.stage_next_prepared_admission(
                    self.grant.is_none(),
                    self.producers.journal_linked(),
                ) {
                    return (Phase::StagingNegative(original), Ok(Step::Continue));
                }
                if !coordinator.finish_prepared_semantic_batch(lane) {
                    return (
                        Phase::StagingNegative(original),
                        Err(SemanticRefusal::Unavailable),
                    );
                }
                let identity = original.raw.h0_identity();
                let reason = if self.finish_original == Some(identity) {
                    RawDisposeReason::TerminalLoss
                } else if original.attempted == 0 {
                    RawDisposeReason::Empty
                } else if original.attempted == RAW_CAPACITY {
                    RawDisposeReason::Capacity
                } else {
                    RawDisposeReason::NoAdmission
                };
                match original.raw.dispose_without_ingest(
                    coordinator.joint_capture_mut(),
                    &self.producers,
                    reason,
                ) {
                    Ok(disposed) => {
                        // Ruling O6-2b: a pre-key disposal's open calls
                        // are counted, named loss: one typed gap row per
                        // image with its exact call count. The images
                        // re-enter Joint at the next admission that
                        // binds above the disposal's fence.
                        if let Some(gap) = disposed.failure().map(|failure| failure.gap)
                            && crate::semantics_objects::journal::joint_driver::pregrant_loss_gap_reason(gap, 0)
                                .is_some()
                        {
                            for &calls in disposed.pregrant_losses() {
                                if let Some(reason) = crate::semantics_objects::journal::joint_driver::pregrant_loss_gap_reason(gap, calls) {
                                    coordinator.note_scope_gap(
                                        crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                                        reason,
                                    );
                                }
                            }
                            // F4: the close-reason counts for the R2 decision,
                            // only when the disposal released open calls.
                            #[cfg(debug_assertions)]
                            if !disposed.pregrant_losses().is_empty() {
                                eprintln!(
                                "p11scope: pre-grant disposal released open calls as loss: \
                                 reason={reason:?} closes={:?} images={}",
                                self.pregrant_close_counts,
                                disposed.pregrant_losses().len(),
                            );
                            }
                        }
                        (
                            Phase::Negative {
                                original: disposed,
                                identity,
                                base: self.prepared_base,
                            },
                            Ok(Step::Continue),
                        )
                    }
                    Err((raw, _)) => (
                        Phase::StagingNegative(Collected { raw, ..original }),
                        Err(SemanticRefusal::Unavailable),
                    ),
                }
            }
            Phase::Claiming {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                let next = retain_on_refusal!(
                    Phase::Claiming {
                        original,
                        identity,
                        base
                    },
                    coordinator.claim_next_prepared_admission(&self.producers, &original)
                );
                let phase = if next.is_some() {
                    Phase::Claiming {
                        original,
                        identity,
                        base,
                    }
                } else {
                    Phase::InstallingClosure {
                        original,
                        identity,
                        base,
                    }
                };
                (phase, Ok(Step::Continue))
            }
            Phase::InstallingClosure {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                let installed = retain_on_refusal!(
                    Phase::InstallingClosure {
                        original,
                        identity,
                        base
                    },
                    native_for_phase(io, lane, &self.births, q, |io| coordinator
                        .joint_capture_mut()
                        .adapter_mut()
                        .install_closure_grant(&SessionClosureGrant::observe(io.attachment())))
                );
                if !installed {
                    return (
                        Phase::InstallingClosure {
                            original,
                            identity,
                            base,
                        },
                        Err(SemanticRefusal::Unavailable),
                    );
                }
                // End the immutable Capture/native view before the actual
                // candidate consumer mutably validates that same Capture.
                (
                    Phase::Births {
                        original,
                        identity,
                        base,
                    },
                    Ok(Step::Continue),
                )
            }
            Phase::Births {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                // D2 structural exit: every pass accounts at the
                // wrapper's single point. Only a batch that is not
                // this lane's escapes as Err (owner refusals) and
                // retains Births untouched, exactly as before; all
                // other refusals terminate inside the wrapper as
                // counted loss rows, and the machine advances.
                let disposition = retain_on_refusal!(
                    Phase::Births {
                        original,
                        identity,
                        base
                    },
                    coordinator.decide_joint_births(
                        &original,
                        &self.producers,
                        &mut self.births,
                        |candidate, absence, input, binding, proof, adapter| match q {
                            Some(q) => io.consume_birth_at_q(
                                lane, candidate, absence, input, binding, proof, adapter, q
                            ),
                            None => io.consume_birth(
                                lane, candidate, absence, input, binding, proof, adapter
                            ),
                        },
                    )
                );
                // The Births tail, bounded per step: re-offer
                // transiently refused births (evict each named key's
                // router observation so a fresh instance can carry a
                // new birth; a key the lane cannot re-offer lands its
                // original refusal as final, exactly once), tick the
                // reseed cooldowns and fallback backoffs, re-queue
                // images whose feeds still wait on a rebirth, then
                // process reseed work items: clear each image's
                // pinned bootstrap cuts (stale below-cut evidence
                // would mismatch its fresh birth), then re-arm its
                // router retries so its next continued observation
                // offers one more birth at/above the fence. At most
                // one stride of leaf units per step; the rest resumes
                // next step from its cursor. Images the lane cannot
                // re-arm (unknown, retired, or a shell lane with no
                // capture) stay S1Only with their deferred gap
                // already disclosed. Every refusal the tail meets
                // (an oversized or capped re-offer, a retry left
                // unarmed at the router's cap) is counted and named
                // inside it; the typed record is test accounting.
                let tail =
                    coordinator.run_births_tail(disposition.reoffers, lane.live_capture_mut());
                #[cfg(test)]
                lane.note_reseed_rearms_for_test(&tail.rearm_started);
                #[cfg(not(test))]
                let _ = tail;
                (
                    Phase::Staging {
                        original,
                        identity,
                        base,
                    },
                    Ok(Step::Continue),
                )
            }
            Phase::Staging {
                mut original,
                identity,
                base,
            } => {
                budget.spend(1);
                let staged = coordinator
                    .stage_next_prepared_admission_with_disposition(&self.producers, &mut original);
                let more = match staged {
                    Ok(more) => more,
                    Err(reason) => {
                        let stage = coordinator
                            .prepared_staging_progress(lane)
                            .map_or(0, |(_, stage, _, _)| stage);
                        self.staging_detail = Some(StagingDetail::StageNext { reason, stage });
                        return (
                            Phase::Staging {
                                original,
                                identity,
                                base,
                            },
                            Err(SemanticRefusal::Unavailable),
                        );
                    }
                };
                if more {
                    return (
                        Phase::Staging {
                            original,
                            identity,
                            base,
                        },
                        Ok(Step::Continue),
                    );
                }
                if !coordinator.finish_prepared_semantic_batch(lane) {
                    let (claim, stage, len, domain) = coordinator
                        .prepared_staging_progress(lane)
                        .unwrap_or((0, 0, 0, false));
                    self.staging_detail = Some(StagingDetail::Finish {
                        claim,
                        stage,
                        len,
                        domain,
                    });
                    return (
                        Phase::Staging {
                            original,
                            identity,
                            base,
                        },
                        Err(SemanticRefusal::Unavailable),
                    );
                }
                (
                    Phase::Auditing {
                        original,
                        identity,
                        base,
                    },
                    Ok(Step::Continue),
                )
            }
            Phase::Auditing {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                let mut original = Some(original);
                let result = native_for_phase(io, lane, &self.births, q, |io| {
                    let attachment = io.attachment();
                    let (_, _, fault) = io.into_parts();
                    coordinator.audit_ingested_quantum(
                        original.take().expect("one actual ingestion"),
                        &self.producers,
                        attachment,
                        &ActualFault(fault),
                    )
                });
                match result {
                    Ok(Ok(frame)) => {
                        self.audit_refusal = None;
                        self.audit_refusal_detail = None;
                        (
                            Phase::Audited {
                                frame: Some(frame),
                                identity,
                                base,
                            },
                            Ok(Step::Continue),
                        )
                    }
                    Ok(Err((ingested, reason))) => {
                        self.audit_refusal = Some(reason.code());
                        // Name which subject check disagreed with the
                        // mark, re-read at the refused quantum's
                        // frontier; other codes carry no subject.
                        self.audit_refusal_detail =
                            if reason == RawQuantumRefusal::DispositionMismatch {
                                coordinator.joint_s1only_mismatch_detail(ingested.frontier())
                            } else {
                                None
                            };
                        (
                            Phase::Auditing {
                                original: ingested,
                                identity,
                                base,
                            },
                            Err(SemanticRefusal::Unavailable),
                        )
                    }
                    Err(reason) => (
                        Phase::Auditing {
                            original: original
                                .expect("native construction refused before acquisition"),
                            identity,
                            base,
                        },
                        Err(reason),
                    ),
                }
            }
            Phase::Negative {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                let mut original = Some(original);
                let result = native_for_phase(io, lane, &self.births, q, |io| {
                    let attachment = io.attachment();
                    let (_, _, fault) = io.into_parts();
                    coordinator.audit_disposed_quantum(
                        original.take().expect("one original negative"),
                        &self.producers,
                        attachment,
                        &ActualFault(fault),
                    )
                });
                match result {
                    Ok(Ok(frame)) => (
                        Phase::Audited {
                            frame: Some(frame),
                            identity,
                            base,
                        },
                        Ok(Step::Continue),
                    ),
                    Ok(Err((disposed, _))) => (
                        Phase::Negative {
                            original: disposed,
                            identity,
                            base,
                        },
                        Err(SemanticRefusal::Unavailable),
                    ),
                    Err(reason) => (
                        Phase::Negative {
                            original: original
                                .expect("native construction refused before acquisition"),
                            identity,
                            base,
                        },
                        Err(reason),
                    ),
                }
            }
            Phase::Audited {
                mut frame,
                identity,
                base,
            } => {
                let before = budget.remaining_actions;
                let final_original = self.finish_original == Some(identity);
                #[cfg(test)]
                let wedged = self.pose_no_progress_poll;
                #[cfg(not(test))]
                let wedged = false;
                let result = if wedged {
                    Ok(Ok(JointCommitProgress::Pending))
                } else {
                    native_for_phase(io, lane, &self.births, q, |io| {
                        if final_original {
                            coordinator.commit_joint_finish_batch_with_io(
                                io,
                                &self.producers,
                                &mut frame,
                                &mut self.finish_disposed,
                                &mut self.finish_completed,
                                &mut budget.remaining_actions,
                            )
                        } else {
                            coordinator.commit_joint_batch_with_io(
                                io,
                                &self.producers,
                                &mut frame,
                                &mut budget.remaining_actions,
                            )
                        }
                    })
                };
                // No-progress signal for the finish bound, measured before
                // the yield below forces its own action spend.
                let progressed = budget.remaining_actions != before;
                if !progressed {
                    budget.spend(1);
                }
                match result {
                    Ok(Ok(JointCommitProgress::Published(receipt))) => {
                        self.finish_no_progress_polls = 0;
                        self.audit_no_progress_polls = 0;
                        self.finish_no_progress_since = None;
                        // The EVENTS ring-loss and length-stash polls
                        // move to the post-publish phase: they are
                        // native counter reads, so each runs only
                        // against its own budgeted action instead of
                        // past an exhausted slice. The counters are
                        // cumulative, so a deferred rise discloses on
                        // the next budgeted pass, never silently.
                        (
                            Phase::PublishedLossPoll {
                                receipt,
                                identity,
                                base,
                                final_original,
                                ring_polled: false,
                                stash_insert_polled: false,
                                stash_mismatch_polled: false,
                            },
                            Ok(Step::Continue),
                        )
                    }
                    Ok(Ok(JointCommitProgress::Pending)) => {
                        // Wall-time no-progress bound, finish and
                        // running alike: a wedged audit spends nothing
                        // and publishes nothing, forever. Spending and
                        // publication reset the stall clock; the bound
                        // records a named gap, latches the trip cause
                        // for the re-arm's counted gaps (or the exit
                        // hold's stderr disclosure when the re-arm is
                        // refused), and refuses, keeping the retained
                        // frame and its audit tags for the abandon and
                        // diagnosis. The two modes share the clock but
                        // count separately; a mode flip restarts it, so
                        // a running stall and a finish stall never fuse
                        // into one trip.
                        if !progressed {
                            if q.is_some() {
                                if self.audit_no_progress_polls > 0 {
                                    self.finish_no_progress_since = None;
                                }
                                self.audit_no_progress_polls = 0;
                                self.finish_no_progress_polls =
                                    self.finish_no_progress_polls.saturating_add(1);
                                let now = Instant::now();
                                let since = *self.finish_no_progress_since.get_or_insert(now);
                                let stalled = now.duration_since(since);
                                if stalled >= JOINT_FINISH_NO_PROGRESS_TIMEOUT {
                                    let polls = self.finish_no_progress_polls;
                                    let watermarks = frame
                                        .as_ref()
                                        .map(IngestedJointQuantum::no_progress_watermarks);
                                    self.finish_no_progress_trip =
                                        Some(FinishNoProgressTrip { polls, stalled });
                                    coordinator.note_scope_gap(
                                        "joint finish made no progress".to_string(),
                                        format!(
                                            "{}s without progress across {} consecutive finish polls in \
                                             Audited; abandoning the finish for exit; \
                                             h0_below={:?}, staged_max={:?}, floor={:?}",
                                            stalled.as_secs(),
                                            polls,
                                            watermarks.map(|bounds| bounds.0),
                                            watermarks.and_then(|bounds| bounds.1),
                                            watermarks.and_then(|bounds| bounds.2),
                                        ),
                                    );
                                    return (
                                        Phase::Audited {
                                            frame,
                                            identity,
                                            base,
                                        },
                                        Err(SemanticRefusal::Unavailable),
                                    );
                                }
                            } else {
                                if self.finish_no_progress_polls > 0 {
                                    self.finish_no_progress_since = None;
                                }
                                self.finish_no_progress_polls = 0;
                                self.audit_no_progress_polls =
                                    self.audit_no_progress_polls.saturating_add(1);
                                let now = Instant::now();
                                let since = *self.finish_no_progress_since.get_or_insert(now);
                                let stalled = now.duration_since(since);
                                if stalled >= JOINT_FINISH_NO_PROGRESS_TIMEOUT {
                                    // Watchdog park (partial, never stop):
                                    // delivery-stuck consumers degrade
                                    // with counted loss and the frame
                                    // continues past them; only a frame
                                    // no park can unblock trips into
                                    // abandon and re-arm. A seal
                                    // barrier skips the park: its
                                    // stuck consumers trip into re-arm
                                    // and scoped void (which sheds the
                                    // barrier) instead of degrading
                                    // every frame behind it. A fresh
                                    // stall clock covers the resumed
                                    // frame (forced-fallback deliveries
                                    // take budgeted polls). The barrier
                                    // scan and the park run bounded
                                    // (one stride per tick) on a small
                                    // watchdog reserve, not the tick's
                                    // remaining budget, so a tight tick
                                    // never starves the trip decision;
                                    // either may still yield and resume
                                    // next tick on huge tables (the
                                    // stall clock keeps running, so a
                                    // genuinely wedged frame still
                                    // trips). A completed barrier
                                    // decision is retained while the
                                    // same frame and frontier stand,
                                    // so a scan that consumed its
                                    // whole reserve still leaves the
                                    // next tick's reserve to the park.
                                    let mut watchdog_budget =
                                        crate::semantics_objects::journal::SCOPED_RECOVERY_SLICE;
                                    // Reuse the retained barrier decision
                                    // while the same frame and frontier
                                    // stand: a clear scan that consumed
                                    // its whole reserve hands this
                                    // tick's reserve to the park
                                    // instead of rescanning. A changed
                                    // frame or frontier rescans.
                                    let frontier =
                                        coordinator.joint_capture().adapter().consumed_frontier();
                                    let barrier = match self
                                        .watchdog_barrier_decision
                                        .as_ref()
                                        .and_then(|decision| decision.matches(identity, frontier))
                                    {
                                        Some(barrier) => barrier,
                                        None => {
                                            let mut scan_budget = watchdog_budget;
                                            let barrier = match coordinator
                                                .joint_capture_mut()
                                                .adapter_mut()
                                                .has_seal_barrier_bounded(&mut scan_budget)
                                            {
                                                crate::semantics_objects::journal::BarrierCheck::Barrier => {
                                                    true
                                                }
                                                crate::semantics_objects::journal::BarrierCheck::Clear => {
                                                    false
                                                }
                                                crate::semantics_objects::journal::BarrierCheck::BirthMismatch => {
                                                    // The watchdog park check scans barrier
                                                    // only, never birth coverage.
                                                    unreachable!(
                                                        "watchdog barrier scan never reports birth mismatch"
                                                    )
                                                }
                                                crate::semantics_objects::journal::BarrierCheck::Yielded => {
                                                    return (
                                                        Phase::Audited {
                                                            frame,
                                                            identity,
                                                            base,
                                                        },
                                                        Ok(Step::Yield),
                                                    );
                                                }
                                            };
                                            watchdog_budget = scan_budget;
                                            self.watchdog_barrier_decision =
                                                Some(WatchdogBarrierDecision {
                                                    identity,
                                                    frontier,
                                                    barrier,
                                                });
                                            barrier
                                        }
                                    };
                                    let parked = if barrier {
                                        0
                                    } else {
                                        match frame.as_mut().map(|frame| {
                                            frame.park_stuck_consumers_bounded(&mut watchdog_budget)
                                        }) {
                                            None | Some(
                                                crate::semantics_objects::journal::joint_audit::ParkProgress::Done(
                                                    0,
                                                ),
                                            ) => 0,
                                            Some(
                                                crate::semantics_objects::journal::joint_audit::ParkProgress::Done(
                                                    parked,
                                                ),
                                            ) => parked,
                                            Some(
                                                crate::semantics_objects::journal::joint_audit::ParkProgress::Yielded,
                                            ) => {
                                                return (
                                                    Phase::Audited {
                                                        frame,
                                                        identity,
                                                        base,
                                                    },
                                                    Ok(Step::Yield),
                                                );
                                            }
                                        }
                                    };
                                    if parked > 0 {
                                        self.audit_no_progress_polls = 0;
                                        self.finish_no_progress_polls = 0;
                                        self.finish_no_progress_since = None;
                                        return (
                                            Phase::Audited {
                                                frame,
                                                identity,
                                                base,
                                            },
                                            Ok(Step::Yield),
                                        );
                                    }
                                    let polls = self.audit_no_progress_polls;
                                    let watermarks = frame
                                        .as_ref()
                                        .map(IngestedJointQuantum::no_progress_watermarks);
                                    self.audit_no_progress_trip =
                                        Some(FinishNoProgressTrip { polls, stalled });
                                    coordinator.note_scope_gap(
                                        "joint audit made no progress".to_string(),
                                        format!(
                                            "{}s without progress across {} consecutive commit polls in \
                                             Audited; abandoning the stuck frame; \
                                             h0_below={:?}, staged_max={:?}, floor={:?}",
                                            stalled.as_secs(),
                                            polls,
                                            watermarks.map(|bounds| bounds.0),
                                            watermarks.and_then(|bounds| bounds.1),
                                            watermarks.and_then(|bounds| bounds.2),
                                        ),
                                    );
                                    return (
                                        Phase::Audited {
                                            frame,
                                            identity,
                                            base,
                                        },
                                        Err(SemanticRefusal::Unavailable),
                                    );
                                }
                            }
                        } else {
                            self.finish_no_progress_polls = 0;
                            self.audit_no_progress_polls = 0;
                            self.finish_no_progress_since = None;
                        }
                        // Cadence: a seal retry stall re-observes
                        // one take-raced key before the next attempt,
                        // so one refresh scan lands per stall instead
                        // of starving behind the burst. Debit before
                        // work: an exhausted credit or a past service
                        // deadline preserves every interest with zero
                        // new I/O for the next eligible step. No
                        // queued interests means no raced take, and
                        // the service stays a pure yield.
                        if budget.available() {
                            lane.service_take_refresh_sweep(
                                &mut budget.remaining_actions,
                                budget.deadline,
                            );
                        }
                        (
                            Phase::Audited {
                                frame,
                                identity,
                                base,
                            },
                            Ok(Step::Yield),
                        )
                    }
                    Ok(Err(_)) => (
                        Phase::Audited {
                            frame,
                            identity,
                            base,
                        },
                        Err(SemanticRefusal::Unavailable),
                    ),
                    Err(reason) => (
                        Phase::Audited {
                            frame,
                            identity,
                            base,
                        },
                        Err(reason),
                    ),
                }
            }
            Phase::PublishedLossPoll {
                receipt,
                identity,
                base,
                final_original,
                ring_polled,
                stash_insert_polled,
                stash_mismatch_polled,
            } => {
                let mut ring_polled = ring_polled;
                let mut stash_insert_polled = stash_insert_polled;
                let mut stash_mismatch_polled = stash_mismatch_polled;
                let mut stash_mismatch_delta = None;
                // Each native loss lookup is budgeted before it
                // runs: an exhausted slice defers the remaining
                // polls to the next pass instead of reading past
                // the budget or deadline. The two stash lookups run
                // separately, in the plain commit path's order; the
                // insert delta waits in the lane for its mismatch
                // half, and both disclose together once the mismatch
                // lookup lands. The lane-held wait is shared with the
                // terminal hold, so an interrupted slice never strands
                // it in this dropped phase.
                if !ring_polled && budget.available() {
                    budget.spend(1);
                    coordinator.poll_and_disclose_events_ring_loss(lane);
                    ring_polled = true;
                }
                if !stash_insert_polled && budget.available() {
                    budget.spend(1);
                    let _ = lane.poll_length_stash_insert_loss();
                    stash_insert_polled = true;
                }
                if !stash_mismatch_polled && budget.available() {
                    budget.spend(1);
                    stash_mismatch_delta = lane.poll_length_stash_mismatch_loss();
                    stash_mismatch_polled = true;
                }
                if !ring_polled || !stash_insert_polled || !stash_mismatch_polled {
                    return (
                        Phase::PublishedLossPoll {
                            receipt,
                            identity,
                            base,
                            final_original,
                            ring_polled,
                            stash_insert_polled,
                            stash_mismatch_polled,
                        },
                        Ok(Step::Yield),
                    );
                }
                let stash_insert_delta = lane.take_pending_stash_insert_delta();
                coordinator.disclose_retained_length_stash_loss(
                    lane,
                    stash_insert_delta,
                    stash_mismatch_delta,
                );
                if final_original {
                    self.finish_receipt = Some(receipt);
                }
                // The polls ran before the demand check below can
                // return early, so a publish that outruns its
                // demand still discloses.
                if let Some(Demand::Bound {
                    original,
                    base_revision,
                }) = self.demand
                {
                    if original != identity || base_revision != base {
                        return (Phase::Idle, Err(SemanticRefusal::Unavailable));
                    }
                    self.demand = Some(Demand::Published(receipt));
                }
                // A published quantum is sealed history, never
                // abandoned: its feeds leave the stuck-session
                // candidate set for the next quantum.
                coordinator.reset_quantum_touched_feeds();
                (Phase::Idle, Ok(Step::Published))
            }
        }
    }
}
