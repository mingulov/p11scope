//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    pub(super) fn dispatch_lifecycle_record(
        &mut self,
        session: &mut dyn EngineSession,
        record: &DiscoveryRecord,
        pending_views: &mut PendingViewRetirements,
    ) -> Option<ProcessViewId> {
        let pid = (record.pid_tgid >> 32) as u32;
        // Exit tap ahead of view/ledger routing: every leader exit is
        // observed even for viewless pids (--pid captures included),
        // so the tracker can free the process's semantic rows once
        // the EVENTS drain reads past the tap-time producer position.
        if matches!(
            record.kind,
            DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
        ) {
            self.record_all_leader_exit(pid, record.hook_ts_ns);
            self.note_exit_tap(pid, record.hook_ts_ns);
        }
        // 6.14 Option B: seed the exe-identity stash from every EXEC,
        // matched or not; a gap exit may consume it later. Disabled
        // captures ignore the record's exe words entirely.
        if record.kind == DISCOVERY_KIND_EXEC {
            self.extensive.note_exec_record(record);
            // 6.14 Option A: seed the exec timing behind the
            // late-watch rule from the same EXEC.
            self.exit_map.note_exec(pid, record.hook_ts_ns);
        }
        if let Some((view, cause)) = self.admitted_lifecycle_match(record) {
            // 7.10b: validate a target EXEC under exact-PID scope
            // before any other handling (including the owned-initial
            // acknowledgment below, which returns early).
            if record.kind == DISCOVERY_KIND_EXEC {
                self.classify_pid_target_exec(record, view);
            }
            if record.kind == DISCOVERY_KIND_EXEC && self.acknowledge_owned_initial_exec(view) {
                // The validated prearm now also serves ordinary live loader
                // discovery. Keep the existing per-load-kind classification;
                // no new link, hit, scan or timing proof is manufactured.
                self.record_loader_arm(view, false);
                // In particular, do not request inventory retirement or put
                // this acknowledgment in exec_refresh_views: it cannot excuse
                // a mismatched loader record elsewhere in this batch.
                return None;
            }
            #[cfg(feature = "h6-reexec-diagnostic")]
            if record.kind == DISCOVERY_KIND_EXEC
                && cause == RetirementCause::ExecRefresh
                && let Some(diag) = session.reexec_diagnostic()
            {
                diag.matched_exec();
                diag.note(DiagnosticPhase::Exec, DiagnosticOutcome::Begin, [None; 4]);
            }
            if matches!(
                record.kind,
                DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
            ) {
                self.close_cgroup_admission(view, record.hook_ts_ns);
                if !self.admitted_cgroup_views.contains_key(&view) {
                    self.record_unmatched_cgroup_leader_exit(
                        record,
                        session.instance_hooks_refused(),
                    );
                }
            }
            let mut refreshed_serial = None;
            if cause == RetirementCause::ExpectedRemoval {
                // A matched leader exit ends its generation: the PID's
                // pending exe identity and exec timing are dead, so drop
                // them before a reused PID can consume them as a gap.
                self.extensive.drop_stash_for_pid(pid);
                self.exit_map.drop_exec_for_pid(pid);
                self.queue_leader_exit_assessment(view, Some(record.hook_ts_ns));
            } else {
                if let Some(admission) = self.admitted_cgroup_views.get_mut(&view) {
                    admission.closed_ns = None;
                }
                let accepted = self.request_refresh_consumed_for_matched(
                    pid,
                    crate::attach::monotonic_ns(),
                    view,
                    record.hook_ts_ns,
                );
                if record.kind == DISCOVERY_KIND_EXEC {
                    if accepted {
                        let request = self
                            .refresh_queue
                            .get_mut(&pid)
                            .expect("accepted refresh request");
                        refreshed_serial = Some(request.serial);
                        request.exec_binding = self
                            .views
                            .iter()
                            .find(|retained| retained.id() == view)
                            .and_then(|retained| {
                                session.bind_exec(retained, request.serial, record)
                            });
                        request.exec_hook_ts_ns = request
                            .exec_binding
                            .as_ref()
                            .map(|_| record.hook_ts_ns)
                            .filter(|timestamp| *timestamp != 0);
                    } else if let Some(request) = self.refresh_queue.get_mut(&pid) {
                        request.exec_binding = None;
                        request.exec_hook_ts_ns = None;
                    }
                }
                self.queue_retirement(view, cause, pending_views);
            }
            if record.kind == DISCOVERY_KIND_EXEC && cause == RetirementCause::ExecRefresh {
                // A matched EXEC may have killed this view's PID-bound static
                // links. The refresh rearms them even when the rescan
                // re-accepts the same targets; removal prunes the marker.
                self.exec_rearm_views.insert(view, refreshed_serial);
                crate::attach::reexec_diagnostic::observe!(session, |diag| {
                    diag.serial(refreshed_serial);
                    let request = self.refresh_queue.get(&pid);
                    diag.note(
                        DiagnosticPhase::Request,
                        if refreshed_serial.is_some() {
                            DiagnosticOutcome::Queued
                        } else {
                            DiagnosticOutcome::Refused
                        },
                        [
                            Some(self.refresh_queue.len() as u64),
                            Some(u64::from(request.is_some_and(|r| r.owner == Some(view)))),
                            Some(u64::from(request.is_some_and(|r| r.exec_binding.is_some()))),
                            None,
                        ],
                    );
                });
            }
            (cause == RetirementCause::ExecRefresh).then_some(view)
        } else if record.kind == DISCOVERY_KIND_EXEC
            && unmatched_exec_requests_refresh(&self.views, pid)
        {
            // An exec replaces the image whose data broke the pass.
            self.held_back.remove(&pid);
            self.request_refresh_consumed_for_record(
                pid,
                crate::attach::monotonic_ns(),
                record.hook_ts_ns,
            );
            None
        } else {
            if matches!(
                record.kind,
                DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
            ) {
                self.record_unmatched_cgroup_leader_exit(record, session.instance_hooks_refused());
            }
            None
        }
    }

    /// Lifts a typed per-process dispatch result into the batch anyhow
    /// channel: a fatal rides through as itself (the record arm re-raises
    /// it via downcast); a per-process failure becomes a plain error the
    /// record arm settles with its existing fail + generation check +
    /// counted gap. No `.context(...)` on either: only the outermost error
    /// downcasts.
    pub(super) fn lift_dispatch_outcome(
        result: Result<DiscoveryRecordOutcome, LoaderStepError>,
    ) -> Result<DiscoveryRecordOutcome> {
        result.map_err(|error| match error {
            LoaderStepError::Fatal(fatal) => anyhow::Error::from(fatal),
            per_process => anyhow::Error::msg(per_process),
        })
    }

    /// Module-only lifecycle intake: the exit tap of
    /// `dispatch_lifecycle_record`, run before every module-only drop.
    /// Leader-exit taps retire semantic process state (open sessions
    /// count closed at exit, per-process rows sweep, a reused pid's
    /// successor is never matched to the dead generation), so the
    /// scan gates stop SCANNING, never this retirement. The other
    /// half of the ordinary tap head — the scan-only exit-order
    /// ledger — is not fed here (and is gated at its owner in
    /// `record_all_leader_exit`): no scan runs to consume its
    /// pid-reuse order proofs. No view routing, admission, or
    /// unmatched-exit gap accounting runs: `pid_descendant_gaps` and
    /// view retirements stay ordinary-mode discovery work the mode
    /// never performs.
    pub(super) fn note_module_only_leader_exit(&mut self, record: &DiscoveryRecord) {
        if matches!(
            record.kind,
            DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
        ) {
            let pid = (record.pid_tgid >> 32) as u32;
            self.note_exit_tap(pid, record.hook_ts_ns);
        }
    }

    pub(super) fn dispatch_discovery_record(
        &mut self,
        queued: QueuedDiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        exec_refresh_views: &mut BTreeSet<ProcessViewId>,
        deferred_mismatches: &mut Vec<ProcessViewId>,
    ) -> Result<DiscoveryRecordOutcome> {
        if self.module_only_active() {
            // Central module-only gate: every dispatch entry (frame,
            // backlog, collected-finish, terminal, owned revalidate)
            // funnels through here or `process_discovery_records`;
            // dropping the record is the mode's whole live-discovery
            // policy. File uprobes on the listed inodes already cover
            // every later mapper through EVENTS alone. Leader exits
            // are lifecycle transport, not a scan: tap them for the
            // semantic retire path before the drop (see
            // `note_module_only_leader_exit`).
            self.note_module_only_leader_exit(&queued.record);
            return Ok(DiscoveryRecordOutcome::applied(false, true));
        }
        let record = queued.record;
        self.note_group_record(&record);
        match record.kind {
            DISCOVERY_KIND_FUNCTION_LIST_RETURN | DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN => {
                Self::lift_dispatch_outcome(self.process_export_record(
                    &record,
                    session,
                    additions_allowed,
                    pending_views,
                ))
            }
            DISCOVERY_KIND_INTERFACE_RETURN => {
                let outcome =
                    Self::lift_dispatch_outcome(self.process_selection_record_with_session(
                        &queued,
                        session,
                        additions_allowed,
                        pending_views,
                    ))?;
                // Package F: an attributed live result also lowers through
                // the shared publication path, so equivalent factory forms
                // admit the same endpoint set. Selection runs first and
                // unchanged: its attribution decides whether lowering may
                // trust this record at all, and terminal (post-exit)
                // records never validate live memory.
                let lower = matches!(outcome, DiscoveryRecordOutcome::Applied { .. })
                    && queued.terminal_owner.is_none()
                    && queued.record.return_rv == 0
                    && queued.record.table_ptr != 0;
                let lowering = if lower {
                    Some(Self::lift_dispatch_outcome(
                        self.process_selection_lowering(
                            &queued.record,
                            session,
                            additions_allowed,
                            pending_views,
                        ),
                    )?)
                } else {
                    None
                };
                Ok(match (outcome, lowering) {
                    (
                        DiscoveryRecordOutcome::Applied {
                            changed: first,
                            required_complete: first_complete,
                        },
                        Some(DiscoveryRecordOutcome::Applied {
                            changed: second,
                            required_complete: second_complete,
                        }),
                    ) => DiscoveryRecordOutcome::applied(
                        first || second,
                        first_complete && second_complete,
                    ),
                    (DiscoveryRecordOutcome::Applied { changed, .. }, Some(_)) => {
                        DiscoveryRecordOutcome::applied(changed, false)
                    }
                    (outcome, _) => outcome,
                })
            }
            DISCOVERY_KIND_LOADER => Self::lift_dispatch_outcome(self.process_loader_record(
                queued,
                session,
                additions_allowed,
                pending_views,
                deferred_mismatches,
            )),
            DISCOVERY_KIND_EXEC
            | DISCOVERY_KIND_LEADER_EXIT
            | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS => {
                if let Some(view) = self.dispatch_lifecycle_record(session, &record, pending_views)
                {
                    exec_refresh_views.insert(view);
                }
                Ok(DiscoveryRecordOutcome::applied(false, true))
            }
            _ => {
                self.mark_live_loss(
                    "live discovery record",
                    "a private record carried an unknown discovery kind",
                );
                Ok(DiscoveryRecordOutcome::Rejected(
                    RecordRejection::UnknownKind,
                ))
            }
        }
    }

    /// Dispatches one queued record with the batch's exact outcome
    /// accounting. Shared by the ordinary loop and by the pressure path's
    /// explicit head refusal, so a refused head keeps the honest accounting
    /// ordinary dispatch would have recorded for it.
    #[allow(clippy::too_many_arguments)]
    /// Dispatch one queued record. Returns the untouched record when a
    /// live publication waited for library handles: the caller restores
    /// it plus the unprocessed rest at the head of the pending FIFO and
    /// ends the pass.
    pub(super) fn dispatch_one_queued_record(
        &mut self,
        queued: QueuedDiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        exec_refresh_views: &mut BTreeSet<ProcessViewId>,
        deferred_mismatches: &mut Vec<ProcessViewId>,
        terminal_selection_handoffs: &mut TerminalSelectionHandoffs,
        closure: &mut PauseClosure,
        changed: &mut bool,
    ) -> Result<Option<QueuedDiscoveryRecord>> {
        self.note_record_protection(&queued.record);
        let record = queued.record;
        let origin = (queued.record.pid_tgid >> 32) as u32;
        // The restore header for a handles deferral: the record is
        // untouched, so it rides back verbatim. Cloned per dispatch;
        // the exports vec is empty on the live path, so no heap moves.
        let restore = queued.clone();
        Ok(
            match self.dispatch_discovery_record(
                queued,
                session,
                additions_allowed,
                pending_views,
                exec_refresh_views,
                deferred_mismatches,
            ) {
                Ok(DiscoveryRecordOutcome::TerminalSelectionHandoff { view, owner }) => {
                    terminal_selection_handoffs
                        .entry(owner.get())
                        .or_default()
                        .push(record);
                    self.queue_retirement(view, RetirementCause::GenerationLost, pending_views);
                    None
                }
                Ok(DiscoveryRecordOutcome::HandlesDeferred) => Some(restore),
                Ok(outcome) => {
                    *changed |= outcome.changed();
                    if !outcome.required_complete() {
                        closure.fail();
                    }
                    None
                }
                // A typed observer-fatal is never a per-record gap: re-raise it
                // so the batch aborts and the capture ends loudly. Every other
                // dispatch error settles below exactly as before.
                Err(error) if error.is::<ObserverFatal>() => return Err(error),
                Err(error) => {
                    closure.fail();
                    // The lifted per-process step rides on diagnostics (step,
                    // helper, detail); the sealed row keeps the fixed record
                    // vocabulary.
                    if crate::run::capture_diagnostics_on() {
                        eprintln!(
                            "p11scope: discovery record failed exact live resolution: {error:#}"
                        );
                    }
                    if self.record_generation_ended(origin) {
                        if record_could_publish_callable_code(&record) {
                            self.invalidate_causal_timing();
                        }
                    } else {
                        self.mark_live_loss(
                            "live discovery record",
                            "a structurally valid private record failed exact live resolution",
                        );
                    }
                    None
                }
            },
        )
    }

    pub(super) fn process_discovery_records(
        &mut self,
        session: &mut dyn EngineSession,
        records: &mut Vec<QueuedDiscoveryRecord>,
        pending_views: &mut PendingViewRetirements,
        additions_allowed: &mut bool,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
    ) -> Result<bool> {
        // F2: the call's whole vector is in hand across dispatch (the
        // body takes it, parks prefixes and diverts pulls), so its pids
        // pin the order ledger for the call: a tap mid-dispatch must
        // not retire a proof a not-yet-dispatched record still needs.
        // One pairing around every inner return path; nested frames
        // refcount independently.
        let pids: Vec<u32> = records
            .iter()
            .map(|queued| (queued.record.pid_tgid >> 32) as u32)
            .collect();
        self.pin_exit_order_records(&pids);
        let outcome = self.process_discovery_records_inner(
            session,
            records,
            pending_views,
            additions_allowed,
            collect,
            closure,
        );
        self.unpin_exit_order_records(&pids);
        outcome
    }

    fn process_discovery_records_inner(
        &mut self,
        session: &mut dyn EngineSession,
        records: &mut Vec<QueuedDiscoveryRecord>,
        pending_views: &mut PendingViewRetirements,
        additions_allowed: &mut bool,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
    ) -> Result<bool> {
        if self.module_only_active() {
            // Central module-only gate (see `dispatch_discovery_record`):
            // tap leader exits for semantic retirement, then drop the
            // pass's records without dispatching, pulling or failing
            // the closure — module-only owes no discovery work.
            for queued in records.iter() {
                self.note_module_only_leader_exit(&queued.record);
            }
            records.clear();
            return Ok(false);
        }
        self.note_discovery_held_high_water(records.len());
        if self.pending_global_retirement.is_some() {
            // Re-park before H5 selects or rules out any pressure request.
            self.pending_discovery_records.append(records);
            closure.fail();
            return Ok(false);
        }
        // hg#2/F1: no seed at pass entry. The extraction sites that
        // own these vecs (ordinary batch, backlog quantum) seed every
        // exit in hand — including inline retained-pid exits — before
        // records dispatch, so a pass only ever re-sees seeded exits.
        // Records pulled mid-pass seed where they land instead: nested
        // diverts at the end of each pressure service pass, terminal
        // retains in `retain_terminal_batch`. The other callers cannot
        // meet a refusal with a same-pass exit (collected-finish
        // singles carry no pair, session-startup vecs meet an empty
        // queue, tick re-dispatches share the owned vec).
        // A re-parked rotation never leaks across record passes: this pass
        // sets it again only if it re-parks a head itself.
        self.pressure_rotation_pending = false;
        let mut changed = false;
        let mut named_generation_lost = false;
        let mut conservative_replay_attempted = false;
        let mut terminal_selection_handoffs = TerminalSelectionHandoffs::new();
        // Set once a service pass concludes without freeing a request slot:
        // later heads in this pass dispatch normally instead of repeating a
        // service attempt the same state just proved fruitless.
        let mut pressure_quiet = false;
        // Fresh session records diverted by service passes, oldest first.
        // They rejoin the pending queue behind every parked record.
        let mut diverted_fresh: Vec<QueuedDiscoveryRecord> = Vec::new();
        let intents = if self.collected_finish_actions.is_some() {
            // The persistent map remains the owner of the other intents.
            self.retirement_intents
                .first_key_value()
                .map(|(view, cause)| (*view, *cause))
                .into_iter()
                .collect()
        } else {
            self.retirement_intents.clone()
        };
        for (view, cause) in intents {
            pending_views
                .entry(view)
                .and_modify(|current| *current = current.merge(cause))
                .or_insert(cause);
        }
        loop {
            let mut exec_refresh_views = BTreeSet::new();
            let mut deferred_mismatches = Vec::new();
            let mut batch = std::mem::take(records).into_iter();
            while let Some(queued) = batch.next() {
                if !self.take_collected_finish_action() {
                    self.pending_discovery_records
                        .extend(std::iter::once(queued).chain(batch));
                    break;
                }
                if self.pending_global_retirement.is_some() {
                    self.pending_discovery_records
                        .extend(std::iter::once(queued).chain(batch));
                    closure.fail();
                    break;
                }
                // H-1: a spent live frame dispatches nothing more. The rest
                // waits, in ring order, at the head of the next batch. Only
                // where that cannot change a verdict: no loader mismatch
                // awaits an exec later in this vector, and no record carries
                // terminal authority.
                if deferred_mismatches.is_empty()
                    && queued.terminal_owner.is_none()
                    && self.frame_work_exhausted()
                    && batch
                        .as_slice()
                        .iter()
                        .all(|rest| rest.terminal_owner.is_none())
                {
                    self.note_frame_deferral();
                    self.pending_discovery_records
                        .extend(std::iter::once(queued).chain(batch));
                    break;
                }
                // H5 pressure: at a full request map, a head that would need
                // a new entry parks with its whole suffix in original order
                // while its episode runs one selected-request service
                // transaction per opportunity. The transaction shields every
                // view the owned records name and serves only its selected
                // request; if it frees a slot the parked prefix resumes in
                // order, otherwise the episode rotates to its next eligible
                // snapshot entry on a later opportunity. When one bounded
                // rotation rules every entry out, the head is refused exactly
                // once through ordinary dispatch and the suffix advances.
                // Never a frame deferral: deferral would suppress the
                // inventory work that frees capacity.
                if !pressure_quiet && self.pressure_head_pending(&queued) {
                    if self.collected_finish_actions.is_some() {
                        // The terminal stop takes the "rotation ruled every
                        // entry out" route: no service pass, scan, admit,
                        // evict or refresh runs here. The head is refused
                        // exactly once through ordinary dispatch with
                        // additions closed, and the suffix keeps ring order.
                        pressure_quiet = true;
                        *additions_allowed = false;
                        if let Some(deferred) = self.dispatch_one_queued_record(
                            queued,
                            session,
                            additions_allowed,
                            pending_views,
                            &mut exec_refresh_views,
                            &mut deferred_mismatches,
                            &mut terminal_selection_handoffs,
                            closure,
                            &mut changed,
                        )? {
                            // Unreachable today (publication paths check
                            // the terminal stop before pinning), but a
                            // deferral here must restore like any other.
                            let rest: Vec<QueuedDiscoveryRecord> = batch.by_ref().collect();
                            self.restore_handles_deferred(deferred, rest);
                            break;
                        }
                        self.pressure_episode_clear();
                        continue;
                    }
                    if self.frame_work_exhausted() {
                        self.note_frame_deferral();
                        self.pending_discovery_records
                            .extend(std::iter::once(queued).chain(batch));
                        break;
                    }
                    let parked: Vec<QueuedDiscoveryRecord> =
                        std::iter::once(queued).chain(batch).collect();
                    self.pressure_episode_begin(&parked[0]);
                    let protection = self.pressure_protection_for(&parked, &diverted_fresh);
                    // A failed clock is a deferral condition, never a
                    // refusal: the episode waits untouched for the next
                    // opportunity instead of manufacturing queue overflow.
                    let clock_ok = crate::attach::monotonic_ns().is_some();
                    if clock_ok && let Some(selection) = self.pressure_select_next(&protection) {
                        let diverted_base = diverted_fresh.len();
                        match self.pressure_service_pass(
                            session,
                            additions_allowed,
                            pending_views,
                            collect,
                            closure,
                            &protection,
                            selection,
                            parked.len(),
                            &mut diverted_fresh,
                        ) {
                            Ok(outcome) => {
                                // F2: the pass's fresh diverts stay
                                // in-hand (not yet rejoined) across the
                                // rest of the frame, so their pids pin
                                // the ledger until a rejoin below hands
                                // them to the pending container's scan.
                                let fresh: Vec<u32> = diverted_fresh[diverted_base..]
                                    .iter()
                                    .map(|queued| (queued.record.pid_tgid >> 32) as u32)
                                    .collect();
                                self.pin_exit_order_records(&fresh);
                                changed |= outcome.changed;
                                if self.pending_global_retirement.is_none()
                                    && let Some(episode) = self.pressure_episode.as_mut()
                                {
                                    episode.ruled_out.insert(selection.pid);
                                }
                                if outcome.attempted {
                                    self.pressure_attempts =
                                        self.pressure_attempts.saturating_add(1);
                                }
                            }
                            Err(error) => {
                                // A fatal service failure keeps every
                                // undispatched record queued in ring order.
                                // The fatal entry is ruled out so a later
                                // retry never reselects it; the episode
                                // otherwise survives for that retry.
                                if let Some(episode) = self.pressure_episode.as_mut() {
                                    episode.ruled_out.insert(selection.pid);
                                }
                                self.pending_discovery_records.extend(parked);
                                // F2: the rejoin hands every diverted
                                // record to the pending container's scan
                                // (the error pass's own diverts were
                                // never pinned; unpinning saturates).
                                let rejoining: Vec<u32> = diverted_fresh
                                    .iter()
                                    .map(|queued| (queued.record.pid_tgid >> 32) as u32)
                                    .collect();
                                self.unpin_exit_order_records(&rejoining);
                                self.pending_discovery_records.append(&mut diverted_fresh);
                                return Err(error);
                            }
                        }
                    }
                    self.note_discovery_held_high_water(
                        parked.len().saturating_add(diverted_fresh.len()),
                    );
                    if self.pending_global_retirement.is_some() {
                        self.pending_discovery_records.extend(parked);
                        self.pressure_rotation_pending = true;
                        closure.fail();
                        break;
                    }
                    // A service pass may have spent the frame: defer the
                    // parked prefix untouched rather than refusing work the
                    // next frame can still service.
                    if self.frame_work_exhausted() {
                        self.note_frame_deferral();
                        self.pending_discovery_records.extend(parked);
                        break;
                    }
                    if self.refresh_queue.len() < MAX_PENDING_REFRESH {
                        batch = parked.into_iter();
                        self.pressure_episode_clear();
                        continue;
                    }
                    // Rotation continues while the snapshot holds another
                    // selectable entry: the parked prefix waits in ring order
                    // for the next opportunity, with no ordinary tick behind
                    // it and retirement still shielded. A failed clock
                    // always re-parks, even with nothing selectable.
                    let protection = self.pressure_protection_for(&parked, &diverted_fresh);
                    if !clock_ok || self.pressure_select_next(&protection).is_some() {
                        self.pending_discovery_records.extend(parked);
                        self.pressure_rotation_pending = true;
                        break;
                    }
                    // One bounded rotation ruled every entry out: refuse the
                    // head exactly once. Later heads in this pass dispatch
                    // normally instead of repeating service the same state
                    // just proved fruitless.
                    pressure_quiet = true;
                    let mut parked = parked.into_iter();
                    let head = parked
                        .next()
                        .expect("a parked prefix always holds its head");
                    batch = parked;
                    if let Some(deferred) = self.dispatch_one_queued_record(
                        head,
                        session,
                        additions_allowed,
                        pending_views,
                        &mut exec_refresh_views,
                        &mut deferred_mismatches,
                        &mut terminal_selection_handoffs,
                        closure,
                        &mut changed,
                    )? {
                        let rest: Vec<QueuedDiscoveryRecord> = batch.by_ref().collect();
                        self.restore_handles_deferred(deferred, rest);
                        break;
                    }
                    self.pressure_episode_clear();
                    continue;
                }
                if let Some(deferred) = self.dispatch_one_queued_record(
                    queued,
                    session,
                    additions_allowed,
                    pending_views,
                    &mut exec_refresh_views,
                    &mut deferred_mismatches,
                    &mut terminal_selection_handoffs,
                    closure,
                    &mut changed,
                )? {
                    // A live publication waited for library handles: the
                    // untouched record plus the unprocessed rest restore
                    // at the head of the pending FIFO with one wait gap,
                    // and the pass ends for the next record pass.
                    let rest: Vec<QueuedDiscoveryRecord> = batch.by_ref().collect();
                    self.restore_handles_deferred(deferred, rest);
                    break;
                }
            }
            // Diverted fresh records join the pending queue behind anything
            // the frame deferred: they are newer than every parked record.
            // F2: the pending container's scan takes over their pins.
            let rejoining: Vec<u32> = diverted_fresh
                .iter()
                .map(|queued| (queued.record.pid_tgid >> 32) as u32)
                .collect();
            self.unpin_exit_order_records(&rejoining);
            self.pending_discovery_records.append(&mut diverted_fresh);
            self.settle_deferred_loader_mismatches(deferred_mismatches, &exec_refresh_views);
            if self.pending_global_retirement.is_some() {
                closure.fail();
                break;
            }
            // A terminal opportunity never turns a single dispatched original
            // into an unbounded retirement pass. Its persistent intents remain
            // beside the same Engine for a later opportunity.
            if self.collected_finish_actions == Some(0) {
                for (view, cause) in std::mem::take(pending_views) {
                    self.retirement_intents
                        .entry(view)
                        .and_modify(|old| *old = old.merge(cause))
                        .or_insert(cause);
                }
                break;
            }
            self.promote_stale_execs(pending_views);
            if pending_views.is_empty() {
                if self.collected_finish_actions.is_some() {
                    // Rejections or a named first retirement ask the barrier
                    // for one bounded graph; anything else settles here (§1.4).
                    if self.take_collected_finish_action() {
                        if !self.pending_rejected_keys.is_empty()
                            || self
                                .pending_retirements
                                .first()
                                .is_some_and(|view| self.names_view_bounded(*view))
                        {
                            // Reported as progressed (item 15).
                            self.collected_graph_requested = true;
                        } else {
                            changed |= self.settle_unreferenced_collected_retirement();
                        }
                    }
                    break;
                }
                if (self.pending_rejected_keys.is_empty() && self.pending_retirements.is_empty())
                    || conservative_replay_attempted
                {
                    break;
                }
                conservative_replay_attempted = true;
                if !self.take_collected_finish_action() {
                    break;
                }
                let outcome =
                    self.replay_pending_conservative(session, additions_allowed, pending_views);
                closure.observe_apply(&outcome);
                // A batch that replays a retirement or a rejection never
                // confirms pause completeness. That verdict is the closure's
                // alone: the tick's additions stay open for unrelated
                // generations (U-07).
                closure.fail();
                changed |= outcome.changed;
                if outcome.retains_intent() && pending_views.is_empty() {
                    break;
                }
            }
            for (view, mut cause) in std::mem::take(pending_views) {
                if !self.take_collected_finish_action() {
                    self.retirement_intents
                        .entry(view)
                        .and_modify(|old| *old = old.merge(cause))
                        .or_insert(cause);
                    continue;
                }
                if let Some(next) = pending_views.remove(&view) {
                    cause = cause.merge(next);
                }
                if let Some(persistent) = self.retirement_intents.get(&view).copied() {
                    cause = cause.merge(persistent);
                }
                if self.collected_finish_actions.is_some() && self.names_view_bounded(view) {
                    // Until the actual conservative graph/native continuation
                    // can dispose these inputs, refuse BEFORE context mutation,
                    // ProcessView removal, scan-input pruning or ID release.
                    // The request asks the barrier for one bounded graph (§1.4).
                    self.collected_graph_requested = true;
                    self.retirement_intents
                        .entry(view)
                        .and_modify(|old| *old = old.merge(cause))
                        .or_insert(cause);
                    continue;
                }
                let Some(retained) = self.views.iter().find(|candidate| candidate.id() == view)
                else {
                    self.retirement_intents.remove(&view);
                    self.ready_expected_removals.remove(&view);
                    // Deferred reclamation: the intent was the reason this ID
                    // stayed allocated past the tick that dropped its view
                    // (`release_unadmitted_views`). With the intent settled,
                    // the ID returns to the pool when modules and pin claims
                    // do not name it — the `still_named` check minus the
                    // intent — instead of leaking one per such event. A
                    // double release is a silent no-op.
                    let still_named = self
                        .modules
                        .iter()
                        .any(|module| module.scanned.view == view)
                        || self.pinned.view_claims(view).is_some();
                    if !still_named {
                        self.release_view_id(view);
                    }
                    continue;
                };
                let retained_pid = retained.pid();
                // H5 pressure: a service pass never refreshes or retires a
                // view whose old contexts an undispatched parked record may
                // still need. The persistent intent survives this deferral
                // and retries after the parked prefix is dispatched.
                if self.pressure_view_shielded(retained_pid) {
                    continue;
                }
                // H5 pressure: a selected transaction retires only the
                // selected pid's views. Unrelated persistent intents are
                // not whole-scope work for this pass; they retry after
                // the parked prefix is dispatched.
                if self
                    .pressure_selected
                    .is_some_and(|selected| retained_pid != selected.pid)
                {
                    continue;
                }
                // A frame-budget deferral must not let EXEC refresh retire
                // a context still needed by this view's collected records.
                // The persistent intent is retried after their dispatch.
                // Exit/generation-loss retirement keeps its terminal handoff
                // path; unrelated views remain eligible for retirement.
                if cause == RetirementCause::ExecRefresh
                    && self
                        .pending_discovery_records
                        .iter()
                        .any(|queued| (queued.record.pid_tgid >> 32) as u32 == retained.pid())
                {
                    continue;
                }
                let ready = if self.ready_expected_removals.contains(&view)
                    && cause == RetirementCause::ExpectedRemoval
                {
                    Ok(true)
                } else {
                    retirement_ready(cause, retained)
                };
                match ready {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(error) => {
                        closure.fail();
                        *additions_allowed = false;
                        self.mark_live_loss(
                            "live discovery lifecycle",
                            &format!(
                                "the original process pin could not prove expected exit; retirement remains queued: {error}"
                            ),
                        );
                        continue;
                    }
                }
                if cause == RetirementCause::ExpectedRemoval {
                    self.close_owned_selection_for_view(view);
                }
                let (retirement_changed, complete) = self.retire_loader_contexts(
                    view,
                    &mut terminal_selection_handoffs,
                    session,
                    additions_allowed,
                    pending_views,
                    collect,
                    closure,
                )?;
                if let Some(next) = pending_views.remove(&view) {
                    cause = cause.merge(next);
                }
                if let Some(persistent) = self.retirement_intents.get(&view).copied() {
                    cause = cause.merge(persistent);
                }
                named_generation_lost |=
                    cause == RetirementCause::GenerationLost && matches!(self.scope, Scope::Pid(_));
                changed |= retirement_changed;
                if !complete {
                    continue;
                }
                // Retirement can finish after a consumed EXEC failed to queue
                // its rescan. Keep that intent until a retry fits; no new
                // producer record was lost by this retry. Leave inventory
                // running so it can free capacity instead of deferring the
                // whole frame behind the full queue.
                if cause == RetirementCause::ExecRefresh
                    && !self.refresh_queue.contains_key(&retained_pid)
                {
                    if self.refresh_queue.len() >= MAX_PENDING_REFRESH {
                        continue;
                    }
                    if !self.request_refresh(retained_pid, crate::attach::monotonic_ns()) {
                        continue;
                    }
                }
                // The conservative replay this queues drops every pin the view
                // owns. That is right for a generation that is gone, and wrong
                // for an `ExecRefresh`, which keeps its view and rescans the
                // same live generation: dropping its pins re-pins the same
                // provider under a fresh ID, so a second full slot set is
                // allocated for targets that already have one.
                let ended = if cause == RetirementCause::ExpectedRemoval
                    && matches!(self.scope, Scope::Pid(pid) if pid == retained_pid)
                    && self.ended_pid_retirement.is_none()
                {
                    let slots: Vec<_> = self
                        .plan
                        .slots
                        .iter()
                        .filter(|slot| session.has_slot_link(slot.index))
                        .cloned()
                        .collect();
                    self.views
                        .iter()
                        .find(|owner| owner.id() == view)
                        .and_then(|owner| session.prepare_ended_pid_retirement(owner, &slots))
                } else {
                    None
                };
                if cause != RetirementCause::ExecRefresh {
                    self.pending_retirements.insert(view);
                }
                self.retirement_intents.remove(&view);
                self.ready_expected_removals.remove(&view);
                if cause == RetirementCause::ExpectedRemoval {
                    self.close_cgroup_admission_at_removal(view);
                    self.settle_leader_exits_at_removal([view]);
                    if let Some(index) = self.views.iter().position(|owner| owner.id() == view) {
                        let owner = self.views.remove(index);
                        self.settle_exit_rescan_at_removal(&owner);
                        // Ready ExpectedRemoval: every scanned mapper
                        // exited or provably left the scope — the pin
                        // proved the exit, or a complete walk proved the
                        // departure (the ready bypass above).
                        self.exit_proven_views.insert(view);
                        self.note_ended_loader_origin(&owner);
                        if let Some(proof) = ended {
                            self.ended_pid_retirement =
                                Some(PendingEndedPidRetirement { owner, proof });
                        }
                        self.release_view_id(view);
                    }
                    self.scan_inputs.remove(&view);
                    self.arm_expected_target_exit(view);
                }
                conservative_replay_attempted = false;
            }
        }
        let refused_handoffs = std::mem::take(&mut terminal_selection_handoffs)
            .into_values()
            .flatten()
            .collect::<Vec<_>>();
        self.reject_terminal_selection_handoffs(refused_handoffs, closure);
        self.finalize_expected_target_exit();
        if named_generation_lost {
            let witness = self
                .counters
                .object_skips
                .iter()
                .find(|skip| {
                    skip.subject == "live discovery generation"
                        && skip.reason.starts_with("a retained process generation changed and was scheduled for conservative cleanup;")
                })
                .map_or("enqueue witness unavailable", |skip| skip.reason.as_str());
            bail!(
                "the named process generation changed during live discovery; {witness}; cancel_now={} mutation_stopped={}",
                self.cancellation_requested(),
                session.mutation_stopped(),
            );
        }
        Ok(changed)
    }
}

/// Whether an unresolvable record of an ended generation could have announced
/// code that then ran unobserved, so the capture's causal gap is unproven. A
/// loader hit in RT_ADD or RT_DELETE state cannot: dlopen relocates and
/// initializes an object only after the transaction's RT_CONSISTENT, and a
/// deletion adds nothing. Every other record (RT_CONSISTENT or an unreadable
/// state, an export return, an exec) could.
fn record_could_publish_callable_code(record: &DiscoveryRecord) -> bool {
    const RT_ADD: u32 = 1;
    const RT_DELETE: u32 = 2;
    !(record.kind == DISCOVERY_KIND_LOADER && matches!(record.announced_count, RT_ADD | RT_DELETE))
}
