//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs

use super::*;

impl ClassicDriver<'_> {
    /// One stderr line for a held lane whose live Joint publication
    /// wedged or was abandoned: a running no-progress trip names its
    /// stall, the abandon its outcome. Counts only; no identities,
    /// paths or payloads. `None` without an abandon means the hold
    /// owes no line (no trip fired, nothing stood to abandon).
    pub(in crate::inventory) fn held_live_publication_line(
        stalled_secs: Option<u64>,
        abandoned: bool,
    ) -> Option<String> {
        match (stalled_secs, abandoned) {
            (None, false) => None,
            (Some(secs), true) => Some(format!(
                "p11scope: live publication made no progress for {secs} s; abandoned it, coverage is partial"
            )),
            (Some(secs), false) => Some(format!(
                "p11scope: live publication made no progress for {secs} s; the lane is held for exit, coverage is partial"
            )),
            (None, true) => Some(
                "p11scope: abandoned the unfinished live publication, coverage is partial"
                    .to_string(),
            ),
        }
    }

    /// Hold a Joint lane for exit after its finish failed (item 7,
    /// §6.4): disclose the lane's stop counts once, abandon where
    /// admitted (best-effort commit, whose failure is kept as its
    /// own gap; first error kept), finish a requested but unlatched
    /// unfinished lane anyway with its remainder named, then hold
    /// the whole lane. The disclosure runs before the abandon
    /// commit so its gap rides that commit. A winding hold threads
    /// its winding's disclosed flag and joins the shared once-gate
    /// (silent past a stop, arming when it discloses); a live-lane
    /// hold passes `None` and always discloses. Each caller names
    /// the abandon gap subject: exit holds say "for exit"; a
    /// mid-run lane-stop conversion says "for lane stop", so the gap
    /// never claims the run is leaving while it continues. Returns
    /// the first error (the disposition where latched, else the
    /// trigger cause) with
    /// the post-commit lane summary, so callers serve counts the
    /// hold disclosed instead of a stale pre-hold snapshot. Callers
    /// disclose the skips (finished or unrequested holds).
    pub(in crate::inventory) fn hold_joint_lane_for_exit(
        mut lane: crate::inventory_semantics::AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        cause: &str,
        abandon_subject: &str,
        warn: &mut WarnSink<'_>,
        winding_disclosed: Option<&mut bool>,
    ) -> (
        HeldJointError,
        crate::inventory_semantics::SemanticCaptureSummary,
    ) {
        // A typed overload cause on the terminal latch is what the
        // terminal fold may degrade: a staging or admission refusal, a
        // re-arm-admittable audit-step latch, or either no-progress
        // watchdog trip. Read it before anything consumes the lane.
        let overload = lane.joint_overload_cause().is_some();
        // Snapshot the retained-decoder total before anything
        // consumes the lane: the hold drops the live drain, and the
        // verbose tails print after it.
        coordinator.note_joint_decoder_malformed(lane.joint_decoder_malformed());
        // Poll the EVENTS ring-loss counter before anything reads
        // the stop counts: loss since the last publish discloses
        // here, so the stop line and the served summary carry it
        // even when the lane never publishes again.
        coordinator.poll_and_disclose_events_ring_loss(&mut lane);
        coordinator.poll_and_disclose_length_stash_loss(&mut lane);
        // Settle a stranded staged disposal before anything below can
        // stage-and-apply instance work: the void machine never steps
        // again past the hold, so a pending disposal would defer
        // folds forever and trip the sync-fallback sentinels in the
        // terminal commits. The bounded drain preserves what it can;
        // the remainder abandons with a counted gap. A quiet no-op
        // without a disposal.
        coordinator.settle_staged_disposal_for_exit(EXIT_STAGED_DISPOSAL_SETTLE_POLLS);
        // A recorded terminal graph refusal predates any later
        // verdict, so it wins as the abandon reason (§1.9, §6.4).
        // Next the machine's latched disposition refusal, so the
        // abandon gap and the run error name the trigger; only with
        // no refusal code anywhere does the generic fallback stand.
        let reason = coordinator
            .collected_graph_refused()
            .or(lane
                .joint_disposition_reason()
                .map(crate::inventory_semantics::SemanticRefusal::code))
            .unwrap_or("joint finish disposition required");
        let latched = lane.joint_finish_disposition_required();
        // Name a tripped no-progress wedge on stderr: the wedged
        // publication stands in front of the commit, so the staged gap
        // cannot commit while the wedge stands, and this warning is the
        // user-visible name. Outside the counts once-gate: the wedge is
        // new information even past a counts disclosure.
        if let Some(trip) = lane.joint_finish_no_progress_trip() {
            // Staged calls left unsealed across the trip count
            // once as `watchdog_no_progress` at publication.
            coordinator.note_joint_watchdog_trip();
            warn.emit(&format!(
                "joint finish made no progress for {}s across {} polls; the lane is held for exit",
                trip.stalled.as_secs(),
                trip.polls,
            ));
        }
        // Abandon the unfinished Joint publication first: its prepared
        // frame can never resume past the latched machine, and every
        // later plain commit (including the abandon commit below)
        // refuses while it stands. The abandon publishes the prepared
        // physical work, resolves stranded semantic batches (their
        // shed counts land before the disclosure below), and stages
        // its named loss gap, so the abandon commit succeeds and the
        // staged gaps publish. Nothing pending is a quiet no-op.
        let publication_stood = coordinator.publication_pending();
        let frame = lane.take_joint_frame_for_abandon();
        coordinator.abandon_unfinished_joint_publication(&mut lane, frame, reason.to_string());
        // The abandon is total over every phase: the commits below
        // never meet a standing publication.
        debug_assert!(!coordinator.publication_pending());
        // Name a wedged live publication on stderr: a running
        // no-progress trip fired, or the abandon above cleared a
        // standing publication. One line per hold: the trip latches
        // once in the machine and the hold runs once per lane, so
        // this never repeats per poll. Outside the counts once-gate,
        // beside the finish wedge above: the wedge is new
        // information even past a counts disclosure.
        let running_trip = lane.joint_audit_no_progress_trip();
        if running_trip.is_some() {
            // Same watchdog count for a running (audit) trip: the
            // lane stops, so its staged calls never seal.
            coordinator.note_joint_watchdog_trip();
        }
        let abandoned = publication_stood && !coordinator.publication_pending();
        if let Some(line) = Self::held_live_publication_line(
            running_trip.map(|trip| trip.stalled.as_secs()),
            abandoned,
        ) {
            warn.emit(&line);
        }
        let mut counts = SemanticStopCounts::read(&mut lane, coordinator);
        // The terminal commits below can apply staged calls past an
        // earlier disclosure: snapshot the cumulative diagnostic
        // settlement summary so the hold can re-emit it when the
        // commits moved it.
        let pre_commit_settlement = coordinator.settlement_latency_summary();
        // A winding hold discloses through the shared once-gate and arms
        // it (silent when a stop path already did); a live lane always
        // discloses. The rows ride the commits below, the lines follow them.
        let owed = winding_disclosed
            .as_ref()
            .is_none_or(|disclosed| stop_counts_owed(**disclosed));
        if owed {
            record_semantic_stop_gaps(&counts, coordinator);
            if let Some(disclosed) = winding_disclosed {
                *disclosed = true;
            }
        }
        if !lane.is_finished()
            && latched
            && let Ok(batch) =
                lane.abandon_finish_with_subject(coordinator, abandon_subject, reason)
        {
            coordinator.stage_semantic_batch(batch);
            if let Err(error) = commit_semantic_finish(coordinator, &mut lane) {
                coordinator.note_scope_gap(
                    "joint abandon commit failed".to_string(),
                    format!("{error:#}"),
                );
            }
        }
        // A requested but unlatched hold (settle bound, second
        // stop) admits no abandon, but the stop must still finish:
        // the lane method runs the H0 stop on the unfinished lane
        // and names the unmatched remainder, so the served summary
        // never stalls at partial/not_requested/null. Best-effort
        // commit, whose failure is its own gap, as above.
        if !lane.is_finished()
            && let Some(batch) = lane.finish_unfinished_held_lane(coordinator, cause)
        {
            coordinator.stage_semantic_batch(batch);
            if let Err(error) = commit_semantic_finish(coordinator, &mut lane) {
                coordinator.note_scope_gap(
                    "joint forced-finish commit failed".to_string(),
                    format!("{error:#}"),
                );
            }
        }
        if owed {
            counts.follow_last_commits(&lane);
            write_semantic_stop_lines(&counts, coordinator, warn);
        }
        // The terminal commits above can latch coverage for the
        // first time: a staged current receipt validates only at
        // finalization, past the counts snapshot. The owner reads the
        // latch directly past the hold's last commit and names it at
        // most once per lane, however the snapshot read.
        name_latched_coverage_cause(&mut lane, warn);
        // Re-emit the cumulative diagnostic settlement summary when
        // the terminal commits applied calls past the disclosure:
        // the last settlement line then always carries the final
        // applied count. Silent unless the toggle enabled recording
        // and a commit applied past the disclosure (no second line
        // on clean holds). Outside the stop-counts once-gate by
        // design: the counts still disclose exactly once; only the
        // cumulative diagnostic refreshes.
        if !owed
            && let Some(summary) = coordinator.settlement_latency_summary()
            && Some(summary) != pre_commit_settlement
        {
            warn.emit(&crate::inventory_semantics::settlement_latency_line(
                &summary,
            ));
        }
        // Read the post-commit summary before the hold takes the
        // lane: the entry poll and the abandon commit above disclosed
        // counts a pre-hold snapshot cannot carry.
        let summary = lane.semantic_summary();
        ExitRetention::hold(lane);
        let error = if latched {
            reason.to_string()
        } else {
            cause.to_string()
        };
        (HeldJointError { error, overload }, summary)
    }

    /// Keep one hold's error as the run's first Joint error when none
    /// is kept yet, recording its typed overload cause beside it on the
    /// coordinator for the terminal fold. A later hold never replaces
    /// the first error or its cause.
    pub(in crate::inventory) fn keep_first_joint_error(
        first_error: &mut Option<String>,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        held: HeldJointError,
    ) {
        if first_error.is_none() {
            coordinator.set_joint_first_overload(held.overload);
            *first_error = Some(held.error);
        }
    }

    /// Direct-step entrypoint for the live privileged tests, which
    /// drive the step without a driver display: the same step with a
    /// stderr disclosure sink (those drivers carry no display, so
    /// this matches their production route).
    #[cfg(test)]
    pub(in crate::inventory) fn step_begun_joint_finish(
        lane: &mut Option<crate::inventory_semantics::AttestedSemanticLane>,
        finish: &mut JointFinishDriver,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        first_error: &mut Option<String>,
    ) -> JointStepOutcome {
        let mut display = None;
        let mut warn = WarnSink {
            display: &mut display,
        };
        let mut seated_summary = None;
        Self::step_begun_joint_finish_with_warn(
            lane,
            finish,
            coordinator,
            first_error,
            &mut warn,
            None,
            &mut seated_summary,
        )
    }

    /// Step a begun Joint finish once within the 10 ms /
    /// 1024-action budget (§8.3): Polling polls the finish (a
    /// disposition abandons through the finite stop, a finished lane
    /// resumes at Published, anything else stays for the latch to
    /// bound); Published polls only the wound-down (a refusal skips
    /// the abandon per §6.4 and holds); Abandoned does nothing. A
    /// winding step threads its winding's disclosed flag to the exit
    /// hold; a live-lane step passes `None`. A hold writes its
    /// post-commit summary through `seated_summary` (winding steps
    /// pass a scratch, since a retiring lane never serves).
    pub(in crate::inventory) fn step_begun_joint_finish_with_warn(
        lane: &mut Option<crate::inventory_semantics::AttestedSemanticLane>,
        finish: &mut JointFinishDriver,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        first_error: &mut Option<String>,
        warn: &mut WarnSink<'_>,
        winding_disclosed: Option<&mut bool>,
        seated_summary: &mut Option<crate::inventory_semantics::SemanticCaptureSummary>,
    ) -> JointStepOutcome {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: crate::clock::now() + Duration::from_millis(10),
        };
        match *finish {
            JointFinishDriver::NotBegun | JointFinishDriver::Abandoned => JointStepOutcome::Stayed,
            JointFinishDriver::Polling => {
                if lane
                    .as_ref()
                    .is_some_and(|lane| lane.joint_finish_disposition_required())
                {
                    if let Some(owned) = lane.take() {
                        let (error, summary) = Self::hold_joint_lane_for_exit(
                            owned,
                            coordinator,
                            "joint finish disposition required",
                            "joint finish abandoned for exit",
                            warn,
                            winding_disclosed,
                        );
                        *seated_summary = Some(summary);
                        Self::keep_first_joint_error(first_error, coordinator, error);
                    }
                    *finish = JointFinishDriver::Abandoned;
                    return JointStepOutcome::Abandoned;
                }
                // A finished lane has nothing left to poll: the
                // finish it began already published, so resume at
                // the wound-down phase instead of spinning on a
                // refusal the latch can never bound.
                if lane.as_ref().is_some_and(|lane| lane.is_finished()) {
                    *finish = JointFinishDriver::Published;
                    return JointStepOutcome::Stayed;
                }
                let Some(lane) = lane.as_mut() else {
                    return JointStepOutcome::Stayed;
                };
                match lane.poll_joint_finish(coordinator, &mut budget) {
                    Ok(crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(_)) => {
                        *finish = JointFinishDriver::Published;
                        JointStepOutcome::Stayed
                    }
                    Ok(crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending)
                    | Err(_) => JointStepOutcome::Stayed,
                }
            }
            JointFinishDriver::Published => {
                let wound = match lane.as_mut() {
                    Some(lane) => lane
                        .poll_wound_down(coordinator, &mut *crate::sink::bounded_stderr_writer()),
                    None => return JointStepOutcome::Stayed,
                };
                match wound {
                    Ok(true) => JointStepOutcome::WoundDown,
                    Ok(false) => JointStepOutcome::Stayed,
                    Err(refusal) => {
                        // The gap carries the detach error text; the
                        // mapped refusal code is only the fallback
                        // when no detach ran, mirroring the legacy path.
                        let cause = lane
                            .as_mut()
                            .and_then(|lane| lane.take_wound_down_error_text())
                            .unwrap_or_else(|| format!("wound-down refused: {refusal}"));
                        coordinator
                            .note_scope_gap("joint wound-down failed".to_string(), cause.clone());
                        if let Some(owned) = lane.take() {
                            // The first error is kept: a pre-set
                            // disposition survives this later failure.
                            // The hold always runs; only the error keeps.
                            let (error, summary) = Self::hold_joint_lane_for_exit(
                                owned,
                                coordinator,
                                &cause,
                                "joint finish abandoned for exit",
                                warn,
                                winding_disclosed,
                            );
                            *seated_summary = Some(summary);
                            Self::keep_first_joint_error(first_error, coordinator, error);
                        }
                        *finish = JointFinishDriver::Abandoned;
                        JointStepOutcome::Abandoned
                    }
                }
            }
        }
    }

    /// Begin the live lane's Joint finish once; an abandoned begin
    /// holds the lane immediately.
    pub(in crate::inventory) fn begin_final_joint_finish(&mut self) {
        self.snapshot_seated_summary();
        let (coordinator, semantic) = (&mut *self.coordinator, &mut self.semantic);
        let Some(lane) = semantic.as_mut() else {
            return;
        };
        #[cfg(test)]
        {
            self.joint_begin_calls += 1;
        }
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        match Self::begin_lane_finish(lane, coordinator) {
            JointFinishDriver::Abandoned => {
                let lane = semantic.take().expect("joint lane");
                let (error, summary) = Self::hold_joint_lane_for_exit(
                    lane,
                    coordinator,
                    "joint finish disposition required",
                    "joint finish abandoned for exit",
                    &mut warn,
                    None,
                );
                self.seated_summary = Some(summary);
                Self::keep_first_joint_error(&mut self.joint_first_error, coordinator, error);
                self.joint_finish = JointFinishDriver::Abandoned;
            }
            begun => {
                self.joint_finish = begun;
            }
        }
    }

    /// Escalate a begun Joint finish to the typed exit: abandon
    /// where admitted, hold the lane for exit, keep the first error.
    /// Anything else (no lane, a legacy lane, already held) is a no-op.
    /// Each caller names its own trigger: the second operator signal
    /// passes "second stop during joint finish", the settle bound
    /// passes its own cause, so the held gap never names a signal
    /// that never happened.
    pub(in crate::inventory) fn escalate_joint_finish(&mut self, cause: &str) {
        if !self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            return;
        }
        if matches!(self.joint_finish, JointFinishDriver::Abandoned) {
            return;
        }
        self.snapshot_seated_summary();
        let Some(lane) = self.semantic.take() else {
            return;
        };
        let latched = lane.joint_finish_disposition_required();
        let finished = lane.is_finished();
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        let (error, summary) = Self::hold_joint_lane_for_exit(
            lane,
            &mut *self.coordinator,
            cause,
            "joint finish abandoned for exit",
            &mut warn,
            None,
        );
        self.seated_summary = Some(summary);
        Self::keep_first_joint_error(&mut self.joint_first_error, &mut *self.coordinator, error);
        if finished || !latched {
            self.coordinator
                .note_scope_gap("joint finish held for exit".to_string(), cause.to_string());
        }
        self.joint_finish = JointFinishDriver::Abandoned;
    }

    /// Complete a wound-down final Joint lane: take the joined
    /// session and drop it (the detach already joined), then release
    /// the lane shell. Only a handoff releases: production took its
    /// live Session, substituted lanes cleared their seams. A
    /// not-ready take (framed, or a re-polled pending detach) or a
    /// refusal keeps the lane for the next hook, whose wound-down
    /// poll re-verifies it. A handoff discloses the lane's stop
    /// counts once, before the release.
    pub(in crate::inventory) fn complete_final_joint_lane(&mut self) {
        self.snapshot_seated_summary();
        let Some(lane) = self.semantic.as_mut() else {
            return;
        };
        // Read the lifetime counts before the take hands the live
        // Session away: after it the lane reads zeros.
        let counts = SemanticStopCounts::read(lane, &mut *self.coordinator);
        // Read the retained-decoder total with the stop counts,
        // before the take hands the live session away: the verbose
        // tails print after the release, so without the snapshot
        // they would read unknown on every real run. Stored only
        // on a successful transfer, beside the stop disclosure.
        let decoder = lane.joint_decoder_malformed();
        let handed_off = match lane.take_joined_session() {
            Ok(_) => !lane.is_finished(),
            Err(_) => return,
        };
        if handed_off {
            // Defense in depth beside the exit hold: settle a stranded
            // staged disposal before releasing the lane shell (the
            // machine publishes only past a drained disposal, so this
            // is a no-op on every genuine path).
            self.coordinator
                .settle_staged_disposal_for_exit(EXIT_STAGED_DISPOSAL_SETTLE_POLLS);
            self.coordinator.note_joint_decoder_malformed(decoder);
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            disclose_semantic_stop(&counts, &mut *self.coordinator, &mut warn);
            // No commit can latch past this handoff (the lane shell
            // releases next): name whatever latched before it.
            if let Some(lane) = self.semantic.as_mut() {
                name_latched_coverage_cause(lane, &mut warn);
            }
            self.semantic = None;
        }
    }
}
