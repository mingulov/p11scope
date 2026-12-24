//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs

use super::*;

impl ClassicDriver<'_> {
    pub(in crate::inventory) fn initialize_joint_lane(&mut self) {
        let coordinator = &mut *self.coordinator;
        let Some(lane) = self.seat.lane_mut() else {
            return;
        };
        if lane.has_joint_machine() {
            return;
        }
        if let Err(reason) = lane.initialize_joint(coordinator) {
            coordinator.note_scope_gap("joint machine unavailable".into(), format!("{reason}"));
        }
    }

    /// The lane's independent terminal sequence: publish any
    /// pass-staged quantum, drain owned cursors to Q, then stop H0
    /// once. Every drained batch commits promptly during the drain,
    /// beside the lane's stop and before the Finish batch; a terminal
    /// failure records a gap instead of losing Inventory's stop. Runs
    /// at stop request (before native retirement) with the
    /// post-retirement hook as a no-op safety net.
    pub(in crate::inventory) fn run_semantic_terminal_sequence(&mut self) {
        if !self
            .seat
            .lane()
            .is_some_and(|lane| lane.is_live() && !lane.is_finished())
        {
            return;
        }
        #[cfg(test)]
        {
            self.terminal_seq_calls += 1;
        }
        // Publish any pass-staged quantum first: the terminal drain
        // must never backpressure behind it.
        if self.seat.staged()
            && let Err(error) = self.commit(false)
        {
            self.coordinator.note_scope_gap(
                "semantic terminal commit failed".into(),
                format!("{error:#}"),
            );
        }
        let pins: Vec<std::sync::Arc<PidPin>> = self
            .coordinator
            .semantic_bindings_for_tick()
            .iter()
            .filter(|binding| binding.scope_current())
            .map(|binding| binding.pin())
            .collect();
        // Borrow-split: the drain borrows the lane per quantum and the
        // coordinator between quanta, committing every drained batch
        // while H0 still runs instead of buffering through the wait.
        // Buffering would expire drained receipts (2s pending window)
        // inside a long quiescence wait (5s budget) before validation.
        let coordinator = &mut self.coordinator;
        let Some(lane) = self.seat.lane_mut() else {
            return;
        };
        lane.run_semantic_drain_committing(coordinator, &pins, crate::clock::now);
        // H0 stops once. Finish publication must succeed before its stamp
        // clears and native retirement begins; failed commits remain gaps.
        if let Some(finish) = self
            .seat
            .lane_mut()
            .and_then(|lane| lane.finish_semantic_stop())
        {
            self.coordinator.stage_semantic_batch(finish);
            let lane = self
                .seat
                .lane_mut()
                .expect("the live Finish lane remains owned");
            lane.note_semantic_staged();
            let publication = commit_semantic_finish(self.coordinator, lane);
            let published = publication.is_ok();
            match publication {
                Ok(_) => {
                    lane.note_semantic_published();
                    if let Err(error) = lane.begin_owned_terminal_cleanup() {
                        self.coordinator.note_scope_gap(
                            "semantic native cleanup could not begin".into(),
                            format!("{error:#}"),
                        );
                    }
                }
                Err(error) => self.coordinator.note_scope_gap(
                    "semantic terminal commit failed".into(),
                    format!("{error:#}"),
                ),
            }
            self.seat.set_staged(!published);
        }
        // Poll the EVENTS ring-loss counter before reading the stop
        // counts, like the exit hold: loss during the terminal drain
        // discloses on the stop line instead of staying silent past
        // it.
        if let Some(lane) = self.seat.lane_mut() {
            self.coordinator.poll_and_disclose_events_ring_loss(lane);
            self.coordinator.poll_and_disclose_length_stash_loss(lane);
        }
        // One honest stop disclosure through the shared helper: the
        // same aggregate scan-refusal gap plus lifetime call-count
        // line the Joint finish driver emits.
        let counts = self
            .seat
            .lane_mut()
            .map(|lane| SemanticStopCounts::read(lane, &mut *self.coordinator));
        if let Some(counts) = counts {
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            disclose_semantic_stop(&counts, &mut *self.coordinator, &mut warn);
        }
        // The sequence's own commits above are its last latch point:
        // name whatever they latched, at most once per lane.
        if let Some(lane) = self.seat.lane_mut() {
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            name_latched_coverage_cause(lane, &mut warn);
        }
    }

    /// DR37 promotion polling, every tick after the display tick:
    /// stopping observations, one service event, held-install drive,
    /// eager retire, then new takes. Displayless runs skip the
    /// display legs but still poll the service, installs and retire.
    pub(in crate::inventory) fn poll_promotion(&mut self) {
        use crate::inventory_promotion::{PromotionEnd, PromotionState};
        let stopping = self
            .display
            .as_ref()
            .is_some_and(|display| display.promotion_state() == PromotionState::Stopping);
        if stopping {
            self.lifecycle.note_cancel(PromotionEnd::Cancelled);
            self.reclaim_pending_install(PromotionEnd::Cancelled);
            self.wind_down_installed_promotion(PromotionEnd::Cancelled);
        }
        let mut sink = std::io::sink();
        if let Some(event) = self.lifecycle.poll(&mut sink) {
            self.apply_lifecycle_event(event);
        }
        self.drive_pending_install();
        self.poll_retiring_domain();
        self.take_promotion_work();
    }

    /// Apply one lifecycle event: statuses go to the mailbox (stale
    /// or foreign updates apply to nothing there) with every terminal
    /// transition recorded in the bounded report path; install
    /// handoffs park until the slot is free and the predecessor
    /// retired.
    pub(in crate::inventory) fn apply_lifecycle_event(
        &mut self,
        event: crate::inventory_promotion::lifecycle::LifecycleEvent,
    ) {
        use crate::inventory_promotion::PromotionOutcome;
        use crate::inventory_promotion::lifecycle::LifecycleEvent;
        match event {
            LifecycleEvent::Status(update) => {
                let gap = match update.outcome {
                    PromotionOutcome::Refused { reason } => {
                        Some(("selected promotion refused", reason.label().to_string()))
                    }
                    PromotionOutcome::Ended { reason } => {
                        Some(("selected promotion ended", reason.label().to_string()))
                    }
                    _ => None,
                };
                if let Some(display) = self.display.as_mut() {
                    display.set_promotion_status(update);
                }
                if let Some((subject, reason)) = gap {
                    self.coordinator.note_scope_gap(subject.into(), reason);
                }
            }
            LifecycleEvent::Install(pending) => {
                debug_assert!(
                    self.pending_install.is_none(),
                    "the service is single-flight: one handoff at a time"
                );
                self.pending_install = Some(pending);
            }
        }
    }

    /// Drive a held install handoff: install now when the slot is
    /// free and no predecessor retires, retire-then-install when a
    /// completion proves the predecessor done, hold otherwise. An
    /// occupied slot never auto-displaces: displacing a live lane
    /// (today always the manifest lane, since the control refuses
    /// takes while a promotion is active) awaits the operator
    /// displacement policy at unification; the handoff waits,
    /// cancellable, and the live lane keeps serving.
    pub(in crate::inventory) fn drive_pending_install(&mut self) {
        #[cfg(test)]
        {
            self.drive_pending_install_calls += 1;
        }
        // After the stop nothing starts; teardown reclaims the handoff.
        if self.stop_requested || self.pending_install.is_none() {
            return;
        }
        if self.seat.is_taken() {
            return;
        }
        if self.retiring.is_some() && !self.poll_retiring_domain() {
            return;
        }
        let pending = self
            .pending_install
            .take()
            .expect("held handoff checked above");
        let pair = pending.pair();
        let (proof, lane, capacity) = pending.into_parts();
        match self
            .coordinator
            .install_selected_lane(proof, lane, capacity)
        {
            Ok(live) => {
                self.seat.install(live);
                // D5: lane B initializes before its first service.
                self.initialize_joint_lane();
                if let Some(update) = self.lifecycle.note_installed() {
                    self.installed_promotion = Some(InstalledPromotion {
                        capture: update.capture,
                        request: update.request,
                        pair,
                    });
                    if let Some(display) = self.display.as_mut() {
                        display.set_promotion_status(update);
                    }
                }
            }
            Err(failure) => {
                use crate::inventory_promotion::lifecycle::PendingInstall;
                let reason = format!("{:?}", failure.reason);
                let pending =
                    PendingInstall::from_parts(failure.proof, failure.lane, failure.capacity);
                if self.lifecycle.reclaim_install(pending, None).is_err() {
                    debug_assert!(false, "install implies an outstanding handoff");
                }
                self.coordinator
                    .note_scope_gap("selected promotion install refused".into(), reason);
            }
        }
    }

    /// Poll a wound-down domain's genuine completion; retire on
    /// proof. Returns false while retirement still pends. No minter
    /// (or unquiesced work) holds the namespace, never forces it; a
    /// namespace that never staged clears quietly. A proof refused
    /// for pending work is retained for the next attempt: the minter
    /// delivers once, so the retry reuses it instead of re-polling.
    pub(in crate::inventory) fn poll_retiring_domain(&mut self) -> bool {
        use crate::discovery::engine::inventory_coordinator::semantics::JointRetireRefusal;
        let winding = self
            .retiring
            .as_ref()
            .and_then(|retiring| retiring.winding.as_ref().map(|winding| winding.joint));
        match winding {
            Some(true) => return self.poll_joint_winding(),
            Some(false) if !self.poll_legacy_winding() => return false,
            Some(false) | None => {}
        }
        let Some(retiring) = self.retiring.as_mut() else {
            return true;
        };
        let domain = retiring.domain;
        let completion = match retiring.completion.take() {
            Some(retained) => retained,
            None => {
                let Some(source) = self.completion_source.as_mut() else {
                    return false;
                };
                let Some(minted) = source.poll_completion(domain) else {
                    // A failed mint holds the namespace but reports
                    // its preserved cause once through the gap path;
                    // a merely pending poll takes nothing.
                    if let Some(failure) = source.take_first_failure() {
                        self.coordinator
                            .note_scope_gap("selected promotion completion failed".into(), failure);
                    }
                    return false;
                };
                minted
            }
        };
        match self.coordinator.retire_joint_domain(completion) {
            Ok(()) => {
                self.retiring = None;
                true
            }
            Err((_, JointRetireRefusal::NotLiveDomain)) => {
                self.retiring = None;
                true
            }
            Err((completion, JointRetireRefusal::PendingWork)) => {
                self.retiring
                    .as_mut()
                    .expect("retiring checked above")
                    .completion = Some(completion);
                false
            }
        }
    }

    /// Take one queued request: reserve install capacity, resolve the
    /// preparation bundle, run the three pre-start gates (subset
    /// shape, baseline agreement, live pair liveness plus the subset
    /// proof over the live provider key), then start the worker and
    /// report preparing. Every refusal reports through the mailbox
    /// and the bounded report path; the reservation refunds by drop.
    pub(in crate::inventory) fn take_promotion_work(&mut self) {
        #[cfg(test)]
        {
            self.take_promotion_work_calls += 1;
        }
        use crate::inventory_promotion::PromotionRefusal;
        use crate::inventory_promotion::lifecycle::validate_subset_shape;
        // A's promotion wind-down holds B: no preparation or
        // admission until A retires (§8.6). None starts after the stop.
        if self.stop_requested
            || !self.lifecycle.is_idle()
            || self.pending_install.is_some()
            || self
                .retiring
                .as_ref()
                .is_some_and(|retiring| retiring.winding.is_some())
        {
            return;
        }
        let Some(display) = self.display.as_mut() else {
            return;
        };
        let Some(request) = display.take_promotion_request() else {
            return;
        };
        let capacity = match self.coordinator.reserve_promotion_install() {
            Ok(capacity) => capacity,
            Err(_) => {
                self.refuse_promotion_request(&request, PromotionRefusal::Capacity);
                return;
            }
        };
        let (bundle, source) = match self.resolve_preparation_job(&request) {
            Ok(resolved) => resolved,
            Err(reason) => {
                drop(capacity);
                self.refuse_promotion_request(&request, reason);
                return;
            }
        };
        if let Err(reason) = validate_subset_shape(bundle.convert_subset()) {
            drop(capacity);
            self.refuse_promotion_request(&request, reason);
            return;
        }
        if !bundle.baseline.matches_request(&request) {
            drop(capacity);
            self.refuse_promotion_request(&request, PromotionRefusal::StaleView);
            return;
        }
        let pair = crate::inventory_promotion::PromotionPair::new(
            request.caller().0,
            request.provider().0,
        );
        let key = match self
            .coordinator
            .validate_selected_pair_liveness(pair, &bundle.original)
        {
            Ok(key) => key,
            Err(reason) => {
                drop(capacity);
                self.refuse_promotion_request(&request, reason);
                return;
            }
        };
        let proved = bundle
            .convert_subset()
            .required()
            .keys()
            .next()
            .is_some_and(|object| {
                bundle
                    .convert_subset()
                    .proves_provider_module(*object, &key)
            });
        if !proved {
            drop(capacity);
            self.refuse_promotion_request(&request, PromotionRefusal::ProviderChanged);
            return;
        }
        let update = request.status_update(crate::inventory_promotion::PromotionOutcome::Preparing);
        // The take requires an idle service, so only a worker thread that
        // cannot be created refuses here.
        let unstarted = request.clone();
        if let Err(reason) = self
            .lifecycle
            .start(request, capacity, source, || bundle.prepare())
        {
            self.refuse_promotion_request(&unstarted, reason);
            return;
        }
        if let Some(display) = self.display.as_mut() {
            display.set_promotion_status(update);
        }
    }

    /// Report one refusal through the mailbox and the bounded report
    /// path. Stale or foreign updates apply to nothing; the gap
    /// still records the genuine refusal.
    pub(in crate::inventory) fn refuse_promotion_request(
        &mut self,
        request: &crate::inventory_promotion::PromotionRequest,
        reason: crate::inventory_promotion::PromotionRefusal,
    ) {
        let update =
            request.status_update(crate::inventory_promotion::PromotionOutcome::Refused { reason });
        if let Some(display) = self.display.as_mut() {
            display.set_promotion_status(update);
        }
        self.coordinator.note_scope_gap(
            "selected promotion refused".into(),
            reason.label().to_string(),
        );
    }

    /// Reclaim a held install handoff into the service for genuine
    /// disposal. A handoff the service will not take back (never:
    /// install implies outstanding) parks again rather than stranding
    /// the lane.
    pub(in crate::inventory) fn reclaim_pending_install(
        &mut self,
        end: crate::inventory_promotion::PromotionEnd,
    ) {
        let Some(pending) = self.pending_install.take() else {
            return;
        };
        // The spy sits after the take: it records a handoff actually
        // taken for reclaim (I4), never a bare attempt.
        #[cfg(test)]
        {
            self.reclaim_calls.push(end);
        }
        if let Err(pending) = self.lifecycle.reclaim_install(pending, Some(end)) {
            self.pending_install = Some(pending);
        }
    }

    /// Whether the lane takes the Joint finish path: a live machine
    /// or a retained frame. Production-identical to
    /// `has_joint_machine`: outside tests the frame implies the
    /// machine (`has_joint_frame` is machine && !finished), so the
    /// disjunction collapses to the machine. Tests drive the branch
    /// through the retained-frame seam, which unit tests can set.
    pub(in crate::inventory) fn is_joint_lane(
        lane: &crate::inventory_semantics::AttestedSemanticLane,
    ) -> bool {
        lane.has_joint_machine() || lane.has_joint_frame()
    }

    /// Begin a Joint lane's finish once (§8.3): a begun finish
    /// polls; a refused begin on a finished lane resumes at the
    /// wound-down phase; any other refusal leaves the latch in the
    /// lane (§1.11) for the caller to abandon.
    pub(in crate::inventory) fn begin_lane_finish(
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
    ) -> JointFinishDriver {
        match lane.begin_joint_finish(coordinator) {
            Ok(()) => JointFinishDriver::Polling,
            Err(_) if lane.is_finished() => JointFinishDriver::Published,
            Err(_) => JointFinishDriver::Abandoned,
        }
    }
}
