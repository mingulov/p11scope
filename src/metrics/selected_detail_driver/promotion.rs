//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/selected_detail_driver.rs

use super::*;

/// One driver event for the host: a lifecycle status to apply to the
/// host's own promoter, or a proof-gated install handoff to install
/// (or return via [`PromotionDriver::reclaim`]).
#[cfg_attr(not(test), allow(dead_code))] // STAGED (6.15): consumed by the host composition; twins drive it today.
#[allow(clippy::large_enum_variant)] // 6.15: single-flight install handoff, moved once per promotion; sizes are native-owned.
pub(crate) enum DriverEvent {
    Status(PromotionStatusUpdate),
    // STAGED (6.15): yielded only by poll's Install arm on a genuine
    // Ready + CAS + mint, which needs a live-bundle host composition;
    // no twin or root control mints Ready yet (cf. O9's posed arrival).
    #[allow(dead_code)]
    Install(PendingInstall),
}

/// Why [`PromotionDriver::close`] did not close: no open window (host
/// sequencing bug — benign, nothing was held), or the genuine close
/// refusal with its after bracket (recorded, never fabricated).
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))] // STAGED (6.15): returned to the host composition; twins drive it today.
pub(crate) enum DriverCloseError {
    NoOpenWindow,
    Close(DetailCloseRefusal),
}

/// The D2.3 promotion driver: one lifecycle service, one window
/// custody, one bracket collector backing, one capture-monotonic
/// bracket seq, the window ledger, the current request clone (for
/// ledger rows after the service consumes the request) and the open
/// window (Active while a lane is installed, Unactivated while a
/// reclaim settles). Single-threaded tick discipline like the
/// custody it owns: reserve → start → poll → install/reclaim →
/// close, then reselect.
#[cfg_attr(not(test), allow(dead_code))] // STAGED (6.15): owned by the host composition; twins + root controls drive it today.
pub(crate) struct PromotionDriver {
    lifecycle: SelectedLifecycleService,
    pub(super) custody: DetailWindowCustody,
    pub(super) brackets: Option<BroadBracketCollector>,
    pub(super) seq: u64,
    ledger: SelectionLedger,
    current: Option<PromotionRequest>,
    pub(super) open_window: Option<CounterDetailWindow>,
    /// The request that made the parked reservation (`None` once it
    /// is taken or abandoned): start-refusals abandon only their own
    /// orphan, never another flight's.
    pub(super) reserved_for: Option<RequestId>,
}

// STAGED (6.15): the host composition calls the orchestration entries;
// twins + root controls drive every one of them today.
#[cfg_attr(not(test), allow(dead_code))]
impl PromotionDriver {
    pub(crate) fn new() -> Self {
        Self {
            lifecycle: SelectedLifecycleService::new(),
            custody: DetailWindowCustody::new(),
            brackets: None,
            seq: 0,
            ledger: SelectionLedger::new(),
            current: None,
            open_window: None,
            reserved_for: None,
        }
    }

    /// Whether the lifecycle service holds no work (host quiescence).
    pub(crate) fn is_idle(&self) -> bool {
        self.lifecycle.is_idle()
    }

    /// Adapter phase 1 through the shared session body: validate,
    /// charge, before-mark and place the reservation in custody
    /// before any worker starts. Production passes the live `&Session`
    /// with its live bracketing read; twins pass staged banks with
    /// scripted reads through the same body.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn reserve<B: BroadSession>(
        &mut self,
        broad: &B,
        broad_plan: &AttachPlan,
        broad_objects: &PinnedObjects,
        request: &PromotionRequest,
        bundle: &PreparationBundle,
        source: Result<CounterRead, ReadStage>,
        rows: usize,
        rv_keys: usize,
        pool: &SemanticResourcePool,
    ) -> Result<AcceptedBracket, ReserveRefusal> {
        use super::super::selected_detail::reserve_detail_window;
        let mut brackets = BroadBracketCollector::new(rows, rv_keys, pool.reserver());
        let gate = pool.reserver();
        match reserve_detail_window(
            broad,
            broad_plan,
            broad_objects,
            request,
            bundle,
            &mut brackets,
            &mut self.seq,
            source,
            &gate,
            &self.custody,
        ) {
            Ok(receipt) => {
                self.brackets = Some(brackets);
                self.reserved_for = Some(request.id());
                let note = request
                    .endpoint()
                    .map(|endpoint| format!("selected {:#x}", endpoint.file_offset()));
                self.ledger
                    .record_event(super::super::selected_detail::render_window_event(
                        DetailWindowEvent::Reserved,
                        request.id(),
                        request.caller(),
                        request.provider(),
                        receipt.seq,
                        note.as_deref(),
                    ));
                Ok(receipt)
            }
            Err(refusal) => {
                self.ledger
                    .record_event(reserve_refused_row(request, &refusal));
                Err(refusal)
            }
        }
    }

    /// Start the preparation worker with the gated activation source.
    /// Runs the coordinator-free pre-start gates first (subset shape,
    /// baseline/request agreement); the host's bundle seam ran the
    /// coordinator gates. A refused start abandons the orphan
    /// reservation so a reselect is never wedged.
    pub(crate) fn start(
        &mut self,
        request: PromotionRequest,
        bundle: &PreparationBundle,
        capacity: PromotionInstallCapacity,
        inner: Box<dyn NativeActivationSource>,
        job: impl FnOnce() -> PreparationOutcome + Send + 'static,
    ) -> Result<(), PromotionRefusal> {
        // Coordinator-free pre-start gates (the host's bundle seam ran
        // the coordinator gates): subset shape, then baseline/request
        // agreement, then service idleness. Every refusal abandons
        // only this request's own orphan and records its row before
        // any worker spawns.
        if let Err(reason) = validate_subset_shape(bundle.convert_subset()) {
            self.abandon_mine(request.id());
            self.ledger
                .record_event(start_refused_row(&request, reason));
            return Err(reason);
        }
        if !bundle.baseline.matches_request(&request) {
            self.abandon_mine(request.id());
            self.ledger
                .record_event(start_refused_row(&request, PromotionRefusal::StaleView));
            return Err(PromotionRefusal::StaleView);
        }
        if !self.lifecycle.is_idle() {
            self.abandon_mine(request.id());
            self.ledger
                .record_event(start_refused_row(&request, PromotionRefusal::Busy));
            return Err(PromotionRefusal::Busy);
        }
        let prepared = match PreparedChildReceipt::of_bundle(bundle) {
            Some(prepared) => prepared,
            None => {
                // Unreachable after a successful reserve of the same
                // bundle (reserve sealed it); fail closed without
                // starting so no worker runs unsealed.
                self.abandon_mine(request.id());
                self.ledger.record_event(start_refused_row(
                    &request,
                    PromotionRefusal::PreparationFailed,
                ));
                return Err(PromotionRefusal::PreparationFailed);
            }
        };
        let source = GatedActivationSource::new(inner, self.custody.clone(), prepared);
        // Single-threaded: idleness held above, so the service starts.
        // The defensive map keeps custody untouched (a refused start
        // never held a worker, so no orphan of this request can be
        // stranded by the service path itself).
        match self
            .lifecycle
            .start(request.clone(), capacity, Box::new(source), job)
        {
            Ok(()) => {
                self.current = Some(request);
                Ok(())
            }
            Err(reason) => {
                self.abandon_mine(request.id());
                self.ledger
                    .record_event(start_refused_row(&request, reason));
                Err(reason)
            }
        }
    }

    /// Abandon the parked reservation when it is `id`'s own (made by
    /// this request's reserve), releasing its bracket storage too: a
    /// window that never binds can never close, so its before-state
    /// is garbage. Anything else belongs to another flight and is
    /// left alone. Reports whether anything was abandoned.
    fn abandon_mine(&mut self, id: RequestId) -> bool {
        if self.reserved_for == Some(id) {
            self.reserved_for = None;
            self.brackets = None;
            if let Some(reserved) = self.custody.take_reserved() {
                let _ = reserved.abandon();
            }
            true
        } else {
            false
        }
    }

    /// Settle this flight's own parked custody on a terminal status,
    /// distinguishing never-bound abandonment from bound-window
    /// completion: a never-bound reservation abandons (its charge and
    /// bracket storage release, exactly as before); a parked bound
    /// window transfers to the pending-close context WITH its
    /// original request and bracket collector, so the host's close
    /// records the terminal result. Anything else belongs to another
    /// flight and is left alone. Reports whether a never-bound
    /// reservation was abandoned (the cancelled-before-delivery row
    /// still owes only to that case — a transferred window records
    /// its own close).
    fn settle_terminal(&mut self, id: RequestId) -> bool {
        if self.reserved_for != Some(id) {
            return false;
        }
        self.reserved_for = None;
        if let Some(reserved) = self.custody.take_reserved() {
            let _ = reserved.abandon();
            self.brackets = None;
            return true;
        }
        if let Some(bound) = self.custody.take_bound() {
            let window = match bound {
                BoundWindow::Active(window) | BoundWindow::Unactivated(window) => window,
            };
            self.open_window = Some(window);
        }
        false
    }

    /// Poll once (driver tick): reap service events, abandon orphan
    /// reservations with their ledger rows, take custody on install
    /// (Active installs; anything else reclaims for genuine
    /// disposal). Status events pass to the host's promoter.
    pub(crate) fn poll(&mut self, out: &mut dyn std::io::Write) -> Option<DriverEvent> {
        match self.lifecycle.poll(out)? {
            LifecycleEvent::Status(update) => {
                // The flight ended: settle this flight's own parked
                // custody. A never-bound reservation abandons (its
                // charge and bracket storage release, custody drains);
                // a parked bound window transfers to the pending-close
                // context with its original request and brackets. A
                // cancel/stop end records the adapter's
                // cancelled_unactivated row only for the never-bound
                // case; failures record only the outcome (nothing was
                // cancelled); a transferred window records its own
                // close.
                let orphaned = self.settle_terminal(update.request);
                if orphaned
                    && matches!(update.outcome, PromotionOutcome::Ended { .. })
                    && let Some(current) = self.current.as_ref()
                {
                    self.ledger
                        .record_event(super::super::selected_detail::render_window_event(
                            DetailWindowEvent::CancelledUnactivated,
                            current.id(),
                            current.caller(),
                            current.provider(),
                            self.seq,
                            Some("cancelled before delivery"),
                        ));
                }
                // A pending close keeps its context: the host closes
                // the open window next, and close needs the original
                // request plus the bracket collector. Single-flight:
                // an open window can only be this flight's own (a new
                // flight cannot reserve while admission is held).
                let pending_close = self.open_window.is_some();
                match update.outcome {
                    PromotionOutcome::Refused { reason } => {
                        self.ledger.record_event(promotion_outcome_row(
                            update.request,
                            "refused",
                            Some(reason.label()),
                            None,
                        ));
                        if !pending_close {
                            self.current = None;
                        }
                    }
                    PromotionOutcome::Ended { reason } => {
                        self.ledger.record_event(promotion_outcome_row(
                            update.request,
                            "ended",
                            Some(reason.label()),
                            None,
                        ));
                        if !pending_close {
                            self.current = None;
                        }
                    }
                    // The service emits terminal statuses only; anything
                    // else passes to the host without a row or state
                    // change.
                    PromotionOutcome::Preparing
                    | PromotionOutcome::Validating
                    | PromotionOutcome::Active { .. } => {}
                }
                Some(DriverEvent::Status(update))
            }
            LifecycleEvent::Install(pending) => {
                // D2.3 step 5: take custody first. An Active window
                // with the current request installs (Bound + CAS rows
                // record, the handoff goes to the host); anything else
                // reclaims for genuine disposal — a windowless lane
                // must never install (it would double-count silently).
                let taken = self.custody.take_bound();
                self.reserved_for = None;
                let current = self.current.clone();
                match (taken, current) {
                    (Some(BoundWindow::Active(window)), Some(current)) => {
                        self.open_window = Some(window);
                        for event in [DetailWindowEvent::Bound, DetailWindowEvent::CasWon] {
                            self.ledger.record_event(
                                super::super::selected_detail::render_window_event(
                                    event,
                                    current.id(),
                                    current.caller(),
                                    current.provider(),
                                    self.seq,
                                    None,
                                ),
                            );
                        }
                        Some(DriverEvent::Install(pending))
                    }
                    (taken, _) => {
                        if let Some(BoundWindow::Unactivated(window)) = taken {
                            self.open_window = Some(window);
                        }
                        self.lifecycle
                            .reclaim_install(pending, None)
                            .expect("an Install handoff always reclaims");
                        None
                    }
                }
            }
        }
    }

    /// Operator cancel or run stop: the worker runs to its genuine
    /// end, then its outcome is disposed and the end confirmed;
    /// nothing installs after this call.
    pub(crate) fn cancel(&mut self, end: PromotionEnd) {
        self.lifecycle.note_cancel(end);
    }

    /// Return a host-refused install handoff for genuine disposal.
    /// The open window stays open: the host polls for the settled
    /// Status, then closes.
    #[allow(clippy::result_large_err)] // 6.15: cold path returning the refused handoff for genuine disposal.
    pub(crate) fn reclaim(
        &mut self,
        pending: PendingInstall,
        end: Option<PromotionEnd>,
    ) -> Result<(), PendingInstall> {
        self.lifecycle.reclaim_install(pending, end)
    }

    /// The host installed the handoff through the coordinator entry:
    /// confirm `Active` for the exact requested pair and release the
    /// service to idle for the next promotion. Records the outcome
    /// row and returns the update for the host's promoter. `None`
    /// unless an install is outstanding.
    pub(crate) fn note_installed(&mut self) -> Option<PromotionStatusUpdate> {
        let update = self.lifecycle.note_installed()?;
        if let PromotionOutcome::Active { pair } = update.outcome {
            self.ledger.record_event(promotion_outcome_row(
                update.request,
                "active",
                None,
                Some((pair.caller(), pair.provider())),
            ));
        }
        Some(update)
    }

    /// Whether an open window awaits its close: an installed lane
    /// winding down, a reclaim settling, or a bound window a
    /// terminal status just transferred. The host's next call must be
    /// [`close`](Self::close), which records the terminal result and
    /// releases the window's charges and admission; only close clears
    /// this. Single-flight: the host closes before it reselects.
    pub(crate) fn pending_close(&self) -> bool {
        self.open_window.is_some()
    }

    /// Tests-only pose of the open context over state staged
    /// through the real adapter body (reservation, bind downstream of
    /// it, bracket collector, capture seq, current request): stands
    /// in for the CAS-win park (unrunnable unprivileged). Close-path
    /// scenes only: the window must close, never fabricate a CAS.
    /// Consumes the reservation like the Install arm does.
    #[cfg(test)]
    pub(super) fn stage_open_window_for_test(
        &mut self,
        window: CounterDetailWindow,
        brackets: BroadBracketCollector,
        seq: u64,
        request: PromotionRequest,
    ) {
        self.open_window = Some(window);
        self.brackets = Some(brackets);
        self.seq = seq;
        self.current = Some(request);
        self.reserved_for = None;
    }

    /// Tests-only pose of the flight's current request for a
    /// bound-completion scene: stands in for [`start`](Self::start)
    /// recording the request (the worker half stays posed). The
    /// request must be the flight's own: close joins it to the
    /// window.
    #[cfg(test)]
    pub(super) fn stage_current_for_test(&mut self, request: PromotionRequest) {
        self.current = Some(request);
    }

    /// Tests-only pose of the `Installing` state for a reclaim scene:
    /// stands in for the worker + poll + CAS + mint chain
    /// (unrunnable unprivileged). Panics unless idle.
    #[cfg(test)]
    pub(super) fn seed_installing_for_test(&mut self, request: PromotionRequest) {
        self.lifecycle.seed_installing_for_test(request);
    }

    /// Adapter phase 3 through the shared session body: close the
    /// open window exactly once, after the host wound down its lane
    /// (installed path) or disposal settled (reclaim path). Records
    /// the lineage plus the aggregate bracket for the composer.
    #[allow(clippy::result_large_err)] // 6.15: cold path returning the genuine close refusal with its after bracket.
    pub(super) fn close<B: BroadSession>(
        &mut self,
        broad: &B,
        broad_plan: &AttachPlan,
        mode: CounterMode,
        source: Result<CounterRead, ReadStage>,
    ) -> Result<DetailCloseReport, DriverCloseError> {
        use super::super::selected_detail::close_detail_window;
        let Some(window) = self.open_window.take() else {
            return Err(DriverCloseError::NoOpenWindow);
        };
        let (Some(brackets), Some(current)) = (self.brackets.as_mut(), self.current.clone()) else {
            // Internal invariant: an open window always travels with
            // its bracket collector and current request (reserve and
            // the test stager install all three). Restore the window
            // and fail closed rather than closing unbracketed.
            self.open_window = Some(window);
            return Err(DriverCloseError::NoOpenWindow);
        };
        match close_detail_window(
            window,
            broad,
            broad_plan,
            mode,
            brackets,
            &mut self.seq,
            source,
        ) {
            Ok(report) => {
                self.current = None;
                self.brackets = None;
                self.ledger
                    .record_event(super::super::selected_detail::render_window_event(
                        DetailWindowEvent::Closed,
                        current.id(),
                        current.caller(),
                        current.provider(),
                        report.seq_after,
                        None,
                    ));
                self.ledger.record_close(&report, &current, mode);
                Ok(report)
            }
            Err(refusal) => {
                // The window is consumed (dropped, admission
                // released): the refusal is terminal for it. Record
                // the explicit close-refused row plus the true close
                // boundary's aggregate — never a fabricated lineage.
                self.current = None;
                self.brackets = None;
                self.ledger.record_close_refused(&refusal, &current, mode);
                Err(DriverCloseError::Close(refusal))
            }
        }
    }

    /// The window ledger for the report composer.
    pub(crate) fn ledger(&self) -> &SelectionLedger {
        &self.ledger
    }

    /// Record detail deltas the host read from the installed child's
    /// own stream (STAGED for the counter-child future: the current
    /// Detailed child serves detail through its installed lane, so
    /// production records none yet). Renders immediately through the
    /// real detail renderer; the driver never holds the deltas.
    /// Metrics-internal like the deltas themselves.
    pub(super) fn record_detail(
        &mut self,
        deltas: &CounterDeltas,
        mode: CounterMode,
        detail_generation: u64,
    ) {
        self.ledger.detail = Some(super::super::selected_detail::render_detail_rows(
            deltas,
            mode,
            detail_generation,
        ));
    }
}

/// One driver outcome row: a terminal promotion outcome the host also
/// applies to its own promoter. Refused/ended carry the human reason
/// word; active carries the confirmed pair.
#[cfg_attr(not(test), allow(dead_code))] // STAGED (6.15): called from the staged orchestration entries.
fn promotion_outcome_row(
    request: RequestId,
    outcome: &'static str,
    reason: Option<&'static str>,
    pair: Option<(u32, u32)>,
) -> serde_json::Value {
    let mut row = serde_json::json!({
        "event": "promotion_outcome",
        "request": request.get(),
        "outcome": outcome,
    });
    if let Some(reason) = reason {
        row["reason"] = serde_json::json!(reason);
    }
    if let Some((caller, provider)) = pair {
        row["caller"] = serde_json::json!(caller);
        row["provider"] = serde_json::json!(provider);
    }
    row
}

impl Default for PromotionDriver {
    fn default() -> Self {
        Self::new()
    }
}
