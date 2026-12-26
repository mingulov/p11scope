//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/inventory/capture.rs

use super::*;

pub(super) enum CaptureState {
    Prepared(Box<PreparedInventory>),
    Active(Box<ActiveInventory>),
    Failed {
        error: String,
        retiring: Box<RetiringInventory>,
    },
    /// Only while a transition is in progress.
    Moving,
}

/// The owned capture. Dropping it while active is the documented
/// blocking, explicitly abandoned reclamation path; `begin_stop` is the
/// bounded one.
pub(crate) struct InventoryCapture {
    pub(super) state: CaptureState,
    pub(super) book: CaptureBook,
}

impl InventoryCapture {
    /// Loads and prepares one fresh caller-flavor object for `scope`. No
    /// producer exists until the first `extend`.
    pub(crate) fn prepare(
        scope: CaptureScope,
        endpoints: InventoryBudget,
        callers: CallerBudget,
        backend: AttachBackend,
        provider_info: bool,
    ) -> Result<Self> {
        Self::prepare_with_host(
            scope,
            endpoints,
            callers,
            backend,
            provider_info,
            crate::attach::require_multi_capable_host(),
        )
    }

    /// Private proof controls exercise preparation independently of live host admission.
    #[cfg(test)]
    pub(crate) fn prepare_for_proof(
        scope: CaptureScope,
        endpoints: InventoryBudget,
        callers: CallerBudget,
        backend: AttachBackend,
        provider_info: bool,
    ) -> Result<Self> {
        Self::prepare_with_host(
            scope,
            endpoints,
            callers,
            backend,
            provider_info,
            Ok(crate::attach::MultiCapableHost::for_test()),
        )
    }

    pub(super) fn prepare_with_host(
        scope: CaptureScope,
        endpoints: InventoryBudget,
        callers: CallerBudget,
        backend: AttachBackend,
        provider_info: bool,
        host: crate::attach::MultiHostVerdict,
    ) -> Result<Self> {
        let _host = host?;
        let domain = NativeDomainId::try_mint()?;
        if backend == AttachBackend::Multi && matches!(scope, CaptureScope::Pid(_)) {
            crate::attach::kernel_multi_pid_filter().map_err(|reason| {
                anyhow::anyhow!(
                    "Inventory PID capture refuses uprobe-multi: its groups must carry the \
                     kernel pid filter, and {reason}"
                )
            })?;
        }
        let CapturePreparation {
            scope,
            pid_pin,
            held_scope,
        } = scope.into_prepared_scope()?;
        // Every entry link costs a descriptor (the `Session::start`
        // precedent): raise first, then prove the backend's link bound,
        // the usage roots and ring, and the reserve fit. The optional
        // INFO ring is not preflighted: its open at activation is the
        // soft probe, degrading the INFO lane alone on failure.
        let nofile = crate::fd_budget::raise_nofile_soft_to_hard();
        if let Some(error) = nofile.error
            && nofile.effective_soft == 0
        {
            return Err(error).context("reading RLIMIT_NOFILE");
        }
        fd_preflight(
            backend,
            endpoints.endpoint_limit(),
            nofile.effective_soft,
            fds_in_use()?,
        )?;
        // The seen set's bound IS the CALLER_USE capacity (pair precondition).
        let pair_limit = super::super::callers::seen_limit(callers)?;
        let prepared = PreparedInventory::prepare_callers_pinned(
            scope,
            pid_pin,
            endpoints,
            callers,
            backend,
            provider_info,
        )?;
        let info_lane_gap = prepared.info_gap().map(str::to_owned);
        Ok(Self {
            state: CaptureState::Prepared(Box::new(prepared)),
            book: CaptureBook::new_scoped_with_domain(
                domain,
                endpoints,
                pair_limit,
                held_scope,
                monotonic_ns(),
            )
            .with_backend(backend)
            .with_info_lane_gap(info_lane_gap),
        })
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.book.domain
    }

    /// The backend this capture attaches entries with.
    pub(crate) fn backend(&self) -> AttachBackend {
        self.book.backend
    }

    /// The attach groups created so far (Multi; empty under Singles).
    pub(crate) fn groups(&self) -> &[AttachGroup] {
        &self.book.groups
    }

    /// The kernel links this capture holds now: the lifecycle roots plus
    /// every entry link (one per endpoint under Singles, one per group
    /// leaf under Multi). Zero before activation.
    pub(crate) fn live_links(&self) -> usize {
        match &self.state {
            CaptureState::Active(active) => active.state().live_links(),
            CaptureState::Failed { retiring, .. } => {
                retiring.state().map_or(0, InventoryState::live_links)
            }
            CaptureState::Prepared(_) | CaptureState::Moving => 0,
        }
    }

    pub(crate) fn scope_coverage(&self) -> CaptureScopeCoverage {
        self.book.scope_coverage()
    }

    /// Test-only: programs that reached the verifier in the
    /// underlying preparation (`None` once the capture leaves
    /// the prepared/active states). FULL only, like its callers.
    #[cfg(all(test, not(feature = "stub-object-attributes")))]
    pub(crate) fn loaded_program_count_for_test(&self) -> Option<usize> {
        match &self.state {
            CaptureState::Prepared(prepared) => Some(prepared.loaded_program_count_for_test()),
            CaptureState::Active(active) => Some(active.state().loaded_program_count_for_test()),
            CaptureState::Failed { .. } | CaptureState::Moving => None,
        }
    }

    /// Test-only: the INFO lane's degradation cause recorded on
    /// this capture's book, if the requested lane failed to start.
    /// FULL only, like its callers.
    #[cfg(all(test, not(feature = "stub-object-attributes")))]
    pub(crate) fn info_lane_gap_for_test(&self) -> Option<&str> {
        self.book.info_lane_gap.as_deref()
    }

    /// Polls the pidfd and the leader thread, then reports custody.
    pub(crate) fn custody(&mut self) -> ScopeCustody {
        self.poll_custody();
        self.book.custody()
    }

    pub(super) fn pid_pin(&self) -> Option<&PidPin> {
        pid_pin_of(&self.state)
    }

    pub(super) fn poll_custody(&mut self) {
        poll_book(&mut self.book, pid_pin_of(&self.state));
    }
}

/// One custody poll of the book's PID scope through `pin` (none for the
/// machine, or once custody is lost). Every read polls first, whatever
/// the phase, so its custody and proof instant are its own.
pub(super) fn poll_book(book: &mut CaptureBook, pin: Option<&PidPin>) {
    // Revalidate the original pin while an exit fact can authorize a tail.
    // Once custody is uncertain, later polls cannot upgrade that loss.
    if book.incarnation().is_none() || (book.custody_lost.is_some() && book.original_exit.is_none())
    {
        return;
    }
    let now_ns = monotonic_ns();
    let poll = poll_custody(pin);
    let proof = book
        .incarnation()
        .filter(|_| {
            book.unproven.is_none()
                && book.lifecycle_lost.is_none()
                && book.changed_objects.is_empty()
        })
        .and_then(|scope| {
            pin.and_then(|pin| OriginalPidExit::from_poll(book.domain, scope, pin, &poll))
        });
    book.absorb_poll(poll, now_ns);
    book.original_exit = proof;
}

pub(super) fn pid_pin_of(state: &CaptureState) -> Option<&PidPin> {
    match state {
        CaptureState::Prepared(prepared) => prepared.pid_pin.as_ref(),
        CaptureState::Active(active) => active.state().pid_pin(),
        CaptureState::Failed { retiring, .. } => retiring.state().and_then(InventoryState::pid_pin),
        CaptureState::Moving => None,
    }
}

impl InventoryCapture {
    pub(crate) fn phase(&self) -> CapturePhase {
        match self.state {
            CaptureState::Prepared(_) => CapturePhase::Prepared,
            CaptureState::Active(_) => CapturePhase::Active,
            CaptureState::Failed { .. } | CaptureState::Moving => CapturePhase::Retiring,
        }
    }

    /// Why the capture failed, once it has.
    pub(crate) fn failure(&self) -> Option<&str> {
        match &self.state {
            CaptureState::Failed { error, .. } => Some(error),
            _ => None,
        }
    }

    /// Attaches the delta's new endpoints (activating the object first if
    /// this is the first extend). Bounded by `window`; the rest returns in
    /// the receipt's `deferred`.
    ///
    /// Contract: a delta may be submitted in any order relative to other
    /// deltas — a receipt's `deferred` backlog after a newer delta is
    /// fine — and resubmitting an endpoint already attached or failed is a
    /// no-op reported in `known`. An endpoint deferred by EMFILE stays
    /// published; its resubmission retries the attach only. The caller
    /// owns the backlog: an endpoint is never attempted unless submitted.
    pub(crate) fn extend(
        &mut self,
        delta: TargetDelta,
        source: &dyn CaptureTargets,
        window: ExtendWindow,
    ) -> ExtendReceipt {
        let mut receipt = ExtendReceipt::default();
        if let CaptureState::Prepared(_) = self.state {
            let CaptureState::Prepared(prepared) =
                std::mem::replace(&mut self.state, CaptureState::Moving)
            else {
                unreachable!()
            };
            match prepared.activate_roots(InventoryTargets::for_capture(self.book.budget)) {
                Ok(active) => {
                    // A ring that refused to open degraded the INFO
                    // lane at activation: the book downgrades under
                    // the same named cause from this extend on.
                    if self.book.info_lane_gap.is_none() {
                        self.book.info_lane_gap = active.state().info_gap().map(str::to_owned);
                    }
                    self.state = CaptureState::Active(Box::new(active));
                    receipt.activated_roots = true;
                    // Stamped after the roots are proven attached: an exec
                    // before this instant left no lifecycle record.
                    receipt.exec_coverage = Some(ExecCoverage {
                        domain: self.book.domain,
                        start_ns: monotonic_ns(),
                    });
                }
                Err(failure) => {
                    let error = format!("{:#}", failure.error);
                    // An activation that failed because the PID target
                    // exited is a custody loss, not a capture fault.
                    if let Some(pin) = failure.retiring.state().and_then(InventoryState::pid_pin)
                        && let Err(reason) = require_live_pid_custody(pin)
                    {
                        self.book
                            .mark_lost(format!("PID custody lost during activation: {reason:#}"));
                    }
                    self.book.stopping = true;
                    self.state = CaptureState::Failed {
                        error: error.clone(),
                        retiring: failure.retiring,
                    };
                    receipt.refused = Some(format!("Inventory capture activation failed: {error}"));
                }
            }
        }
        self.poll_custody();
        let book = &mut self.book;
        let active = match &mut self.state {
            CaptureState::Active(active) => active,
            CaptureState::Failed { error, .. } => {
                receipt
                    .refused
                    .get_or_insert_with(|| format!("Inventory capture failed: {error}"));
                defer(&mut receipt, &delta.endpoints);
                receipt
                    .deferred
                    .info_revoked
                    .extend(delta.info_revoked.iter().copied());
                receipt.custody = Some(book.custody());
                return receipt;
            }
            CaptureState::Prepared(_) | CaptureState::Moving => {
                unreachable!("activation leaves the capture active or failed")
            }
        };
        let lost = active.with_entry_io(|io, targets, links, pin| {
            let mut custody = || match pin {
                Some(pin) => require_live_pid_custody(pin).map_err(|error| format!("{error:#}")),
                None => Ok(()),
            };
            if let Some((_, reason)) = &book.custody_lost {
                receipt.refused = Some(format!("PID custody was lost: {reason}"));
                defer(&mut receipt, &delta.endpoints);
                receipt
                    .deferred
                    .info_revoked
                    .extend(delta.info_revoked.iter().copied());
                return true;
            }
            if let Err(reason) = custody() {
                let reason = format!("PID custody lost before extend: {reason}");
                book.mark_lost(reason.clone());
                receipt.refused = Some(reason);
                defer(&mut receipt, &delta.endpoints);
                receipt
                    .deferred
                    .info_revoked
                    .extend(delta.info_revoked.iter().copied());
                return true;
            }
            extend_entries_with(
                io,
                targets,
                links,
                book,
                delta,
                source,
                window,
                &mut custody,
                &mut monotonic_ns,
                &mut receipt,
            );
            book.custody_lost.is_some()
        });
        if let CaptureState::Active(active) = &self.state {
            let state = active.state();
            self.book.note_replaced(&receipt, |one, other| {
                state.same_file(PinnedObjectId(one.index()), PinnedObjectId(other.index()))
            });
        }
        if lost {
            self.fail_with(
                self.book
                    .custody_lost
                    .as_ref()
                    .map_or_else(|| "PID custody lost".into(), |(_, reason)| reason.clone()),
            );
        }
        receipt.custody = Some(self.book.custody());
        receipt
    }

    pub(super) fn fail_with(&mut self, error: String) {
        // Producers are being detached from here on: reads are unsettled.
        self.book.stopping = true;
        if let CaptureState::Active(_) = self.state {
            let CaptureState::Active(active) =
                std::mem::replace(&mut self.state, CaptureState::Moving)
            else {
                unreachable!()
            };
            self.state = CaptureState::Failed {
                error,
                retiring: Box::new(active.begin_stop()),
            };
        }
    }

    /// One bounded CALLER_USE quantum plus a health snapshot, a bounded
    /// pin recheck, and a custody poll.
    pub(crate) fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch {
        self.poll_custody();
        let (phase, state) = match &mut self.state {
            CaptureState::Prepared(_) | CaptureState::Moving => (CapturePhase::Prepared, None),
            CaptureState::Active(active) => (CapturePhase::Active, Some(active.state_mut())),
            CaptureState::Failed { retiring, .. } => (CapturePhase::Retiring, retiring.state_mut()),
        };
        read_witnesses_from(state, &mut self.book, phase, window)
    }

    /// Explicit pre-view identity acquisition; one exclusive native query can
    /// run at a time. Render/key callbacks never acquire these kernel facts.
    pub(crate) fn query_promotion_baselines(
        &mut self,
        capture: crate::inventory_promotion::CaptureId,
        presentation: Arc<crate::inventory_present::Presentation>,
        targets: &[crate::attach::selected_detailed::baseline::BaselineTarget],
        window: ReadWindow,
        reserve: impl FnOnce(
            usize,
        ) -> std::result::Result<
            crate::semantics_edge::resources::ResourceLease,
            crate::semantics_edge::resources::SemanticResourceRefusal,
        >,
    ) -> Result<crate::attach::selected_detailed::baseline::PromotionBaselineBatch> {
        let generation = self.next_image_query_generation()?;
        match &mut self.state {
            CaptureState::Prepared(prepared) => crate::attach::selected_detailed::baseline::query(
                &mut prepared.ebpf,
                self.book.domain,
                generation,
                capture,
                presentation,
                targets,
                window,
                reserve,
            ),
            CaptureState::Active(active) => active.state_mut().query_promotion_baselines(
                self.book.domain,
                generation,
                capture,
                presentation,
                targets,
                window,
                reserve,
            ),
            CaptureState::Failed { .. } | CaptureState::Moving => {
                bail!("Inventory native owner is unavailable for a baseline")
            }
        }
    }

    /// One genuine identity-only endpoint sample under the same exclusive
    /// native owner/generation as promotion baselines. No Presentation or
    /// permission-bearing receipt is involved. Metadata workers never receive
    /// a mutable query handle and must already name an admitted NativeExact
    /// row; the specifically approved inventory-owner guard is this
    /// operation's one admission-adjacent consumer.
    pub(crate) fn observe_caller_image(
        &mut self,
        original: &Arc<PidPin>,
        window: ReadWindow,
    ) -> Result<CallerImageObservation> {
        let generation = self.next_image_query_generation()?;
        match &mut self.state {
            CaptureState::Prepared(prepared) => {
                crate::attach::selected_detailed::baseline::observe_caller_image(
                    &mut prepared.ebpf,
                    self.book.domain,
                    generation,
                    original,
                    window,
                )
            }
            CaptureState::Active(active) => active.state_mut().observe_caller_image(
                self.book.domain,
                generation,
                original,
                window,
            ),
            CaptureState::Failed { .. } | CaptureState::Moving => {
                bail!("Inventory native owner is unavailable for caller image observation")
            }
        }
    }

    pub(super) fn next_image_query_generation(&mut self) -> Result<u64> {
        ensure!(!self.book.stopping, "Inventory is stopping");
        self.book.promotion_baseline_generation = self
            .book
            .promotion_baseline_generation
            .checked_add(1)
            .context("Inventory image query generation exhausted")?;
        Ok(self.book.promotion_baseline_generation)
    }

    /// The pidfd-keyed TASK_COOKIE answer for `pin` in this domain.
    pub(crate) fn query_cookie(&self, pin: &PidPin) -> CookieQuery {
        let ebpf = match &self.state {
            CaptureState::Prepared(prepared) => Some(&prepared.ebpf),
            CaptureState::Active(active) => Some(active.state().ebpf()),
            CaptureState::Failed { retiring, .. } => retiring.state().map(InventoryState::ebpf),
            CaptureState::Moving => None,
        };
        query_cookie_in(ebpf, self.book.domain, pin)
    }

    /// Up to `max` lifecycle records (exec/exit) before `deadline`.
    pub(crate) fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        match &mut self.state {
            CaptureState::Active(active) => {
                let state = active.state_mut();
                service_with(&mut self.book, window, |max, deadline, dispatch| {
                    let mut high_water = state.discovery_fill_bytes();
                    let result = service_inventory_discovery_with(
                        max,
                        deadline,
                        || {
                            high_water = high_water.max(state.discovery_fill_bytes());
                            state.dequeue_discovery()
                        },
                        dispatch,
                    );
                    (result, state.discovery_head_pending(), high_water)
                })
            }
            CaptureState::Failed { retiring, .. } => {
                service_with(&mut self.book, window, |max, deadline, dispatch| {
                    let (result, high_water) = retiring.service_discovery(max, deadline, dispatch);
                    (result, retiring.discovery_head_pending(), high_water)
                })
            }
            CaptureState::Prepared(_) | CaptureState::Moving => {
                DiscoveryBatch::empty(self.book.domain)
            }
        }
    }

    /// Keymeta Task 7 (spec §17.4): up to `window` INFO records.
    /// Raw 176-byte frames (decoded at staging) plus the
    /// produced-vs-consumed cross-check snapshot. A malformed frame
    /// ends its quantum with exact evidence; the derived cross-check
    /// loss never marks lifecycle loss (provider facts are advisory,
    /// never custody) — only a full ring's reserve failures ride the
    /// shared ring-loss counter beside `DISCOVERY` losses.
    pub(crate) fn service_info(&mut self, window: ReadWindow) -> InfoBatch {
        match &mut self.state {
            CaptureState::Active(active) => {
                service_info_quantum(&mut self.book, window, active.state_mut())
            }
            CaptureState::Failed { retiring, .. } => {
                service_info_quantum(&mut self.book, window, retiring.as_mut())
            }
            CaptureState::Prepared(_) | CaptureState::Moving => InfoBatch::empty(self.book.domain),
        }
    }

    /// Starts owned retirement. Reads stay available and are unsettled.
    /// Both traversals restart (baselines kept): the terminal witness
    /// and refresh are then generations begun after this boundary,
    /// never the tail of a pre-stop sweep with stale prefix rows.
    pub(crate) fn begin_stop(self) -> RetiringCapture {
        let Self { state, mut book } = self;
        book.stopping = true;
        book.cursor.restart_terminal_traversals();
        let (inner, failure) = match state {
            // Never activated: no producer ever existed. The PID pin stays
            // held so a read after stop still polls custody.
            CaptureState::Prepared(prepared) => {
                (RetiringInner::Unactivated(prepared.pid_pin), None)
            }
            CaptureState::Moving => (RetiringInner::Unactivated(None), None),
            CaptureState::Active(active) => {
                (RetiringInner::Retiring(Box::new(active.begin_stop())), None)
            }
            CaptureState::Failed { error, retiring } => {
                (RetiringInner::Retiring(retiring), Some(error))
            }
        };
        retiring_capture(inner, book, failure)
    }
}
