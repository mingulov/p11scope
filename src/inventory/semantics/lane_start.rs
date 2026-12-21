//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs

use super::*;

impl AttestedSemanticLane {
    pub(crate) fn with_pending_h3_continuation<R>(
        &self,
        inspect: impl FnOnce(PendingH3Continuation<'_>) -> R,
    ) -> Option<R> {
        #[cfg(test)]
        if let Some(io) = &self.test_io {
            let mut inspect = Some(inspect);
            let mut result = None;
            io.inspect_pending_h3(&mut |capture, stash, producers| {
                let inspect = inspect.take().expect("one actual H0 owner");
                result = Some(inspect(PendingH3Continuation {
                    capture,
                    stash,
                    producers,
                }));
            });
            return result;
        }
        let live = self.live.as_ref()?;
        if live.finished {
            return None;
        }
        let producers = live.session.drain_producers()?;
        Some(inspect(PendingH3Continuation {
            capture: &live.capture,
            stash: &live.stashed_refresh,
            producers: &producers,
        }))
    }
    pub(crate) fn start(
        subset: AttestedSubset,
        _scope: &Scope,
        _backend: BackendSelection,
    ) -> Result<Self, SemanticRefusal> {
        // The shell: no Detailed Session, maps, links or cursor. Live
        // startup is `start_live`; the shell refuses H0-driving work.
        if subset.plan().slots.is_empty() {
            return Err(SemanticRefusal::Unattested);
        }
        let domain = NativeDomainId::try_mint().map_err(|_| SemanticRefusal::Unavailable)?;
        Ok(Self {
            subset,
            domain,
            live: None,
            startup_failed: false,
            collected_finish_requested: false,
            joint_finish_failure: None,
            stop_state: StopState::Running,
            finish_window_loss: false,
            final_drain: false,
            exit_retained: false,
            wound_down_complete: false,
            coverage_named: false,
            coverage_cell: None,
            staged_at: None,
            disclosed_calls_shed: 0,
            events_ring_loss_seen: 0,
            events_ring_loss: 0,
            events_loss_unknown: false,
            events_loss_unknown_reported: false,
            length_stash_seen: (0, 0),
            length_stash_loss: (0, 0),
            pending_stash_insert_delta: None,
            length_loss_unknown: false,
            length_loss_unknown_reported: false,
            last_collection_saturated: false,
            oversized_drop_shed: BTreeMap::new(),
            #[cfg(test)]
            test_io: None,
            #[cfg(test)]
            test_gated: false,
            #[cfg(test)]
            inject_pre_machine: false,
            #[cfg(test)]
            drop_spy: None,
            #[cfg(test)]
            test_finished: false,
            #[cfg(test)]
            test_joint_frame: false,
            #[cfg(test)]
            test_joint_machine: false,
            #[cfg(test)]
            test_joint_linked: false,
            #[cfg(test)]
            scripted_pump_drained: None,
            #[cfg(test)]
            scripted_pump_fault: false,
            #[cfg(test)]
            pump_work_seen: Vec::new(),
            #[cfg(test)]
            service_budget_seen: Vec::new(),
            #[cfg(test)]
            hook_order: Vec::new(),
            #[cfg(test)]
            scripted_service_spend: None,
            #[cfg(test)]
            scripted_service_outcome: None,
            #[cfg(test)]
            scripted_joint_init: None,
            #[cfg(test)]
            joint_init_calls: 0,
            #[cfg(test)]
            scripted_joint_begin: None,
            #[cfg(test)]
            scripted_joint_rearm: None,
            #[cfg(test)]
            scripted_latched_phase: None,
            #[cfg(test)]
            scripted_running_rearms: None,
            #[cfg(test)]
            scripted_rearm_refusal: None,
            #[cfg(test)]
            scripted_decoder_malformed: None,
            #[cfg(test)]
            joint_commit_begin_calls: 0,
            #[cfg(test)]
            joint_service_calls: 0,
            #[cfg(test)]
            scripted_commit_poll: None,
            #[cfg(test)]
            scripted_commit_poll_queue: std::collections::VecDeque::new(),
            #[cfg(test)]
            scripted_finish_begin: None,
            #[cfg(test)]
            scripted_finish_poll: None,
            #[cfg(test)]
            scripted_finish_poll_queue: std::collections::VecDeque::new(),
            #[cfg(test)]
            finish_poll_calls: 0,
            #[cfg(test)]
            scripted_stop_counts: None,
            #[cfg(test)]
            scripted_retry_unarmed: 0,
            #[cfg(test)]
            test_admission_refusals: AdmissionRefusalLedger::default(),
            #[cfg(test)]
            test_scan_refusals: 0,
            #[cfg(test)]
            test_refusal_counts: [0; 12],
            wound_down_error: None,
            #[cfg(test)]
            recorded_gaps: Vec::new(),
            #[cfg(test)]
            scripted_barrier: None,
            #[cfg(test)]
            fail_next_cut: false,
            #[cfg(test)]
            last_conversion_barrier: None,
            #[cfg(test)]
            reseed_rearm_calls: Vec::new(),
        })
    }

    /// First-drain stamp of a retained image, for registration
    /// backdating: the calls were observed then, even though the binding
    /// proof only completed later. `None` for images that were never
    /// retained (including every pre-attach image, which sheds at once).
    pub(crate) fn retained_registration_ns(&self, image: ImageIdentity) -> Option<u64> {
        #[cfg(test)]
        if let Some(io) = &self.test_io {
            return io.retained_registration_ns(image);
        }
        self.live
            .as_ref()
            .and_then(|live| live.capture.retained_registration_ns(image))
    }

    /// Live startup over two subset mints from the same retained accepted
    /// sources: `attach_subset` seals the Session attachment (it is
    /// consumed by the seal), `convert_subset` stays the lane's
    /// conversion envelope. A second mint fails only when the retained
    /// inputs moved under the startup, which refuses honestly. The
    /// minted shell domain is replaced with the Session's native domain.
    /// A journal request starts the linked session; `None` stays ordinary.
    pub(crate) fn start_live(
        attach_subset: AttestedSubset,
        convert_subset: AttestedSubset,
        scope: &Scope,
        backend: BackendSelection,
        journal: Option<&crate::attach::journal::JournalSpec>,
    ) -> Result<Self, SemanticRefusal> {
        if convert_subset.plan().slots.is_empty() {
            return Err(SemanticRefusal::Unattested);
        }
        let (session, attached) = Session::start_attested(attach_subset, scope, backend, journal)
            .map_err(|error| {
            let refusal = error.refusal();
            // The typed refusal names the site; the operator also needs
            // the stage's own cause (a factory or decode error carries
            // detail the typed code cannot), once per refused start.
            emit_start_refused_line(start_refused_line(journal.is_some(), &refusal, &error));
            refusal
        })?;
        Self::from_live_owner(session, attached, convert_subset).map_err(|(_, reason)| reason)
    }

    /// Share the real H0 construction with selected startup. A rejected owner
    /// returns its Session so selected preparation can retain and join cleanup.
    /// This private helper cannot extract a usable provisional lane for callers.
    #[allow(clippy::result_large_err)] // Cold startup path: a rejected owner returns its Session for retained joined cleanup.
    pub(super) fn from_live_owner(
        session: Session,
        attached: AttachedSemanticSet,
        convert_subset: AttestedSubset,
    ) -> Result<Self, (Session, SemanticRefusal)> {
        if convert_subset.plan().slots.is_empty() {
            return Err((session, SemanticRefusal::Unattested));
        }
        if session.validate_semantic_set(&attached).is_err() {
            return Err((
                session,
                SemanticRefusal::Attachment(AttachmentSite::LiveRevalidate),
            ));
        }
        let Some(domain) = session.native_domain() else {
            return Err((session, SemanticRefusal::Unavailable));
        };
        let capture = match SemanticCapture::new(&session, TickLimits::default()) {
            Ok(capture) => capture,
            Err(_) => return Err((session, SemanticRefusal::Unavailable)),
        };
        Ok(Self {
            subset: convert_subset,
            domain,
            live: Some(Box::new(LiveLane {
                session,
                capture,
                attached,
                gated: false,
                finished: false,
                ticks: 0,
                scan_refusals: 0,
                collected_calls: 0,
                refusal_counts: [0; 12],
                admission_refusals: AdmissionRefusalLedger::default(),
                continuity_cuts: 0,
                unrouted_returns: 0,
                drained_batches: 0,
                semantic_loss: false,
                oversized_birth_shed: 0,
                stashed_refresh: RefreshReceiptStash::new(),
                joint_machine: None,
            })),
            startup_failed: false,
            collected_finish_requested: false,
            joint_finish_failure: None,
            stop_state: StopState::Running,
            finish_window_loss: false,
            final_drain: false,
            exit_retained: false,
            wound_down_complete: false,
            coverage_named: false,
            coverage_cell: None,
            staged_at: None,
            disclosed_calls_shed: 0,
            events_ring_loss_seen: 0,
            events_ring_loss: 0,
            events_loss_unknown: false,
            events_loss_unknown_reported: false,
            length_stash_seen: (0, 0),
            length_stash_loss: (0, 0),
            pending_stash_insert_delta: None,
            length_loss_unknown: false,
            length_loss_unknown_reported: false,
            last_collection_saturated: false,
            oversized_drop_shed: BTreeMap::new(),
            #[cfg(test)]
            test_io: None,
            #[cfg(test)]
            test_gated: false,
            #[cfg(test)]
            inject_pre_machine: false,
            #[cfg(test)]
            drop_spy: None,
            #[cfg(test)]
            test_finished: false,
            #[cfg(test)]
            test_joint_frame: false,
            #[cfg(test)]
            test_joint_machine: false,
            #[cfg(test)]
            test_joint_linked: false,
            #[cfg(test)]
            scripted_pump_drained: None,
            #[cfg(test)]
            scripted_pump_fault: false,
            #[cfg(test)]
            pump_work_seen: Vec::new(),
            #[cfg(test)]
            service_budget_seen: Vec::new(),
            #[cfg(test)]
            hook_order: Vec::new(),
            #[cfg(test)]
            scripted_service_spend: None,
            #[cfg(test)]
            scripted_service_outcome: None,
            #[cfg(test)]
            scripted_joint_init: None,
            #[cfg(test)]
            joint_init_calls: 0,
            #[cfg(test)]
            scripted_joint_begin: None,
            #[cfg(test)]
            scripted_joint_rearm: None,
            #[cfg(test)]
            scripted_latched_phase: None,
            #[cfg(test)]
            scripted_running_rearms: None,
            #[cfg(test)]
            scripted_rearm_refusal: None,
            #[cfg(test)]
            scripted_decoder_malformed: None,
            #[cfg(test)]
            joint_commit_begin_calls: 0,
            #[cfg(test)]
            joint_service_calls: 0,
            #[cfg(test)]
            scripted_commit_poll: None,
            #[cfg(test)]
            scripted_commit_poll_queue: std::collections::VecDeque::new(),
            #[cfg(test)]
            scripted_finish_begin: None,
            #[cfg(test)]
            scripted_finish_poll: None,
            #[cfg(test)]
            scripted_finish_poll_queue: std::collections::VecDeque::new(),
            #[cfg(test)]
            finish_poll_calls: 0,
            #[cfg(test)]
            scripted_stop_counts: None,
            #[cfg(test)]
            scripted_retry_unarmed: 0,
            #[cfg(test)]
            test_admission_refusals: AdmissionRefusalLedger::default(),
            #[cfg(test)]
            test_scan_refusals: 0,
            #[cfg(test)]
            test_refusal_counts: [0; 12],
            wound_down_error: None,
            #[cfg(test)]
            recorded_gaps: Vec::new(),
            #[cfg(test)]
            scripted_barrier: None,
            #[cfg(test)]
            fail_next_cut: false,
            #[cfg(test)]
            last_conversion_barrier: None,
            #[cfg(test)]
            reseed_rearm_calls: Vec::new(),
        })
    }

    /// Whether live startup was attempted and refused. The shell stays
    /// for summary; it drives no H0 work.
    pub(crate) fn mark_startup_failed(&mut self) {
        self.live = None;
        self.startup_failed = true;
    }

    /// Whether this lane is a startup-failed shell (see
    /// [`Self::mark_startup_failed`]).
    pub(crate) fn startup_failed(&self) -> bool {
        self.startup_failed
    }

    pub(crate) fn subset(&self) -> &AttestedSubset {
        &self.subset
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    /// Stamp the lane's latest batch staged: the driver calls this
    /// when it stages a tick batch for commit.
    pub(crate) fn note_semantic_staged(&mut self) {
        self.staged_at = Some(Instant::now());
    }

    /// Clear the staged stamp: the driver calls this when a commit
    /// publishes the staged quantum.
    pub(crate) fn note_semantic_published(&mut self) {
        self.staged_at = None;
        #[cfg(test)]
        if let Some(io) = self.test_io.as_mut() {
            io.semantic_published();
        }
    }

    /// How long the staged quantum has awaited publication, if one is
    /// staged: the driver commits stale staged evidence on tick.
    pub(crate) fn staged_semantic_age(&self) -> Option<Duration> {
        self.staged_at.map(|at| at.elapsed())
    }

    /// Backdate the staged stamp (tests age a staged batch without
    /// sleeping through the staleness deadline).
    #[cfg(test)]
    pub(crate) fn age_staged_for_test(&mut self, at: Instant) {
        self.staged_at = Some(at);
    }

    /// Install tests-only substituted H0 I/O (see [`LaneTestIo`]):
    /// the lane then drives the real H0 decisions through it, so tests
    /// exercise the production finalize path without a live Session.
    /// Production never installs it.
    #[cfg(test)]
    pub(crate) fn install_test_io(&mut self, io: Box<dyn LaneTestIo>) {
        self.test_io = Some(io);
    }
}
