//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs

use super::*;

impl AttestedSemanticLane {
    /// Gate the Detailed producer immediately on stop request. New
    /// regular ticks refuse from here; only the terminal sequence runs
    /// bounded audited H0 work. One producer's stop never certifies the
    /// other: Inventory's own terminal path is independent.
    pub(crate) fn request_semantic_stop(&mut self) {
        #[cfg(test)]
        if self.test_io.is_some() {
            self.test_gated = true;
            return;
        }
        let Some(live) = self.live.as_mut() else {
            return;
        };
        live.session.stop_gate().request_stop();
        live.gated = true;
        self.stop_state = StopState::StopRequested;
    }

    /// Tests-only composed terminal sequence over the live lane: drain
    /// first (every drained batch reaches `on_batch`), then stop H0 once
    /// and deliver its Finish batch to `on_batch` last. Production
    /// commits between the split phases instead. A shell lane (failed
    /// startup) finishes nothing and reports no drain: positive history
    /// elsewhere is untouched.
    #[cfg(test)]
    pub(crate) fn run_semantic_stop(
        &mut self,
        pins: &[Arc<PidPin>],
        now: impl FnMut() -> Instant,
        mut on_batch: impl FnMut(SemanticBatch),
    ) -> SemanticStopSummary {
        let mut summary = self.run_semantic_drain(pins, now, &mut on_batch);
        if let Some(finish) = self.finish_semantic_stop() {
            on_batch(finish);
            if let Some(live) = self.live.as_ref() {
                summary.continuity_cuts = live.continuity_cuts;
            }
        }
        summary
    }

    /// The terminal drain phases over the live lane: gate (if not
    /// already), wait up to [`STOP_QUIESCE_BUDGET`] with bounded audited
    /// H0 work and drain owned cursors to Q. H0 keeps running: the caller
    /// commits every drained batch before finishing H0, so no eligible
    /// drained call sits behind Stopped. A shell lane (failed startup)
    /// drains nothing and reports no drain.
    ///
    /// Tests-only (used by the composed test stop): production drains
    /// through [`run_semantic_drain_committing`](Self::run_semantic_drain_committing).
    #[cfg(test)]
    pub(crate) fn run_semantic_drain(
        &mut self,
        pins: &[Arc<PidPin>],
        now: impl FnMut() -> Instant,
        on_batch: impl FnMut(SemanticBatch),
    ) -> SemanticStopSummary {
        let Some(live) = self.live.as_mut() else {
            return SemanticStopSummary {
                quiesced: false,
                waited: Duration::ZERO,
                q: None,
                drain_batches: 0,
                quiesce_refusals: 0,
                post_q_events: false,
                post_q_discovery: false,
                unrouted_returns: 0,
                continuity_cuts: 0,
                semantic_loss: false,
                final_drain: false,
            };
        };
        live.session.stop_gate().request_stop();
        live.gated = true;
        let domain = self.domain;
        let live = &mut **live;
        let mut io = LiveStopIo {
            session: &mut live.session,
            capture: &mut live.capture,
            pins: pins.to_vec(),
            domain,
            stash: Some(LiveStashDrain {
                stash: &mut live.stashed_refresh,
                shed: &mut live.scan_refusals,
            }),
            collected: &mut live.collected_calls,
        };
        let summary = run_semantic_drain(
            &mut io,
            STOP_QUIESCE_BUDGET,
            TERMINAL_DRAIN_QUANTA,
            TERMINAL_DRAIN_QUANTUM,
            now,
            on_batch,
        );
        live.unrouted_returns = live
            .unrouted_returns
            .saturating_add(summary.unrouted_returns);
        live.drained_batches = live
            .drained_batches
            .saturating_add(summary.drain_batches as u64);
        live.semantic_loss = summary.semantic_loss;
        live.continuity_cuts = summary.continuity_cuts;
        self.stop_state = if summary.quiesced {
            StopState::Quiesced { at: Instant::now() }
        } else {
            StopState::QuiescenceUnproven {
                waited: summary.waited,
            }
        };
        self.final_drain = summary.final_drain;
        if summary.post_q_events {
            eprintln!(
                "p11scope: terminal semantic EVENTS drain: post-quiescence record past the Q \
                 positions (ungated writer)"
            );
        }
        if summary.post_q_discovery {
            eprintln!(
                "p11scope: terminal semantic DISCOVERY drain: post-quiescence record past the Q \
                 positions (ungated writer)"
            );
        }
        summary
    }

    /// The production terminal drain over the live lane: the shared
    /// [`run_committing_drain`] phases, so every serviced batch commits
    /// immediately — through the running lane, before the next
    /// quantum — instead of buffering through the wait. A shell lane
    /// (failed startup) drains nothing and reports no drain. In tests
    /// with substituted H0 I/O, the same phases run through it.
    pub(crate) fn run_semantic_drain_committing(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        pins: &[Arc<PidPin>],
        now: impl FnMut() -> Instant,
    ) -> SemanticStopSummary {
        #[cfg(test)]
        if self.test_io.is_some() {
            let mut backend = TestCommittingDrain {
                lane: &mut *self,
                coordinator,
            };
            return run_committing_drain(
                &mut backend,
                STOP_QUIESCE_BUDGET,
                TERMINAL_DRAIN_QUANTA,
                TERMINAL_DRAIN_QUANTUM,
                now,
            );
        }
        if self.live.is_none() {
            return SemanticStopSummary {
                quiesced: false,
                waited: Duration::ZERO,
                q: None,
                drain_batches: 0,
                quiesce_refusals: 0,
                post_q_events: false,
                post_q_discovery: false,
                unrouted_returns: 0,
                continuity_cuts: 0,
                semantic_loss: false,
                final_drain: false,
            };
        }
        let mut backend = LiveCommittingDrain {
            lane: &mut *self,
            coordinator,
            pins,
        };
        let mut summary = run_committing_drain(
            &mut backend,
            STOP_QUIESCE_BUDGET,
            TERMINAL_DRAIN_QUANTA,
            TERMINAL_DRAIN_QUANTUM,
            now,
        );
        let drained = if let Some(live) = self.live.as_mut() {
            live.unrouted_returns = live
                .unrouted_returns
                .saturating_add(summary.unrouted_returns);
            live.drained_batches = live
                .drained_batches
                .saturating_add(summary.drain_batches as u64);
            live.semantic_loss = summary.semantic_loss;
            // Commits during the drain advance cuts through the lane,
            // so the end value reads the capture fresh.
            live.continuity_cuts = live.capture.continuity_cuts();
            summary.continuity_cuts = live.continuity_cuts;
            true
        } else {
            false
        };
        if drained {
            self.stop_state = if summary.quiesced {
                StopState::Quiesced { at: Instant::now() }
            } else {
                StopState::QuiescenceUnproven {
                    waited: summary.waited,
                }
            };
            self.final_drain = summary.final_drain;
        }
        summary
    }

    /// Service one terminal quantum and commit its batch immediately
    /// through the running lane. `Ok(true)` is a committed batch,
    /// `Ok(false)` a quiet tick, `Err` a quiesce refusal (the wait
    /// continues). In tests with substituted H0 I/O, the same
    /// service-plus-commit runs through it, past the stop gate like
    /// the live drain. At its close (success or refusal) the
    /// latched cause, if any, is synced into the shell stop cell.
    pub(crate) fn service_terminal_quantum_committing(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        pins: &[Arc<PidPin>],
    ) -> Result<bool, SemanticRefusal> {
        let outcome = self.service_terminal_quantum_committing_driving(coordinator, pins);
        self.sync_coverage_cell();
        outcome
    }

    /// Terminal-quantum body: drives H0; the wrapper syncs the
    /// shell stop cell at its close.
    pub(super) fn service_terminal_quantum_committing_driving(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        pins: &[Arc<PidPin>],
    ) -> Result<bool, SemanticRefusal> {
        #[cfg(test)]
        if self.test_io.is_some() {
            let domain = self.domain;
            let batch = self
                .test_io
                .as_mut()
                .expect("substituted H0 I/O checked above")
                .tick(domain)?;
            if batch.is_empty() {
                return Ok(false);
            }
            Self::commit_drained_batch(coordinator, self, batch);
            return Ok(true);
        }
        let domain = self.domain;
        let batch = {
            let Some(live) = self.live.as_mut() else {
                return Err(SemanticRefusal::Unavailable);
            };
            terminal_io_for(live, domain, pins).service_quantum()?
        };
        match batch {
            Some(batch) => {
                Self::commit_drained_batch(coordinator, self, batch);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Commit one drained batch beside the lane's stop: stage, then
    /// finalize through the running lane's validation authority. A
    /// terminal failure records a gap instead of losing Inventory's
    /// stop.
    pub(crate) fn commit_drained_batch(
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        lane: &mut AttestedSemanticLane,
        batch: SemanticBatch,
    ) {
        coordinator.stage_semantic_batch(batch);
        if let Err(error) = coordinator.commit_batch_with_semantics(false, Some(lane)) {
            coordinator.note_scope_gap(
                "semantic terminal commit failed".into(),
                format!("{error:#}"),
            );
        }
    }

    /// Stop H0 once and return its terminal Finish batch, after every
    /// drained batch was consumed and published. Unresolved joins expire;
    /// the terminal negatives plus semantic Finish finalize separately,
    /// never ahead of drained calls. Sets the lane finished. A shell lane
    /// (failed startup) has nothing to finish: `None`. In tests with
    /// substituted H0 I/O, the same H0 stop runs through it.
    pub(crate) fn finish_semantic_stop(&mut self) -> Option<SemanticBatch> {
        if self.collected_finish_requested {
            return None; // Its real Stop report/publication belongs to the retained machine.
        }
        let domain = self.domain;
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            let batch = test.finish(domain);
            self.test_finished = true;
            return Some(batch);
        }
        let live = self.live.as_mut()?;
        let live = &mut **live;
        // Finish touches only the capture: the stop batch constructor
        // stays shared with the drain's stop io. The stash already
        // drained through the terminal quanta, never behind Stopped.
        let mut io = LiveStopIo {
            session: &mut live.session,
            capture: &mut live.capture,
            pins: Vec::new(),
            domain,
            stash: None,
            collected: &mut live.collected_calls,
        };
        let batch = io.finish_h0();
        live.finished = true;
        live.continuity_cuts = live.capture.continuity_cuts();
        Some(batch)
    }

    /// The sanitized lane summary: counts only, never instance
    /// API-entry totals. The summary grants no semantic permission.
    pub(crate) fn semantic_summary(&self) -> SemanticCaptureSummary {
        let admitted_endpoints: u64 = self
            .subset
            .required()
            .values()
            .map(|slots| slots.len() as u64)
            .sum();
        let stop_quiescence = match self.stop_state {
            StopState::Quiesced { .. } => SemanticStopQuiescence::Quiesced,
            StopState::QuiescenceUnproven { .. } => SemanticStopQuiescence::Unproven,
            StopState::Running | StopState::StopRequested => SemanticStopQuiescence::NotRequested,
        };
        let Some(live) = self.live.as_ref() else {
            return SemanticCaptureSummary {
                status: if self.startup_failed {
                    SemanticCaptureStatus::Unavailable
                } else {
                    SemanticCaptureStatus::Disabled
                },
                admitted_endpoints: 0,
                refused_endpoints: 0,
                continuity_cuts: 0,
                unrouted_returns: 0,
                events_lost: self.events_ring_loss,
                length_insert_failures: self.length_stash_loss_disclosed().0,
                length_stash_mismatches: self.length_stash_loss_disclosed().1,
                hook_misses: 0,
                continued_across_misses: 0,
                stop_quiescence,
                final_drain: self.is_finished().then_some(self.final_drain),
            };
        };
        SemanticCaptureSummary {
            status: live_capture_status(
                live.finished,
                live.scan_refusals,
                live.semantic_loss,
                self.events_ring_loss,
            ),
            admitted_endpoints,
            refused_endpoints: live.scan_refusals,
            continuity_cuts: live.continuity_cuts,
            unrouted_returns: live.unrouted_returns,
            events_lost: self.events_ring_loss,
            length_insert_failures: self.length_stash_loss_disclosed().0,
            length_stash_mismatches: self.length_stash_loss_disclosed().1,
            hook_misses: live.capture.hook_misses(),
            continued_across_misses: live.capture.router().counters().continued_across_miss_era,
            stop_quiescence,
            final_drain: live.finished.then_some(self.final_drain),
        }
    }
}
