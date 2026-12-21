//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs

use super::*;

impl AttestedSemanticLane {
    pub(crate) fn mark_collected_finish_requested(&mut self) {
        self.collected_finish_requested = true;
    }

    /// The authorization is constructor-private to the actual coordinator
    /// completion, not derived from a Copy batch revision or a Stop callback.
    pub(crate) fn complete_collected_finish(
        &mut self,
        completed: &crate::discovery::engine::inventory_coordinator::semantics::CompletedJointFinish,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<(), SemanticRefusal> {
        if !self.collected_finish_requested || self.is_finished() {
            return Err(SemanticRefusal::Unavailable);
        }
        #[cfg(test)]
        if let Some(io) = self.test_io.as_ref() {
            let mut matches = false;
            io.inspect_pending_h3(&mut |capture, _, producers| {
                matches = completed.matches_capture(capture, producers);
            });
            if !matches {
                return Err(SemanticRefusal::Unavailable);
            }
            self.test_finished = true;
            self.certify_joint_stop();
            return Ok(());
        }
        let live = self
            .live
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        live.session
            .collected_finish_discovery_domain(q)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        let producers = live
            .session
            .drain_producers()
            .ok_or(SemanticRefusal::Unavailable)?;
        if !completed.matches_capture(&live.capture, &producers) {
            return Err(SemanticRefusal::Unavailable);
        }
        live.finished = true;
        live.continuity_cuts = live.capture.continuity_cuts();
        self.certify_joint_stop();
        Ok(())
    }

    /// Record the joint finish's own drain proof: reaching here
    /// means Q was observed, discovery drained to Q, the retained
    /// original sealed and delivered at Q, and producers frozen
    /// (the checks above). Only completion certifies; a refusal
    /// anywhere above leaves the drain unproven. Quiescence remains proven
    /// after a declared finish-window loss, but its drain is not lossless.
    pub(super) fn certify_joint_stop(&mut self) {
        self.stop_state = StopState::Quiesced { at: Instant::now() };
        self.final_drain = !self.finish_window_loss;
    }

    /// Begin native closes only after the driver's H0 Finish publication.
    /// No wait, success receipt or owner release occurs at this boundary.
    pub(crate) fn begin_owned_terminal_cleanup(&mut self) -> anyhow::Result<()> {
        if !self.is_live() {
            return Ok(());
        }
        anyhow::ensure!(self.is_finished(), "Detailed cleanup preceded H0 Finish");
        #[cfg(test)]
        if let Some(io) = self.test_io.as_mut() {
            return io.begin_terminal_cleanup();
        }
        self.live
            .as_mut()
            .unwrap()
            .session
            .begin_owned_producer_detach()
    }

    /// Consume the complete Detailed owner after Inventory's output/retirement
    /// boundary. Only a real joined successful receipt releases its maps,
    /// readers, H0 state, retained targets and residual Aya registry normally.
    /// Failure/second signal retains the whole owner for process exit, so an
    /// implicit Session/Ebpf destructor cannot introduce foreground blocking.
    pub(crate) fn finish_owned_terminal_cleanup(
        mut self,
        second_signal: &dyn Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> anyhow::Result<()> {
        #[cfg(test)]
        if let Some(mut io) = self.test_io.take() {
            let result = if self.test_finished {
                io.finish_terminal_cleanup(second_signal, out)
            } else {
                Err(anyhow::anyhow!("Detailed cleanup preceded H0 Finish"))
            };
            return release_terminal_owner(io, result);
        }
        let Some(mut live) = self.live.take() else {
            return Ok(());
        };
        let result = if live.finished {
            // A failed Finish publication withheld early start; after the
            // output boundary, negative cleanup can still retire ownership.
            live.session.begin_owned_producer_detach().and_then(|()| {
                live.session
                    .finish_owned_producer_detach_driven(second_signal, out)
            })
        } else {
            Err(anyhow::anyhow!("Detailed cleanup preceded H0 Finish"))
        };
        release_terminal_owner(live, result)
    }

    /// Release a promotion-installed lane into its wound-down Session
    /// for completion-polled retire (DR37 A→B). Consumes the lane like
    /// the terminal cleanup: drives the owned producer detach to its
    /// joined receipt under the caller's bound, then hands the live
    /// Session (detach joined, selection terminal, stop requested) to
    /// the completion minter, which proves genuine disposal on poll.
    /// Memory-only lane state (H0 capture, attachment, stash) drops
    /// here; only the Session needs joined disposal. A shell lane has
    /// no native session and yields `None` without a gap: nothing
    /// native ran, so nothing needs proving. Failure retains the whole
    /// owner for process exit through the existing forget path, like
    /// the terminal cleanup.
    pub(crate) fn into_wound_down_session(
        mut self,
        second_signal: &dyn Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> anyhow::Result<Option<Session>> {
        #[cfg(test)]
        if let Some(mut io) = self.test_io.take() {
            // Mirror the terminal cleanup's substituted verdict, then
            // yield no native session: substituted lanes never ran one.
            let result = if self.test_finished {
                io.finish_terminal_cleanup(second_signal, out)
            } else {
                Err(anyhow::anyhow!("Detailed cleanup preceded H0 Finish"))
            };
            release_terminal_owner(io, result)?;
            return Ok(None);
        }
        let Some(mut live) = self.live.take() else {
            return Ok(None);
        };
        let result = if live.finished {
            // A failed Finish publication withheld early start; the
            // wind-down still drives the owned detach before handing
            // the Session to the minter.
            live.session.begin_owned_producer_detach().and_then(|()| {
                live.session
                    .finish_owned_producer_detach_driven(second_signal, out)
            })
        } else {
            Err(anyhow::anyhow!("Detailed cleanup preceded H0 Finish"))
        };
        match result {
            Ok(()) => Ok(Some(live.session)),
            Err(error) => release_terminal_owner(live, Err(error)).map(|()| None),
        }
    }

    /// Take the last wound-down poll's detach error text, if it
    /// failed: the legacy cleanup gap carries it.
    pub(crate) fn take_wound_down_error_text(&mut self) -> Option<String> {
        self.wound_down_error.take()
    }

    /// Non-consuming wound-down poll for the Joint driver (§8.3):
    /// requires a finished, non-retained lane; begins owned terminal
    /// cleanup (idempotent); reaps the owned detach without joining.
    /// `Pending` keeps the worker and reports false; `Complete`
    /// closes retired graph files (256 per call) and reports true
    /// only once the chain drains. An Unproved detach or an
    /// exit-retained lane refuses; the first error stays owned.
    /// Pending polls print the stop estimate and progress through
    /// `out`, same text as the blocking drive.
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    pub(crate) fn poll_wound_down(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        out: &mut dyn std::io::Write,
    ) -> Result<bool, SemanticRefusal> {
        self.wound_down_error = None;
        if self.exit_retained {
            return Err(SemanticRefusal::Unavailable);
        }
        if !self.is_finished() {
            return Err(SemanticRefusal::Unavailable);
        }
        if let Err(error) = self.begin_owned_terminal_cleanup() {
            self.wound_down_error = Some(format!("{error:#}"));
            return Err(SemanticRefusal::Unavailable);
        }
        #[cfg(test)]
        if let Some(io) = self.test_io.as_mut() {
            let progress = match io.poll_terminal_detach(out) {
                Ok(progress) => progress,
                Err(error) => {
                    self.wound_down_error = Some(format!("{error:#}"));
                    return Err(SemanticRefusal::Unavailable);
                }
            };
            return match progress {
                ProducerDetachProgress::Pending => Ok(false),
                ProducerDetachProgress::Complete => {
                    let drained = coordinator.close_retired_graph_files(256);
                    if drained {
                        self.wound_down_complete = true;
                    }
                    Ok(drained)
                }
            };
        }
        let Some(live) = self.live.as_mut() else {
            // No native session: nothing to detach; still drain the
            // shared retired-file chain the Engine may hold.
            let drained = coordinator.close_retired_graph_files(256);
            if drained {
                self.wound_down_complete = true;
            }
            return Ok(drained);
        };
        match live.session.poll_owned_producer_detach(out) {
            Ok(ProducerDetachProgress::Pending) => Ok(false),
            Ok(ProducerDetachProgress::Complete) => {
                let drained = coordinator.close_retired_graph_files(256);
                if drained {
                    self.wound_down_complete = true;
                }
                Ok(drained)
            }
            Err(error) => {
                self.wound_down_error = Some(format!("{error:#}"));
                Err(SemanticRefusal::Unavailable)
            }
        }
    }

    /// Take the wound-down Session for completion-polled retire
    /// (§8.3): `Some` only after the owned detach joined, Finish
    /// published and no Joint frame retained. Memory-only lane state
    /// drops with the handoff, like the promotion wind-down. An
    /// unfinished or framed lane yields `None`; a finished frameless
    /// lane without a recorded wound-down refuses, enforcing the
    /// poll-before-take order in-API. An exit-retained lane refuses.
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    pub(crate) fn take_joined_session(&mut self) -> Result<Option<Session>, SemanticRefusal> {
        if self.exit_retained {
            return Err(SemanticRefusal::Unavailable);
        }
        if !self.is_finished() || self.has_joint_frame() {
            return Ok(None);
        }
        if !self.wound_down_complete {
            return Err(SemanticRefusal::Unavailable);
        }
        #[cfg(test)]
        if self.test_io.is_some() {
            // Substituted lanes never ran a native session, but the
            // handoff still happened: production takes the live
            // Session here, so finished, the retained frame and the
            // machine answer go with it. A later `is_finished`
            // reads false, exactly like a taken live lane. The
            // posed decoder total goes with it too: production
            // reads unknown after the handoff (no live drain), so
            // the tests must as well. The posed io goes with it as
            // well: production drops the live capture holding the
            // latch here, so a post-take cause read must not find
            // posed io the live lane no longer has.
            self.test_finished = false;
            self.test_joint_frame = false;
            self.test_joint_machine = false;
            self.scripted_decoder_malformed = None;
            self.test_io = None;
            return Ok(None);
        }
        let Some(live) = self.live.as_mut() else {
            return Ok(None);
        };
        // A Pending poll keeps the worker; only Complete hands over.
        match live
            .session
            .poll_owned_producer_detach(&mut std::io::sink())
        {
            Ok(ProducerDetachProgress::Complete) => {
                let live = self.live.take().expect("session observed above");
                Ok(Some(live.session))
            }
            Ok(ProducerDetachProgress::Pending) | Err(_) => Ok(None),
        }
    }

    /// Finite stop on the lane (I2, §8.4): admitted only on a latched
    /// Finish disposition. A refused graph also latches that
    /// disposition first (its finish progress reports failed), so no
    /// reachable refusal bypasses this gate. Builds the terminal
    /// batch through the H0 stop — unresolved routes expire into
    /// terminal negatives — justifies the abandon with `reason`,
    /// marks the lane finished and exit-retained, and drops nothing:
    /// later wound-down and take refuse forever and the Session never
    /// begins owned detach. A second call refuses: the first abandon
    /// already exit-retained the lane.
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    pub(crate) fn abandon_finish_for_exit(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        reason: &'static str,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.abandon_finish_with_subject(coordinator, "joint finish abandoned for exit", reason)
    }

    /// Abandon with an explicit gap subject: the exit hold keeps "for
    /// exit"; a mid-run lane-stop conversion names "for lane stop",
    /// so the gap never claims the run is leaving while it continues.
    /// The H0 stop, justification, retention and second-call refusal
    /// are the exit abandon's.
    pub(crate) fn abandon_finish_with_subject(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        subject: &str,
        reason: &'static str,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        if self.exit_retained {
            return Err(SemanticRefusal::Unavailable);
        }
        if !self.joint_finish_disposition_required() {
            return Err(SemanticRefusal::Unavailable);
        }
        let domain = self.domain;
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            let batch = test.finish(domain);
            self.finish_for_exit();
            coordinator.note_scope_gap(subject.into(), reason.into());
            return Ok(batch);
        }
        let batch = match self.live.as_mut() {
            Some(live) => {
                let live = &mut **live;
                let mut io = LiveStopIo {
                    session: &mut live.session,
                    capture: &mut live.capture,
                    pins: Vec::new(),
                    domain,
                    stash: None,
                    collected: &mut live.collected_calls,
                };
                io.finish_h0()
            }
            None => {
                SemanticBatch::from_tick_report(domain, TickReport::default(), Vec::new(), now_ns())
                    .map_err(|_| SemanticRefusal::Unavailable)?
            }
        };
        self.finish_for_exit();
        coordinator.note_scope_gap(subject.into(), reason.into());
        Ok(batch)
    }

    /// Finish an unlatched held lane whose collected finish was
    /// requested: the settle bound (or a second stop) can hold a
    /// finish that never latched a disposition and never completed,
    /// and the latched abandon above refuses it. The request
    /// disabled the H0 stop, so nothing else can finish the lane;
    /// leaving it unfinished stalls the served summary at
    /// partial/not_requested/null. Run the H0 stop, mark the lane
    /// finished and exit-retained, and name the unmatched
    /// remainder. Admitted only for a requested, unfinished,
    /// non-retained lane: unrequested holds (mid-run conversions,
    /// scripted in-flight finishes) keep their pinned no-abandon
    /// shape, the latched abandon stays the only disposition path,
    /// and an already-finished lane is untouched. Returns the
    /// terminal batch for the hold to stage and commit.
    pub(crate) fn finish_unfinished_held_lane(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        cause: &str,
    ) -> Option<SemanticBatch> {
        if self.exit_retained || self.is_finished() {
            return None;
        }
        if !self.collected_finish_requested {
            return None;
        }
        let domain = self.domain;
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            let batch = test.finish(domain);
            self.finish_for_exit();
            coordinator.note_scope_gap(
                "joint finish abandoned for exit".to_string(),
                format!("{cause}; finish incomplete, remainder unstaged"),
            );
            return Some(batch);
        }
        let batch = match self.live.as_mut() {
            Some(live) => {
                let live = &mut **live;
                let mut io = LiveStopIo {
                    session: &mut live.session,
                    capture: &mut live.capture,
                    pins: Vec::new(),
                    domain,
                    stash: None,
                    collected: &mut live.collected_calls,
                };
                io.finish_h0()
            }
            // A shell lane has no H0 to stop; still finish it so
            // the served summary never stalls unfinished.
            None => {
                SemanticBatch::from_tick_report(domain, TickReport::default(), Vec::new(), now_ns())
                    .ok()?
            }
        };
        self.finish_for_exit();
        coordinator.note_scope_gap(
            "joint finish abandoned for exit".to_string(),
            format!("{cause}; finish incomplete, remainder unstaged"),
        );
        Some(batch)
    }

    /// Mark the lane finished and exit-retained: nothing else moves.
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    pub(super) fn finish_for_exit(&mut self) {
        if let Some(live) = self.live.as_mut() {
            live.finished = true;
        }
        #[cfg(test)]
        {
            self.test_finished = true;
        }
        self.exit_retained = true;
    }
}
