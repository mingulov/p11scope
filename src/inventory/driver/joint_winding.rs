//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs

use super::*;

impl ClassicDriver<'_> {
    /// Reap a legacy winding lane once: Pending holds; a joined
    /// detach consumes through the synchronous boundary; a failed
    /// detach reports once and holds the owner for exit. True means
    /// the lane handed off and the shared tail may retire.
    pub(in crate::inventory) fn poll_legacy_winding(&mut self) -> bool {
        enum Outcome {
            Pending,
            Joined,
            Failed(String),
        }
        let outcome = {
            let retiring = self.retiring.as_mut().expect("a winding lane retires");
            let winding = retiring.winding.as_mut().expect("a winding lane retires");
            let Some(lane) = winding.seat.lane_mut() else {
                return false;
            };
            match lane.poll_wound_down(
                &mut *self.coordinator,
                &mut *crate::sink::bounded_stderr_writer(),
            ) {
                Ok(false) => Outcome::Pending,
                Ok(true) => Outcome::Joined,
                Err(error) => {
                    // The gap carries the detach error text; the
                    // mapped refusal code is only the fallback when
                    // no detach ran (exit-retained or unfinished).
                    let cause = lane
                        .take_wound_down_error_text()
                        .unwrap_or_else(|| format!("{error:#}"));
                    Outcome::Failed(cause)
                }
            }
        };
        match outcome {
            Outcome::Pending => false,
            Outcome::Joined => {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let mut lane = retiring
                    .winding
                    .as_mut()
                    .expect("winding")
                    .seat
                    .unseat()
                    .expect("winding lane");
                // The consume below destroys the lane: name whatever
                // latched before it, from the shell stop cell.
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                name_latched_coverage_cause(&mut lane, &mut warn);
                match lane.into_wound_down_session(&|| true, &mut std::io::sink()) {
                    Ok(session) => {
                        if let Some(session) = session {
                            let domain = retiring.domain;
                            if let Some(source) = self.completion_source.as_mut() {
                                source.note_wound_down(domain, session);
                            }
                        }
                        retiring.winding = None;
                        true
                    }
                    Err(error) => {
                        // The boundary already retained the failed
                        // owner for exit; the legacy downstream
                        // retires the namespace.
                        self.coordinator.note_scope_gap(
                            "selected lane native cleanup failed".to_string(),
                            format!("{error:#}"),
                        );
                        retiring.winding = None;
                        true
                    }
                }
            }
            Outcome::Failed(cause) => {
                self.coordinator
                    .note_scope_gap("selected lane native cleanup failed".to_string(), cause);
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let mut lane = retiring
                    .winding
                    .as_mut()
                    .expect("winding")
                    .seat
                    .unseat()
                    .expect("winding lane");
                // The exit hold below takes the lane out of reach:
                // name whatever latched before it, from the shell
                // stop cell.
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                name_latched_coverage_cause(&mut lane, &mut warn);
                ExitRetention::hold(lane);
                retiring.winding = None;
                true
            }
        }
    }

    /// Step A's Joint promotion finish once (§8.6): NotBegun drains
    /// the pending commit, Polling polls the finish, Published polls
    /// only the wound-down. A joined detach hands its session to the
    /// minter and retires through the seal-drained gate; only an Ok
    /// retire clears the promotion flag and releases B. True retires.
    pub(in crate::inventory) fn poll_joint_winding(&mut self) -> bool {
        #[cfg(test)]
        {
            self.joint_step_calls += 1;
        }
        // No NotBegun arm: the wind-down always begins or transfers
        // (§8.3), so a production winding is never NotBegun here; a
        // directly posed one stays through the begun step below. Item
        // 7's commit polls run on the retained final lane.
        let joined = self
            .retiring
            .as_ref()
            .expect("a winding lane retires")
            .winding
            .as_ref()
            .expect("a winding lane retires")
            .joined;
        if !joined {
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            let outcome = {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let winding = retiring.winding.as_mut().expect("a winding lane retires");
                Self::step_begun_joint_finish_with_warn(
                    &mut winding.seat,
                    &mut *self.coordinator,
                    &mut self.joint_first_error,
                    &mut warn,
                    Some(&mut winding.stop_disclosed),
                )
            };
            if !matches!(outcome, JointStepOutcome::WoundDown) {
                return false;
            }
            // Read the lifetime counts before the take hands the live
            // Session away: after it the lane reads zeros.
            let counts = {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let lane = retiring
                    .winding
                    .as_mut()
                    .expect("winding")
                    .seat
                    .lane_mut()
                    .expect("winding lane");
                SemanticStopCounts::read(lane, &mut *self.coordinator)
            };
            // Read the retained-decoder total with the stop counts,
            // before the take hands the live session away. Stored
            // only on a successful transfer, beside the stop
            // disclosure, so the tails keep proving the total after
            // the domain retires.
            let decoder = {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let lane = retiring
                    .winding
                    .as_ref()
                    .expect("winding")
                    .seat
                    .lane()
                    .expect("winding lane");
                lane.joint_decoder_malformed()
            };
            let session = {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let lane = retiring
                    .winding
                    .as_mut()
                    .expect("winding")
                    .seat
                    .lane_mut()
                    .expect("winding lane");
                match lane.take_joined_session() {
                    Ok(session) => session,
                    Err(_) => return false,
                }
            };
            // The take carried the session away exactly when the lane
            // no longer reads finished: production took its live
            // Session, substituted lanes cleared their seams. A
            // not-ready take (framed, or a re-polled pending detach)
            // keeps the lane finishable, so the next tick reaps
            // again; only a handoff arms the joined tail — and
            // discloses the lane's stop counts once, unless a stop
            // path already disclosed them.
            {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let winding = retiring.winding.as_mut().expect("winding");
                if winding.seat.lane().is_some_and(|lane| !lane.is_finished()) {
                    winding.joined = true;
                    self.coordinator.note_joint_decoder_malformed(decoder);
                    // The join reads the shared once-gate but never arms
                    // it: a later stop still owes its held-for-exit gap.
                    let mut warn = WarnSink {
                        display: &mut self.display,
                    };
                    disclose_stop_counts_once(winding, &counts, &mut *self.coordinator, &mut warn);
                    // No commit can latch past this join (retirement
                    // never validates): name whatever latched before
                    // it, even when the counts gate stayed silent.
                    if let Some(lane) = winding.seat.lane_mut() {
                        name_latched_coverage_cause(lane, &mut warn);
                    }
                }
            }
            if let Some(session) = session {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let domain = retiring.domain;
                if let Some(source) = self.completion_source.as_mut() {
                    source.note_wound_down(domain, session);
                }
            }
        }
        let (completion, fresh) = {
            let retiring = self.retiring.as_mut().expect("a winding lane retires");
            match retiring.completion.take() {
                Some(retained) => (retained, false),
                None => {
                    let domain = retiring.domain;
                    let Some(source) = self.completion_source.as_mut() else {
                        return false;
                    };
                    let Some(completion) = source.poll_completion(domain) else {
                        // Like the legacy wind-down: a failed mint holds
                        // the namespace and reports its cause once.
                        if let Some(failure) = source.take_first_failure() {
                            self.coordinator.note_scope_gap(
                                "selected promotion completion failed".into(),
                                failure,
                            );
                        }
                        return false;
                    };
                    (completion, true)
                }
            }
        };
        let retiring = self.retiring.as_mut().expect("a winding lane retires");
        let lane = retiring
            .winding
            .as_ref()
            .expect("winding")
            .seat
            .lane()
            .expect("winding lane");
        match self
            .coordinator
            .retire_joint_domain_with_lane(lane, completion)
        {
            Ok(()) => {
                self.coordinator.set_promotion_finish(false);
                self.retiring = None;
                true
            }
            Err((completion, refusal)) => {
                // Only a completion for another domain is foreign:
                // A's own late completion with no live finalizer
                // state stays silent. The gap words the foreign
                // domain relationally: NativeDomainId is
                // equality-only (no Display; numeric access is
                // journal-only), so no id is printed.
                let foreign = self
                    .retiring
                    .as_ref()
                    .is_some_and(|retiring| retiring.domain != completion.domain());
                let not_live = matches!(
                    refusal,
                    crate::discovery::engine::inventory_coordinator::semantics::JointRetireRefusal::NotLiveDomain
                );
                if fresh && foreign && not_live {
                    self.coordinator.note_scope_gap(
                        "selected promotion completion failed".to_string(),
                        "foreign completion for a domain with no live finalizer state".to_string(),
                    );
                }
                // An own-domain completion that finds no live
                // finalizer clears like the lane-less tail: drained
                // with nothing to retire is done, and no path can
                // make the domain's finalizer live again, so
                // holding would block the successor silently.
                if !foreign && not_live {
                    self.coordinator.set_promotion_finish(false);
                    self.retiring = None;
                    return true;
                }
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                retiring.completion = Some(completion);
                false
            }
        }
    }

    /// One running-pass Joint commit poll (§9 item 3): begin once
    /// per publication (only the first call carries the applied
    /// engine change), then poll until it publishes. A lane with no
    /// machine to begin on commits the legacy way, like D5's Err
    /// path (production Joint lanes always carry their machine
    /// here; only substituted lanes arrive machineless, and the
    /// retained pump needs their progress-or-pend, never an error it
    /// would resolve and re-raise forever). An outstanding demand
    /// without the flag repairs the flag and resumes polling. A
    /// refused begin (DispositionRequired) or a refused poll is a
    /// semantic-lane stop, never a whole-capture failure: the lane is
    /// held for exit, disclosed once, and the pass commits past it
    /// and publishes, so later passes continue on the legacy path.
    /// The classic sync commit, forwarding the loop's acquisition
    /// handle to the coordinator entry for this call only.
    pub(in crate::inventory) fn commit_with_acquisition(
        &mut self,
        engine_changed: bool,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<()> {
        #[cfg(test)]
        {
            self.commit_calls += 1;
            record_commit_acquisition_for_test(&acquisition);
            if let Some(text) = take_classic_commit_fault_for_test() {
                return Err(anyhow::anyhow!(text));
            }
        }
        let receipt = self.coordinator.commit_batch_with_acquisition(
            engine_changed,
            self.seat.lane_mut(),
            acquisition,
        );
        receipt.map(|_| {
            // The staged quantum published: the next tick may stage again.
            self.seat.set_staged(false);
            if let Some(lane) = self.seat.lane_mut() {
                lane.note_semantic_published();
            }
        })
    }

    pub(in crate::inventory) fn poll_joint_commit_path(
        &mut self,
        engine_changed: bool,
        mut acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        use crate::inventory_semantics::JointCommitRefusal;
        if !self.seat.commit_pending() {
            let begin = {
                let lane = self.seat.lane_mut().expect("a joint lane is seated");
                lane.begin_joint_commit(engine_changed)
            };
            match begin {
                Ok(()) => self.seat.set_commit_pending(true),
                Err(JointCommitRefusal::NotInitialized) => {
                    return self
                        .commit_with_acquisition(
                            engine_changed,
                            reborrow_acquisition(&mut acquisition),
                        )
                        .map(|()| PassCommitProgress::Published);
                }
                Err(JointCommitRefusal::OutstandingRequest) => {
                    self.seat.set_commit_pending(true);
                }
                Err(JointCommitRefusal::DispositionRequired) => {
                    let reason = self
                        .seat
                        .lane()
                        .and_then(|lane| lane.joint_disposition_reason())
                        .or(self.seat.tick_refusal())
                        .map(|refusal| refusal.to_string())
                        .unwrap_or_else(|| "DispositionRequired".to_string());
                    return self.hold_joint_commit_lane_and_publish(
                        engine_changed,
                        &reason,
                        reborrow_acquisition(&mut acquisition),
                    );
                }
            }
        }
        #[cfg(test)]
        {
            self.joint_commit_polls += 1;
        }
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: crate::clock::now() + Duration::from_millis(10),
        };
        let coordinator = &mut *self.coordinator;
        let lane = self.seat.lane_mut().expect("a joint lane is seated");
        let progress = lane.poll_joint_commit_with_acquisition(
            coordinator,
            &mut budget,
            reborrow_acquisition(&mut acquisition),
        );
        match progress {
            Ok(JointCommitProgress::Published(_)) => {
                self.seat.set_commit_pending(false);
                Ok(PassCommitProgress::Published)
            }
            Ok(JointCommitProgress::Pending) => Ok(PassCommitProgress::Pending),
            Err(reason) => self.hold_joint_commit_lane_and_publish(
                engine_changed,
                &reason.to_string(),
                reborrow_acquisition(&mut acquisition),
            ),
        }
    }

    /// Verbose-only audit-refusal disclosure for a latched Joint
    /// lane: when the audit step itself refused, name its internal
    /// preflight code (`Resource`, `H3Undisposed`, ...) so a soak can
    /// tell a full pool from an undisposed slot, plus which subject
    /// check disagreed with a mark for the subject check. Stderr only
    /// (never a gap or report field) and only under verbose text or
    /// capture diagnostics; silent when the refusal came from the
    /// native construction instead of the audit.
    pub(in crate::inventory) fn disclose_joint_audit_refusal(
        warn: &mut WarnSink<'_>,
        code: Option<&str>,
        phase: Option<&str>,
        detail: Option<&str>,
    ) {
        let (Some(code), Some(phase)) = (code, phase) else {
            return;
        };
        if crate::run::capture_diagnostics_on() {
            warn.emit(&crate::inventory_semantics::joint_audit_refusal_line(
                code, phase, detail,
            ));
        }
    }

    /// The stop gap's suffix for a held Joint lane, shared by the
    /// Poll path and the terminal not-begun step: the latched phase,
    /// past re-arms, and why the last re-arm was refused. The limit
    /// sentence prints only when the spent bound refused this very
    /// re-arm: a stop at a phase that never re-arms names its own
    /// cause instead, even past earlier re-arms.
    pub(in crate::inventory) fn joint_lane_stop_suffix(
        latched_at: Option<&str>,
        rearms: u32,
        refusal: Option<crate::inventory_semantics::RunningRearmRefusal>,
    ) -> String {
        fn interruptions(count: u32) -> String {
            if count == 1 {
                "1 interruption".to_string()
            } else {
                format!("{count} interruptions")
            }
        }
        let mut suffix = String::new();
        if let Some(phase) = latched_at {
            suffix.push_str(&format!(" at {phase}"));
        }
        match refusal {
            Some(crate::inventory_semantics::RunningRearmRefusal::BoundSpent) => {
                let limit = crate::inventory_semantics::RUNNING_REARM_LIMIT;
                suffix.push_str(&format!(
                    "; the lane stops: it already continued past {} in the last 2 minutes (the limit is {} per 2 minutes)",
                    interruptions(limit),
                    interruptions(limit),
                ));
                if rearms > limit {
                    suffix.push_str(&format!("; {rearms} in this run"));
                }
            }
            Some(reason) => {
                if rearms != 0 {
                    suffix.push_str(&format!(
                        "; after continuing past {},",
                        interruptions(rearms)
                    ));
                } else {
                    suffix.push(';');
                }
                suffix.push_str(&format!(
                    " the lane could not continue: {}",
                    reason.describe()
                ));
            }
            None => {
                if rearms != 0 {
                    suffix.push_str(&format!(
                        "; the lane had already continued past {}",
                        interruptions(rearms)
                    ));
                }
            }
        }
        suffix
    }
}
