//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs

use super::*;

impl ClassicDriver<'_> {
    /// Wind down the promotion-installed lane after an operator
    /// cancel: request stop and run the terminal sequence (whose
    /// drain is time-budgeted, never indefinite), then — once the
    /// Finish genuinely publishes with no pending semantic work left
    /// — release the lane, finish native cleanup under a bounded
    /// cancel budget with diagnostics bypassed past stderr, record
    /// the domain for completion-polled retire, and confirm the
    /// genuine end. Until publication
    /// completes the validating lane and its staged evidence stay:
    /// removing them would orphan pending work that no later
    /// publication could discharge. Joint lanes skip that gate and
    /// begin their Finish at once (the retire gate holds pending
    /// work instead). Manifest lanes are not promotion-managed and
    /// never wind down here.
    pub(in crate::inventory) fn wind_down_installed_promotion(
        &mut self,
        end: crate::inventory_promotion::PromotionEnd,
    ) {
        use crate::inventory_promotion::{PromotionOutcome, PromotionStatusUpdate};
        let Some(installed) = self.installed_promotion else {
            return;
        };
        if let Some(lane) = self.semantic.as_mut() {
            lane.request_semantic_stop();
        }
        // Joint lanes skip the blocking terminal sequence: the finish
        // driver owns them from here (§8.3).
        if !self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            self.run_semantic_terminal_sequence();
        }
        // A staged batch that has not published yet retries through
        // the kept lane at the staleness cadence, like the tick's
        // staged commit: never gap-spamming, never dropping.
        if self.semantic_staged && self.semantic.is_some() {
            let stale = self
                .semantic
                .as_ref()
                .and_then(|lane| lane.staged_semantic_age())
                .is_some_and(|age| age >= STAGED_SEMANTIC_MAX_AGE);
            if stale {
                let outcome = self.commit(false);
                if let Err(error) = outcome {
                    self.coordinator.note_scope_gap(
                        "semantic terminal commit failed".into(),
                        format!("{error:#}"),
                    );
                    if let Some(lane) = self.semantic.as_mut() {
                        lane.note_semantic_staged();
                    }
                }
                // The retry commit finalizes the kept lane's staged
                // batch past the terminal disclosure above: name
                // whatever it latched, on success and on failure
                // alike (finalization precedes publication).
                if let Some(lane) = self.semantic.as_mut() {
                    let mut warn = WarnSink {
                        display: &mut self.display,
                    };
                    name_latched_coverage_cause(lane, &mut warn);
                }
            }
        }
        let domain = self.semantic.as_ref().map(|lane| lane.domain());
        let joint = self.semantic.as_ref().is_some_and(Self::is_joint_lane);
        // Joint lanes skip the legacy staged-work gate and begin the
        // Finish at once: staged evidence cannot drain through a
        // gated lane, so holding here would wedge the wind-down
        // behind B forever. Pending work is handled by the retire
        // gate instead.
        let published = joint
            || (!self.semantic_staged
                && domain
                    .is_none_or(|domain| !self.coordinator.joint_domain_has_pending_work(domain)));
        if !published {
            // Terminal publication is incomplete: keep the validating
            // lane and its staged evidence; the next tick retries.
            // Nothing is confirmed and nothing retires yet.
            return;
        }
        self.installed_promotion = None;
        let Some(lane) = self.semantic.take() else {
            let update = PromotionStatusUpdate::new(
                installed.capture,
                installed.request,
                PromotionOutcome::Ended { reason: end },
            );
            if let Some(display) = self.display.as_mut() {
                display.set_promotion_status(update);
            }
            self.coordinator.note_scope_gap(
                "selected promotion ended".into(),
                format!(
                    "{} for c{} m{}",
                    end.label(),
                    installed.pair.caller(),
                    installed.pair.provider()
                ),
            );
            return;
        };
        if joint {
            // A's promotion finish (§8.6): the flag sets before a
            // fresh begin; the whole lane winds down in its retiring
            // domain. An in-flight finish keeps its state and
            // transfers into the winding; the flag stays clear (a
            // transferred finish is not A's promotion finish).
            let mut retiring = RetiringDomain::winding(lane, true);
            if matches!(self.joint_finish, JointFinishDriver::NotBegun) {
                self.coordinator.set_promotion_finish(true);
                #[cfg(test)]
                {
                    self.joint_begin_calls += 1;
                }
                let winding = retiring.winding.as_mut().expect("winding");
                let lane = winding.lane.as_mut().expect("winding lane");
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                match Self::begin_lane_finish(lane, &mut *self.coordinator) {
                    JointFinishDriver::Abandoned => {
                        let lane = winding.lane.take().expect("winding lane");
                        // A retiring lane never serves: its post-commit
                        // summary is dropped with the hold.
                        let (error, _) = Self::hold_joint_lane_for_exit(
                            lane,
                            &mut *self.coordinator,
                            "joint finish disposition required",
                            "joint finish abandoned for exit",
                            &mut warn,
                            Some(&mut winding.stop_disclosed),
                        );
                        Self::keep_first_joint_error(
                            &mut self.joint_first_error,
                            &mut *self.coordinator,
                            error,
                        );
                        winding.finish = JointFinishDriver::Abandoned;
                    }
                    begun => {
                        winding.finish = begun;
                    }
                }
            } else {
                retiring.winding.as_mut().expect("winding").finish = self.joint_finish;
                self.joint_finish = JointFinishDriver::NotBegun;
            }
            self.retiring = Some(retiring);
        } else {
            // Legacy lanes wind down at the wound-down phase; ticks
            // reap the detach and retire through the shared tail.
            let mut retiring = RetiringDomain::winding(lane, false);
            retiring.winding.as_mut().expect("winding").finish = JointFinishDriver::Published;
            self.retiring = Some(retiring);
        }
        let update = PromotionStatusUpdate::new(
            installed.capture,
            installed.request,
            PromotionOutcome::Ended { reason: end },
        );
        if let Some(display) = self.display.as_mut() {
            display.set_promotion_status(update);
        }
        self.coordinator.note_scope_gap(
            "selected promotion ended".into(),
            format!(
                "{} for c{} m{}",
                end.label(),
                installed.pair.caller(),
                installed.pair.provider()
            ),
        );
    }

    /// The domain currently retiring, if any: tests assert through
    /// this instead of the retained proof.
    #[cfg(test)]
    pub(in crate::inventory) fn retiring_domain(
        &self,
    ) -> Option<crate::attach::capture::NativeDomainId> {
        self.retiring.as_ref().map(|retiring| retiring.domain)
    }

    /// Whether a retiring winding's begun Joint finish still owns an
    /// unfinished publication: a Joint winding, not joined, its lane
    /// present, its finish Polling, with a publication pending. Only
    /// that finish can complete (or abandon) the publication.
    pub(super) fn winding_finish_owns_publication(&self) -> bool {
        self.retiring
            .as_ref()
            .and_then(|retiring| retiring.winding.as_ref())
            .is_some_and(|winding| {
                winding.joint
                    && !winding.joined
                    && winding.lane.is_some()
                    && matches!(winding.finish, JointFinishDriver::Polling)
            })
            && self.coordinator.publication_pending()
    }

    /// Who owns the standing Joint publication, if one stands: the
    /// seated Joint lane, else a Joint winding whose lane is still
    /// held (not joined), else no lane at all.
    pub(super) fn publication_owner(&self) -> PublicationOwner {
        if !self.coordinator.publication_pending() {
            return PublicationOwner::Nothing;
        }
        if self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            return PublicationOwner::Seated;
        }
        if self
            .retiring
            .as_ref()
            .and_then(|retiring| retiring.winding.as_ref())
            .is_some_and(|winding| winding.joint && !winding.joined && winding.lane.is_some())
        {
            return PublicationOwner::Winding;
        }
        PublicationOwner::Orphan
    }

    /// The one terminal owner of a standing Joint publication (§8.6),
    /// whoever owns it. Every terminal path calls this before it
    /// commits ([`TerminalPath`]): the direct stop's settle, the
    /// retained entry, the retained stuck hold and publication
    /// block, the final dispatcher and the drop. Per owner:
    /// - a winding finish steps on the settle cadence until it
    ///   publishes, bounded like the seated settle (a second signal
    ///   or the bound holds its lane); the stuck, final and drop
    ///   paths hold it at once;
    /// - the seated lane settles on the direct stop (its settle bound
    ///   escalates), stays with the retained seated commit poll on
    ///   the retained entry and block (the poll resumes it and the
    ///   stuck bound holds it), and is held on the final and stuck
    ///   paths;
    /// - no owner: the coordinator abandons it ownerless.
    ///
    /// Holds and abandons go through the total abandon, so no arm
    /// can leave a publication standing; a backstop abandons ownerless
    /// whatever an arm still left, and the drop abandons without a
    /// commit (the view is already out). Each pass leaves one typed
    /// record.
    pub(in crate::inventory) fn own_terminal_joint_publications(&mut self, path: TerminalPath) {
        let bound = terminal_settle_bound();
        // The record names what stood when the path reached the owner,
        // before the direct stop's settle below may resolve it.
        let mut entry = Some((
            self.publication_owner(),
            self.coordinator.joint_publication_phase(),
        ));
        // The direct stop settles a begun seated finish first, whether
        // or not a publication stands: the finish (its detach included)
        // completes before the lane stops, as it always did.
        match path {
            TerminalPath::DirectStop => self.settle_joint_finish_with_bound(bound),
            TerminalPath::RetainedEntry
            | TerminalPath::RetainedStuck
            | TerminalPath::RetainedDispose
            | TerminalPath::FinalDispatch
            | TerminalPath::Drop => {}
        }
        // A winding and a seated owner never coexist (a lane seats only
        // after the winding retired), but two rounds cover both if so.
        for _ in 0..2 {
            let (owner, phase) = entry.take().unwrap_or_else(|| {
                (
                    self.publication_owner(),
                    self.coordinator.joint_publication_phase(),
                )
            });
            let mut resolution = match owner_arm(owner) {
                PublicationOwner::Nothing => TerminalResolution::NothingStood,
                PublicationOwner::Winding => match path {
                    TerminalPath::DirectStop
                    | TerminalPath::RetainedEntry
                    | TerminalPath::RetainedDispose => {
                        self.settle_winding_joint_finish_with_bound(bound);
                        if self.publication_owner() == PublicationOwner::Winding {
                            // A NotBegun or Published winding the settle
                            // loop does not step: hold it.
                            self.hold_winding_finish_for_exit(path.cause());
                        }
                        self.winding_resolution()
                    }
                    TerminalPath::RetainedStuck | TerminalPath::FinalDispatch => {
                        self.hold_winding_finish_for_exit(path.cause());
                        TerminalResolution::Abandoned
                    }
                    TerminalPath::Drop => {
                        self.abandon_owned_publication_at_drop(owner, path.cause());
                        TerminalResolution::Abandoned
                    }
                },
                PublicationOwner::Seated => match path {
                    TerminalPath::DirectStop => {
                        self.settle_joint_finish_with_bound(bound);
                        if self.publication_owner() == PublicationOwner::Seated {
                            self.escalate_joint_finish(path.cause());
                        }
                        if self.coordinator.publication_pending()
                            || matches!(self.joint_finish, JointFinishDriver::Abandoned)
                        {
                            TerminalResolution::Abandoned
                        } else {
                            TerminalResolution::Finished
                        }
                    }
                    TerminalPath::RetainedEntry | TerminalPath::RetainedDispose => {
                        TerminalResolution::SeatedCommitResumes
                    }
                    TerminalPath::RetainedStuck => {
                        self.hold_seated_lane_for_retained_stuck();
                        TerminalResolution::Abandoned
                    }
                    TerminalPath::FinalDispatch => {
                        self.escalate_joint_finish(path.cause());
                        TerminalResolution::Abandoned
                    }
                    TerminalPath::Drop => {
                        self.abandon_owned_publication_at_drop(owner, path.cause());
                        TerminalResolution::Abandoned
                    }
                },
                PublicationOwner::Orphan => {
                    self.coordinator
                        .abandon_ownerless_joint_publication(format!(
                            "{}; no lane owned it",
                            path.cause()
                        ));
                    TerminalResolution::Abandoned
                }
            };
            // Backstop: nothing but the retained seated commit may
            // leave a publication standing past this owner.
            if resolution != TerminalResolution::SeatedCommitResumes
                && self.coordinator.publication_pending()
            {
                self.coordinator
                    .abandon_ownerless_joint_publication(format!(
                        "{}; its owner left it standing",
                        path.cause()
                    ));
                resolution = TerminalResolution::Abandoned;
            }
            // The drop runs after the final view: its abandon's gap
            // stages with no commit left to publish it, so the
            // operator line is its disclosure.
            if path == TerminalPath::Drop
                && resolution == TerminalResolution::Abandoned
                && let Some(line) = Self::held_live_publication_line(None, true)
            {
                Self::warn_recorded(&mut self.display, &line);
            }
            let record = TerminalPublicationRecord {
                path,
                owner,
                phase,
                resolution,
            };
            #[cfg(test)]
            TERMINAL_RECORDS_FOR_TEST.with(|records| records.borrow_mut().push(record));
            #[cfg(not(test))]
            let _ = record;
            if resolution == TerminalResolution::SeatedCommitResumes
                || !self.coordinator.publication_pending()
            {
                return;
            }
        }
    }

    /// How a stepped winding left its publication: abandoned when its
    /// finish was held, else finished.
    pub(super) fn winding_resolution(&self) -> TerminalResolution {
        let held = self
            .retiring
            .as_ref()
            .and_then(|retiring| retiring.winding.as_ref())
            .is_some_and(|winding| matches!(winding.finish, JointFinishDriver::Abandoned));
        if held || self.coordinator.publication_pending() {
            TerminalResolution::Abandoned
        } else {
            TerminalResolution::Finished
        }
    }

    /// The drop's arm: abandon the standing publication with its
    /// owner's lane and frame, staging the named gap without a commit
    /// (the final view is already out) and without taking the lane:
    /// the drop's own retention holds it as before.
    pub(super) fn abandon_owned_publication_at_drop(
        &mut self,
        owner: PublicationOwner,
        cause: &str,
    ) {
        let lane = match owner {
            PublicationOwner::Seated => self.semantic.as_mut(),
            PublicationOwner::Winding => self
                .retiring
                .as_mut()
                .and_then(|retiring| retiring.winding.as_mut())
                .and_then(|winding| winding.lane.as_mut()),
            PublicationOwner::Nothing | PublicationOwner::Orphan => None,
        };
        match lane {
            Some(lane) => {
                let frame = lane.take_joint_frame_for_abandon();
                self.coordinator.abandon_unfinished_joint_publication(
                    lane,
                    frame,
                    cause.to_string(),
                );
            }
            None => {
                self.coordinator
                    .abandon_ownerless_joint_publication(cause.to_string());
            }
        }
    }

    /// The winding settle above with an explicit wall bound (tests
    /// pose a short one; production passes the finish settle
    /// backstop). The bound's gap measures total time, like the
    /// seated settle's.
    pub(super) fn settle_winding_joint_finish_with_bound(&mut self, bound: Duration) {
        let start = crate::clock::now();
        let mut polls = 0u64;
        while self.winding_finish_owns_publication() {
            if self.second_signal.is_some_and(|signal| signal()) {
                self.hold_winding_finish_for_exit("second stop during joint finish");
                return;
            }
            if crate::clock::elapsed(&start) >= bound {
                self.coordinator.note_scope_gap(
                    "joint finish settle bound reached".to_string(),
                    format!(
                        "promotion wind-down finish did not complete within {}s across {} settle polls; abandoning it for exit",
                        crate::clock::elapsed(&start).as_secs(),
                        polls,
                    ),
                );
                self.hold_winding_finish_for_exit("joint finish settle bound reached");
                return;
            }
            let started = crate::clock::now();
            let outcome = {
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                // A retiring lane never serves: its hold summary goes
                // to a scratch, never the seated snapshot.
                let mut scratch_summary = None;
                let winding = self
                    .retiring
                    .as_mut()
                    .and_then(|retiring| retiring.winding.as_mut())
                    .expect("the winding checked above");
                Self::step_begun_joint_finish_with_warn(
                    &mut winding.lane,
                    &mut winding.finish,
                    &mut *self.coordinator,
                    &mut self.joint_first_error,
                    &mut warn,
                    Some(&mut winding.stop_disclosed),
                    &mut scratch_summary,
                )
            };
            polls += 1;
            if !matches!(outcome, JointStepOutcome::Stayed) {
                return;
            }
            let elapsed = crate::clock::elapsed(&started);
            if elapsed < Duration::from_millis(10) {
                crate::clock::sleep(Duration::from_millis(10) - elapsed);
            }
        }
    }

    /// Hold the retiring winding's lane for exit with `cause`: the
    /// hold abandons the unfinished publication, discloses the
    /// winding's stop counts through its once-gate and commits; the
    /// first error keeps. The same "held for exit" gap as a seated
    /// escalation names a cause no machine latch named.
    pub(super) fn hold_winding_finish_for_exit(&mut self, cause: &str) {
        let Some(winding) = self
            .retiring
            .as_mut()
            .and_then(|retiring| retiring.winding.as_mut())
        else {
            return;
        };
        let Some(lane) = winding.lane.take() else {
            return;
        };
        let latched = lane.joint_finish_disposition_required();
        let finished = lane.is_finished();
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        // A retiring lane never serves: its post-commit summary is
        // dropped with the hold.
        let (error, _) = Self::hold_joint_lane_for_exit(
            lane,
            &mut *self.coordinator,
            cause,
            "joint finish abandoned for exit",
            &mut warn,
            Some(&mut winding.stop_disclosed),
        );
        winding.finish = JointFinishDriver::Abandoned;
        Self::keep_first_joint_error(&mut self.joint_first_error, &mut *self.coordinator, error);
        if finished || !latched {
            self.coordinator
                .note_scope_gap("joint finish held for exit".to_string(), cause.to_string());
        }
    }

    /// Arm the retiring winding's stop-disclosed flag: the winding was
    /// checked above at every caller.
    pub(in crate::inventory) fn arm_winding_stop_disclosed(retiring: &mut Option<RetiringDomain>) {
        retiring
            .as_mut()
            .expect("winding checked above")
            .winding
            .as_mut()
            .expect("winding checked above")
            .stop_disclosed = true;
    }

    /// Disclose a promotion lane that never joined its wind-down: no
    /// ticks follow the stop, so the lane is held for exit at drop
    /// and this gap — recorded before the final commit — publishes
    /// that. A Joint winding that never disclosed also discloses its
    /// stop counts here, like every other hold; a lane that already
    /// disclosed (joined, held, or a legacy lane disclosed at
    /// wind-down) stays quiet. Once-only per winding: the disclosed
    /// flag keeps every later call — from any stop path — silent. The
    /// flag arms after the counts leg uses the shared once-gate, so
    /// the join tail, the stop path and the exit hold all disclose
    /// through the one gate.
    pub(in crate::inventory) fn record_unjoined_winding_gap(&mut self) {
        let joint = self.retiring.as_ref().and_then(|retiring| {
            retiring
                .winding
                .as_ref()
                .filter(|winding| winding.lane.is_some())
                .map(|winding| winding.joint)
        });
        let Some(joint) = joint else {
            return;
        };
        if !stop_counts_owed(
            self.retiring
                .as_ref()
                .expect("winding checked above")
                .winding
                .as_ref()
                .expect("winding checked above")
                .stop_disclosed,
        ) {
            return;
        }
        self.coordinator.note_scope_gap(
            "promotion wind-down held for exit".to_string(),
            if joint {
                "stop during a Joint promotion finish; the lane is held for exit".to_string()
            } else {
                "stop during a legacy wind-down; the lane is held for exit".to_string()
            },
        );
        // The drop hold stays silent, so the stop path is an
        // undisclosed winding's only disclosure: readable counts go
        // through the shared helper before the final commit, while
        // unreadable counts name a gap instead of printing invented
        // zeros.
        let undisclosed = self.retiring.as_ref().and_then(|retiring| {
            retiring.winding.as_ref().filter(|winding| {
                winding.joint
                    && winding.lane.is_some()
                    && !winding.joined
                    && !matches!(winding.finish, JointFinishDriver::Abandoned)
            })
        });
        let Some(undisclosed) = undisclosed else {
            Self::arm_winding_stop_disclosed(&mut self.retiring);
            return;
        };
        if !undisclosed.lane.as_ref().is_some_and(|lane| lane.is_live()) {
            self.coordinator.note_scope_gap(
                "winding lane key-operation counts unknown".to_string(),
                "stop held the winding lane with its counts unreadable; \
                 its key-operation counts after the promotion began are unknown"
                    .to_string(),
            );
            Self::arm_winding_stop_disclosed(&mut self.retiring);
            return;
        }
        let counts = {
            let retiring = self
                .retiring
                .as_mut()
                .expect("undisclosed winding checked above");
            let lane = retiring
                .winding
                .as_mut()
                .expect("undisclosed winding checked above")
                .lane
                .as_mut()
                .expect("undisclosed winding checked above");
            SemanticStopCounts::read(lane, &mut *self.coordinator)
        };
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        {
            let winding = self
                .retiring
                .as_mut()
                .expect("undisclosed winding checked above")
                .winding
                .as_mut()
                .expect("undisclosed winding checked above");
            disclose_stop_counts_once(winding, &counts, &mut *self.coordinator, &mut warn);
        }
        Self::arm_winding_stop_disclosed(&mut self.retiring);
    }
}
