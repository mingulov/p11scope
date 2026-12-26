//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/capture.rs

use super::*;

#[derive(Clone, Copy)]
pub(super) enum NativeStopDisposition {
    Completed,
    CancelledScoped,
    CancelledUnscoped,
    Error,
}

// Each state owns the actual locals of the existing terminal stop. A yield
// retains the original batch between read and staging, never another queue.
#[derive(Clone, Copy)]
pub(super) enum NativeStopPhase {
    Held,
    Stage,
    PreDrain,
    PreWitness,
    EndCoverage,
    BeginRetirement,
    RetirementPoll,
    RetirementDrain,
    PostWitness,
    RefreshLoss,
    InfoDrain,
    Finish,
    RetirementGap,
    Summarize,
}

#[derive(Clone, Copy)]
pub(super) enum NativeAfterStage {
    Held,
    PreDrain {
        done: bool,
        head_pending: bool,
    },
    PreWitness {
        complete: bool,
    },
    RetirementDrain {
        drained: bool,
        /// A failed read is its own counted loss, not a cut.
        failed: bool,
    },
    PostWitness {
        witness_exact: bool,
        refresh_exact: bool,
    },
    InfoDrain {
        done: bool,
        idle: bool,
    },
    Finish,
}

pub(crate) struct NativeStop<L> {
    pub(super) lane: NativeLane<L>,
    pub(super) events: Vec<CallerEvent>,
    pub(super) held: std::vec::IntoIter<DiscoveryBatch>,
    /// INFO quanta the collection ticks held, staged on InfoDrain
    /// entry after the terminal witnesses (D1, NB1).
    pub(super) held_info: std::vec::IntoIter<InfoBatch>,
    pub(super) phase: NativeStopPhase,
    pub(super) pending: Option<NativeBatch>,
    pub(super) after_stage: NativeAfterStage,
    pub(super) pre_drain_deadline: Option<Instant>,
    pub(super) pre_witness_deadline: Option<Instant>,
    pub(super) retirement_deadline: Option<Instant>,
    pub(super) refresh_deadline: Option<Instant>,
    pub(super) info_deadline: Option<Instant>,
    pub(super) drain_attempted: bool,
    pub(super) witness_attempted: bool,
    pub(super) refresh_attempted: bool,
    pub(super) not_before: Option<Instant>,
    /// When the counting ended.
    pub(super) counting_ended: Option<Instant>,
    pub(super) retired: bool,
    pub(super) poll_error: Option<String>,
    pub(super) retirement_budget: Duration,
    pub(super) retirement: Option<Retirement>,
    /// The last staged batch left re-sight attempts owed: the terminal
    /// refresh reads on for them instead of finishing at once.
    pub(super) staged_resight_owed: bool,
    /// The last staged batch left a covered exit decision owed: a held
    /// front row waits for its budgeted retry. The terminal refresh
    /// reads on for it like `staged_resight_owed`.
    pub(super) staged_decision_owed: bool,
    /// Whether the last staged terminal sweep completed gap-free,
    /// witness and refresh separately: the deadline re-entry decides
    /// through the shared step on their conjunction, like the blocking
    /// driver, and the loss phase names which sweep stayed inexact.
    /// `None` before the first terminal staging.
    pub(super) staged_post_witness: Option<(bool, bool)>,
    pub(super) file_wait: FileWait,
}

/// What one terminal-refresh read decided: read on within the
/// deadline, finish on an exact sweep, or report the refresh loss.
/// Both stop drivers consult this one function, so a covered exit
/// decision and an owed re-sight attempt hold the finish identically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalRefreshStep {
    ReadOn,
    FinishExact,
    RefreshLoss,
}

/// The terminal sweep is exact only when both traversals are exact.
/// All three exactness decisions (the blocking loop via the batch
/// helper below, the cooperative staging arm, the cooperative deadline
/// arm, and the blocking loss gate) decide through this one predicate,
/// so the sites cannot drift.
pub(crate) fn terminal_pair_exact(witness_exact: bool, refresh_exact: bool) -> bool {
    witness_exact && refresh_exact
}

/// The terminal sweep is exact only when both traversals completed
/// gap-free in the same read: a full first-sight sweep enrolled every
/// row, and a full count-refresh sweep re-read every witnessed row.
/// Either sweep incomplete or gapped means the terminal pass missed
/// work and must read on (bounded) or report its loss, never finish
/// exact with a stale cursor.
pub(crate) fn terminal_batch_exact(batch: &WitnessBatch) -> bool {
    terminal_pair_exact(
        batch.sweep_completed && !batch.sweep_gaps,
        batch.refresh_sweep_completed && !batch.refresh_sweep_gaps,
    ) && !batch.files.waiting
}

/// The readings before the end of the counting go on until both traversals
/// have completed in one of them and no call waits for its library file.
pub(crate) fn last_counts_read(batch: &WitnessBatch) -> bool {
    batch.sweep_completed && batch.refresh_sweep_completed && !batch.files.waiting
}

/// The time the last readings give to library files that are being read again:
/// one limit for all files and for both rounds of readings of a stop.
#[derive(Debug, Default)]
pub(crate) struct FileWait {
    until: Option<Instant>,
}

impl FileWait {
    /// When the round of readings that was to end at `end` ends now. A reading
    /// that left calls waiting gets a whole further `budget`: once the files
    /// are proven, the traversal has to come to those calls again.
    pub(crate) fn extend(
        &mut self,
        end: Instant,
        waiting: bool,
        now: Instant,
        budget: Duration,
    ) -> Instant {
        if !waiting {
            return end;
        }
        let until = *self.until.get_or_insert(now + LAST_READING_TIME);
        if now < until {
            end.max(now + budget)
        } else {
            end
        }
    }
}

/// The subject of the gap for a retirement drain the stop deadline cut.
pub(crate) const TERMINAL_DRAIN_CUT_SUBJECT: &str =
    "lifecycle terminal drain cut at the stop deadline";

/// Both stop drivers report a cut drain with these words.
pub(crate) fn terminal_drain_cut_reason(budget: Duration) -> String {
    format!(
        "the stop budget of {} ms ended while the ring still held records; the remainder \
         never drained, so the lifecycle tally is a lower bound",
        budget.as_millis()
    )
}

/// The terminal loss message: names the refresh sweep when it stayed
/// inexact (with a witness clause when both did), else names the
/// witness sweep. Both stop drivers report through this one function,
/// so the witness and refresh wordings stay consistent.
pub(crate) fn terminal_loss_message(
    witness_exact: bool,
    refresh_exact: bool,
    budget: Duration,
) -> String {
    if !refresh_exact {
        let witness_clause = if witness_exact {
            String::new()
        } else {
            "; the first-sight sweep was also incomplete".to_string()
        };
        format!(
            "terminal count refresh incomplete: no gap-free count-refresh sweep completed \
             within {} ms after stop began; witnessed counts keep their last read as a \
             lower bound{witness_clause}",
            budget.as_millis()
        )
    } else {
        format!(
            "terminal witness sweep incomplete: no gap-free first-sight sweep completed \
             within {} ms after stop began; callers first used just before stop may be \
             missing",
            budget.as_millis()
        )
    }
}

/// The shared terminal-refresh decision: an exact sweep with no
/// continuation owed finishes at once; any owed continuation
/// (re-sight attempts or held exit decisions) reads on within the
/// deadline; past the deadline an exact sweep still finishes (never
/// a refresh-loss misreport) while an inexact one reports the loss.
pub(crate) fn terminal_refresh_step(
    exact: bool,
    continuation_owed: bool,
    expired: bool,
) -> TerminalRefreshStep {
    if exact && !continuation_owed {
        TerminalRefreshStep::FinishExact
    } else if !expired {
        TerminalRefreshStep::ReadOn
    } else if exact {
        TerminalRefreshStep::FinishExact
    } else {
        TerminalRefreshStep::RefreshLoss
    }
}

// Both variants move the same native owner; returning Pending must remain
// allocation-free even after the capture has actually started retirement.
#[allow(clippy::large_enum_variant)]
pub(super) enum NativeStopProgress<L> {
    Pending(NativeStop<L>),
    Stopped(Stopped<L>),
}

impl<L> NativeStop<L> {
    pub(super) fn new(mut lane: NativeLane<L>) -> Self {
        let events = std::mem::take(&mut lane.pending_events);
        let held = std::mem::take(&mut lane.held).into_iter();
        let held_info = std::mem::take(&mut lane.held_info).into_iter();
        lane.held_records = 0;
        Self {
            lane,
            events,
            held,
            held_info,
            phase: NativeStopPhase::Held,
            pending: None,
            after_stage: NativeAfterStage::Held,
            pre_drain_deadline: None,
            pre_witness_deadline: None,
            retirement_deadline: None,
            refresh_deadline: None,
            info_deadline: None,
            drain_attempted: false,
            witness_attempted: false,
            refresh_attempted: false,
            not_before: None,
            counting_ended: None,
            retired: false,
            poll_error: None,
            retirement_budget: Duration::ZERO,
            retirement: None,
            staged_resight_owed: false,
            staged_decision_owed: false,
            staged_post_witness: None,
            file_wait: FileWait::default(),
        }
    }

    pub(super) fn enter(&mut self, phase: NativeStopPhase, now: Instant) {
        let sweep_end = now + self.lane.windows.terminal_sweep_budget;
        match phase {
            NativeStopPhase::PreDrain => {
                self.pre_drain_deadline.get_or_insert(sweep_end);
            }
            NativeStopPhase::PreWitness => {
                self.pre_witness_deadline.get_or_insert(sweep_end);
            }
            NativeStopPhase::PostWitness => {
                self.refresh_deadline.get_or_insert(sweep_end);
            }
            NativeStopPhase::InfoDrain => {
                self.info_deadline.get_or_insert(sweep_end);
            }
            _ => {}
        }
        self.phase = phase;
    }

    pub(super) fn discovery_window(
        &self,
        now: Instant,
        slice_end: Instant,
        phase_end: Instant,
    ) -> ReadWindow {
        ReadWindow::new(
            self.lane.windows.discovery_records.max(1),
            slice_end
                .min(phase_end)
                .min(now + self.lane.windows.discovery_budget),
        )
        .expect("the retained discovery row allowance is positive")
    }

    pub(super) fn witness_window(
        &self,
        now: Instant,
        slice_end: Instant,
        phase_end: Instant,
        clock: &LoopClock<'_>,
    ) -> ReadWindow {
        ReadWindow::new(
            self.lane.windows.witness_rows,
            slice_end
                .min(phase_end)
                .min(now + self.lane.windows.witness_budget),
        )
        .expect("the retained witness row allowance is positive")
        .at_end((clock.second_stop)())
    }

    /// One cooperative action. The caller checks its allowance before this
    /// call; native windows are additionally clamped to the slice deadline.
    pub(super) fn step<Pin, H>(
        mut self,
        host: &mut H,
        now: Instant,
        slice_end: Instant,
        clock: &LoopClock<'_>,
    ) -> NativeStopProgress<L>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        if self.not_before.is_some_and(|at| now < at) {
            return NativeStopProgress::Pending(self);
        }
        self.not_before = None;
        // Tick attach progress buffered before the stop forwards on the
        // first action (evidence of links already held; later actions
        // no-op once flushed). Whatever is still deferred folds with it,
        // before the coverage ends: no pass will extend it after the
        // latch, and the take makes later actions no-ops too.
        self.lane.flush_tick_progress(host);
        self.lane.note_stop_backlog(host);
        match self.phase {
            NativeStopPhase::Held => match self.held.next() {
                Some(batch) => {
                    self.pending = Some(NativeBatch::Lifecycle(batch));
                    self.after_stage = NativeAfterStage::Held;
                    self.phase = NativeStopPhase::Stage;
                }
                // Held INFO never stages here: the bindings its rows
                // resolve against settle only in the terminal
                // witnesses below (NB1). It stages on InfoDrain entry.
                None => self.enter(NativeStopPhase::PreDrain, now),
            },
            NativeStopPhase::Stage => {
                let batch = self
                    .pending
                    .take()
                    .expect("one original read awaits staging");
                let receipt = host.stage_native(batch, &mut self.lane.capture, now_ns());
                self.staged_resight_owed = receipt.resight_owed;
                self.staged_decision_owed = receipt.decision_owed;
                self.events.extend(receipt.events);
                // The next phase's original window starts after this
                // staging action, exactly once, even if it used the slice.
                let now = clock.now();
                match self.after_stage {
                    NativeAfterStage::Held => self.enter(NativeStopPhase::Held, now),
                    NativeAfterStage::PreDrain { done, head_pending } => {
                        if done || now >= self.pre_drain_deadline.unwrap() {
                            self.enter(NativeStopPhase::PreWitness, now);
                        } else {
                            self.phase = NativeStopPhase::PreDrain;
                            if head_pending {
                                self.not_before = Some(now + Duration::from_millis(1));
                            }
                        }
                    }
                    NativeAfterStage::PreWitness { complete } => {
                        self.enter(
                            if complete || now >= self.pre_witness_deadline.unwrap() {
                                NativeStopPhase::EndCoverage
                            } else {
                                NativeStopPhase::PreWitness
                            },
                            now,
                        );
                    }
                    NativeAfterStage::RetirementDrain { drained, failed } => {
                        let expired = now >= self.retirement_deadline.unwrap();
                        if ((self.retired || self.poll_error.is_some()) && drained) || expired {
                            if !drained && !failed {
                                host.note_scope_gap(
                                    TERMINAL_DRAIN_CUT_SUBJECT.into(),
                                    terminal_drain_cut_reason(self.retirement_budget),
                                );
                            }
                            self.enter(NativeStopPhase::PostWitness, now);
                        } else {
                            self.phase = NativeStopPhase::RetirementPoll;
                            if drained {
                                self.not_before = Some(now + Duration::from_millis(1));
                            }
                        }
                    }
                    NativeAfterStage::PostWitness {
                        witness_exact,
                        refresh_exact,
                    } => {
                        // Owed continuation (re-sight attempts or held
                        // exit decisions) keeps the terminal sweep
                        // reading within its deadline even once a sweep
                        // lands exact: the finish files only work the
                        // continuations actually attempted. Past the
                        // deadline an exact sweep still finishes (both
                        // traversals were exact — never a refresh-loss
                        // misreport); the remaining rows file
                        // incomplete, as accounted.
                        self.staged_post_witness = Some((witness_exact, refresh_exact));
                        let owed = self.staged_resight_owed || self.staged_decision_owed;
                        let expired = now >= self.refresh_deadline.unwrap();
                        let exact = terminal_pair_exact(witness_exact, refresh_exact);
                        match terminal_refresh_step(exact, owed, expired) {
                            TerminalRefreshStep::ReadOn => {
                                self.phase = NativeStopPhase::PostWitness;
                            }
                            TerminalRefreshStep::FinishExact => {
                                self.enter(NativeStopPhase::InfoDrain, now);
                            }
                            TerminalRefreshStep::RefreshLoss => {
                                self.phase = NativeStopPhase::RefreshLoss;
                            }
                        }
                    }
                    NativeAfterStage::InfoDrain { done, idle } => {
                        if done {
                            self.phase = NativeStopPhase::Finish;
                        } else {
                            self.phase = NativeStopPhase::InfoDrain;
                            if idle {
                                self.not_before = Some(now + Duration::from_millis(1));
                            }
                        }
                    }
                    NativeAfterStage::Finish => self.phase = NativeStopPhase::RetirementGap,
                }
            }
            NativeStopPhase::PreDrain => {
                let end = self.pre_drain_deadline.unwrap();
                if self.drain_attempted && now >= end {
                    self.enter(NativeStopPhase::PreWitness, now);
                } else {
                    let batch = self
                        .lane
                        .drain_within(self.discovery_window(now, slice_end, end));
                    self.drain_attempted = true;
                    self.after_stage = NativeAfterStage::PreDrain {
                        done: batch.drained() || batch.failure.is_some(),
                        head_pending: batch.head_pending,
                    };
                    self.pending = Some(NativeBatch::Lifecycle(batch));
                    self.phase = NativeStopPhase::Stage;
                }
            }
            NativeStopPhase::PreWitness => {
                let end = self.pre_witness_deadline.unwrap();
                if self.witness_attempted && now >= end {
                    self.phase = NativeStopPhase::EndCoverage;
                } else {
                    let batch = self
                        .lane
                        .capture
                        .read_witnesses(self.witness_window(now, slice_end, end, clock));
                    self.lane.loss_seen |= self.lane.tally.note_health(&batch);
                    self.witness_attempted = true;
                    self.after_stage = NativeAfterStage::PreWitness {
                        complete: last_counts_read(&batch),
                    };
                    self.pre_witness_deadline = Some(self.file_wait.extend(
                        end,
                        batch.files.waiting,
                        clock.now(),
                        self.lane.windows.terminal_sweep_budget,
                    ));
                    self.pending = Some(NativeBatch::Witness(Box::new(batch)));
                    self.phase = NativeStopPhase::Stage;
                }
            }
            NativeStopPhase::EndCoverage => {
                // The stop-backlog fold drains here, one credit per
                // step, before the coverage ends: the stop summary must
                // split every folded id. Empty backlogs advance at once.
                // Then every pair's last calls are placed, one step at a time,
                // while the time for the last reading lasts.
                let within = self.pre_witness_deadline.is_some_and(|end| now < end);
                if host.drain_stop_backlog()
                    || host.place_last_counts(&mut self.lane.capture) && within
                {
                    self.phase = NativeStopPhase::EndCoverage;
                } else {
                    self.phase = NativeStopPhase::BeginRetirement;
                    host.end_capture_coverage(now_ns());
                    self.counting_ended = Some(clock.now());
                }
            }
            NativeStopPhase::BeginRetirement => {
                self.phase = NativeStopPhase::RetirementPoll;
                self.lane.capture.begin_stop();
                self.retirement_budget = self
                    .lane
                    .windows
                    .retirement_budget(self.lane.retirement_load());
                self.retirement_deadline = Some(clock.now() + self.retirement_budget);
            }
            NativeStopPhase::RetirementPoll => {
                self.phase = NativeStopPhase::RetirementDrain;
                if !self.retired
                    && self.poll_error.is_none()
                    && now < self.retirement_deadline.unwrap()
                {
                    match self
                        .lane
                        .capture
                        .poll_retirement(slice_end.min(self.retirement_deadline.unwrap()))
                    {
                        Ok(done) => self.retired = done,
                        Err(error) => self.poll_error = Some(format!("{error:#}")),
                    }
                }
            }
            NativeStopPhase::RetirementDrain => {
                let batch = self.lane.drain_within(self.discovery_window(
                    now,
                    slice_end,
                    self.retirement_deadline.unwrap(),
                ));
                self.after_stage = NativeAfterStage::RetirementDrain {
                    drained: batch.drained(),
                    failed: batch.failure.is_some(),
                };
                self.pending = Some(NativeBatch::Lifecycle(batch));
                self.phase = NativeStopPhase::Stage;
            }
            NativeStopPhase::PostWitness => {
                let end = self.refresh_deadline.unwrap();
                if self.refresh_attempted && now >= end {
                    // Past the deadline the last staged sweep decides
                    // through the shared step, exactly like the
                    // blocking driver: an exact sweep still finishes,
                    // and only an inexact one reports the loss.
                    // ReadOn is unreachable past the deadline
                    // (the truth-table test pins it); it maps like the
                    // staging arm so the two sites share one shape.
                    let owed = self.staged_resight_owed || self.staged_decision_owed;
                    let (witness_exact, refresh_exact) =
                        self.staged_post_witness.unwrap_or((false, false));
                    let exact = terminal_pair_exact(witness_exact, refresh_exact);
                    let next = match terminal_refresh_step(exact, owed, true) {
                        TerminalRefreshStep::ReadOn => NativeStopPhase::PostWitness,
                        TerminalRefreshStep::FinishExact => NativeStopPhase::InfoDrain,
                        TerminalRefreshStep::RefreshLoss => NativeStopPhase::RefreshLoss,
                    };
                    self.enter(next, now);
                } else {
                    let batch = self
                        .lane
                        .capture
                        .read_witnesses(self.witness_window(now, slice_end, end, clock));
                    self.lane.loss_seen |= self.lane.tally.note_health(&batch);
                    self.refresh_attempted = true;
                    self.after_stage = NativeAfterStage::PostWitness {
                        witness_exact: batch.sweep_completed && !batch.sweep_gaps,
                        refresh_exact: batch.refresh_sweep_completed
                            && !batch.refresh_sweep_gaps
                            && !batch.files.waiting,
                    };
                    self.refresh_deadline = Some(self.file_wait.extend(
                        end,
                        batch.files.waiting,
                        clock.now(),
                        self.lane.windows.terminal_sweep_budget,
                    ));
                    self.pending = Some(NativeBatch::Witness(Box::new(batch)));
                    self.phase = NativeStopPhase::Stage;
                }
            }
            NativeStopPhase::RefreshLoss => {
                self.enter(NativeStopPhase::InfoDrain, now);
                let (witness_exact, refresh_exact) =
                    self.staged_post_witness.unwrap_or((false, false));
                host.note_refresh_loss(terminal_loss_message(
                    witness_exact,
                    refresh_exact,
                    self.lane.windows.terminal_sweep_budget,
                ));
            }
            NativeStopPhase::InfoDrain => {
                // NB1: the ticks' held INFO stages here, after the
                // terminal witnesses whose bindings the join resolves
                // against — never in the Held phase, where the
                // bindings are unsettled. One batch per step through
                // the Stage below, ahead of the terminal cut quanta.
                if let Some(info) = self.held_info.next() {
                    self.pending = Some(NativeBatch::Info(info));
                    self.after_stage = NativeAfterStage::InfoDrain {
                        done: false,
                        idle: false,
                    };
                    self.phase = NativeStopPhase::Stage;
                    return NativeStopProgress::Pending(self);
                }
                // Keymeta Task 7 (spec §17.4): the cooperative
                // terminal INFO cut — the shared classification with
                // the blocking stop, one quantum per step. Read
                // windows clamp to the stop slice and the phase
                // deadline, and the shared quantum gates its counter
                // reads on the same window, so an expired phase runs
                // zero native work; only the last quantum over settled
                // retirement marks terminal. The final quantum always
                // stages, even expired and incomplete, so the cut is
                // never skipped — unlike the provisional drains, its
                // batch carries the terminal outcome.
                let end = self.info_deadline.unwrap();
                let mut batch = self
                    .lane
                    .capture
                    .service_info(self.discovery_window(now, slice_end, end));
                let settled = info_cut_settled(
                    self.retired,
                    &self.poll_error,
                    self.lane.capture.cleanup().as_ref(),
                );
                let last = batch.complete || now >= end;
                if last {
                    batch.terminal = settled;
                    batch.retired = settled;
                }
                self.after_stage = NativeAfterStage::InfoDrain {
                    done: last,
                    idle: batch.records.is_empty(),
                };
                self.pending = Some(NativeBatch::Info(batch));
                self.phase = NativeStopPhase::Stage;
            }
            NativeStopPhase::Finish => {
                self.pending = Some(NativeBatch::Finish {
                    domain: self.lane.capture.domain(),
                });
                self.after_stage = NativeAfterStage::Finish;
                self.phase = NativeStopPhase::Stage;
            }
            NativeStopPhase::RetirementGap => {
                self.phase = NativeStopPhase::Summarize;
                let scrub = self.lane.capture.info_teardown();
                let detach_done = self.lane.capture.detach_completed();
                let retirement = classify_retirement(
                    detach_done,
                    self.retired,
                    self.poll_error.take(),
                    self.lane.capture.cleanup(),
                    &scrub,
                    self.retirement_budget,
                );
                if let Retirement::Unsettled(reason) = &retirement {
                    host.note_scope_gap(
                        "native capture retirement unsettled".into(),
                        format!("{reason}{}", retirement_gap_suffix(detach_done)),
                    );
                }
                self.retirement = Some(retirement);
            }
            NativeStopPhase::Summarize => {
                return NativeStopProgress::Stopped(Stopped {
                    events: self.events,
                    summary: LaneSummary {
                        retirement: self
                            .retirement
                            .take()
                            .expect("retirement was summarized once"),
                        backend: self.lane.capture.backend(),
                        passes: self.lane.passes,
                        attached: self.lane.attached,
                        failed: self.lane.failed,
                        lifecycle: self.lane.tally,
                        lifecycle_high_water_bytes: self.lane.lifecycle_high_water_bytes,
                        removal: self
                            .counting_ended
                            .map_or(Duration::ZERO, |ended| clock.now().duration_since(ended)),
                    },
                    capture: self.lane.capture,
                });
            }
        }
        NativeStopProgress::Pending(self)
    }
}
