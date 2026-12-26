//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/capture_tests.rs

use super::*;
use std::cell::Cell;

fn live_native(run: &RetainedClassicRun<ScriptedLane>) -> &NativeLane<ScriptedLane> {
    match run.native.as_ref().expect("the original native owner") {
        RetainedNative::Live(lane) => lane,
        RetainedNative::Stopping(_) | RetainedNative::Stopped(_) => {
            panic!("the running loop cannot start terminal I/O")
        }
    }
}

#[derive(Clone, Copy)]
enum Poll {
    Pending,
    Published,
    Fail,
}

/// One scripted driver step spent per `dispose_retained` call: a pending
/// commit poll, a finish begin, or a finish poll. `Fail` makes disposal
/// itself fail. The draining script models the owned publication's
/// completion; the loop never replays the failed callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DisposeStep {
    CommitPoll,
    FinishBegin,
    FinishPoll,
    Fail,
}

struct Driver {
    scene: Scene,
    control: Option<CollectionControl>,
    pending: bool,
    pending_on_collect: bool,
    pending_on_tick: Option<usize>,
    polls: VecDeque<Poll>,
    changes: Vec<bool>,
    stop: Rc<Cell<bool>>,
    stop_after_poll: Option<usize>,
    stop_after_tick: Option<usize>,
    stop_in_apply: bool,
    fail_finish: bool,
    stop_on_emission: bool,
    interval: Duration,
    collected_ptr: usize,
    report_ptr: usize,
    report_changed: bool,
    applies: usize,
    finishes: usize,
    emissions: usize,
    ticks: usize,
    native_domains: Vec<NativeDomainId>,
    host_stops: usize,
    suspended: usize,
    legacy_commits: usize,
    legacy_stops: usize,
    lane_stops: usize,
    dispose_script: VecDeque<DisposeStep>,
    dispose_armed: bool,
    dispose_calls: usize,
    dispose_commit_polls: usize,
    dispose_finish_begins: usize,
    dispose_finish_polls: usize,
    commit_failures: VecDeque<&'static str>,
    stop_in_collector: bool,
    /// Latch the stop while this 1-based scan's collection runs (the
    /// trailing-discard fixture): earlier scans apply normally.
    stop_on_scan: Option<usize>,
    /// Pids live at the lane stop (the stop-diff fixture): the
    /// terminal disclosure diffs these against enumeration memory.
    stopped_pids: Vec<u32>,
    /// Stop-time enumeration members that could not be listed (the
    /// stop-diff loss fixture).
    stop_lost: usize,
}

impl Driver {
    fn new(log: &Log, scoped: bool, polls: &[Poll]) -> Self {
        Self {
            scene: Scene::new(log),
            control: scoped.then(|| CollectionControl::new(None)),
            pending: false,
            pending_on_collect: false,
            pending_on_tick: None,
            polls: polls.iter().copied().collect(),
            changes: Vec::new(),
            stop: Rc::default(),
            stop_after_poll: None,
            stop_after_tick: None,
            stop_in_apply: false,
            fail_finish: false,
            stop_on_emission: true,
            interval: Duration::ZERO,
            collected_ptr: 0,
            report_ptr: 0,
            report_changed: false,
            applies: 0,
            finishes: 0,
            emissions: 0,
            ticks: 0,
            native_domains: Vec::new(),
            host_stops: 0,
            suspended: 0,
            legacy_commits: 0,
            legacy_stops: 0,
            lane_stops: 0,
            dispose_script: VecDeque::new(),
            dispose_armed: false,
            dispose_calls: 0,
            dispose_commit_polls: 0,
            dispose_finish_begins: 0,
            dispose_finish_polls: 0,
            commit_failures: VecDeque::new(),
            stop_in_collector: false,
            stop_on_scan: None,
            stopped_pids: Vec::new(),
            stop_lost: 0,
        }
    }

    /// Arm retained-block disposal with one scripted driver step per
    /// call. Unarmed drivers hold every block pending, as before.
    fn arm_dispose(&mut self, steps: &[DisposeStep]) {
        self.dispose_armed = true;
        self.dispose_script.extend(steps.iter().copied());
    }

    fn assert_retained(&self, outcome: &ClassicOutcome<ScriptedLane>) {
        assert!(outcome.stopped.is_none());
        assert!(outcome.zero_pass.is_none());
        let retained = outcome.retained.as_ref().expect("the same run is retained");
        assert_eq!(retained.discarded_collections, 0);
        let waits = retained_completion_tests::first_pass_waits(outcome);
        assert_eq!(retained.host_stopped, !waits);
        assert_eq!(self.host_stops, usize::from(!waits), "stopped at most once");
        assert_eq!(self.suspended, 1);
        assert_eq!(self.legacy_stops, 0, "no fresh semantic terminal sequence");
        assert_eq!(self.legacy_commits, 0, "no legacy terminal publication");
        let completed = retained.completed_passes as usize;
        assert_eq!(self.emissions, completed);
        let lane = live_native(retained);
        assert!(!lane.capture.stopping, "no new terminal drain");
        assert!(!entries(&self.scene.log).iter().any(|line| line == "drop"));
        match &retained.pass {
            RetainedPass::BeforeCollection => {
                assert_eq!(self.scene.scans, completed, "no next collector launched");
                assert_eq!(self.applies, completed, "no next report was created");
            }
            RetainedPass::Collected {
                collected,
                scan_now_ns,
            } => {
                assert!(*scan_now_ns > 0);
                let CollectedPass::Legacy(Ok(catalog)) = collected else {
                    panic!("the original catalog must remain owned");
                };
                assert_eq!(catalog.processes.as_ptr() as usize, self.collected_ptr);
                assert_eq!(self.scene.scans, completed + 1);
                assert_eq!(self.applies, completed);
            }
            RetainedPass::Applied { report, .. } => {
                assert_eq!(report.pending_refresh.as_ptr() as usize, self.report_ptr);
                assert_eq!(self.scene.scans, completed + 1);
                assert_eq!(self.applies, completed + 1);
            }
            RetainedPass::Terminal { .. } => {
                panic!("the running loop must retain the original pass")
            }
        }
    }
}

impl LaneHost<Pin> for Driver {
    fn begin_capture_coverage(&mut self, scope: CaptureScopeCoverage) {
        self.scene.begin_capture_coverage(scope);
    }
    fn abandon_capture_coverage(&mut self) {
        self.scene.abandon_capture_coverage();
    }
    fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, kind: ReceiptKind) {
        self.scene.note_extend_receipt(receipt, kind);
    }
    fn note_capture_custody(&mut self, custody: &ScopeCustody) {
        self.scene.note_capture_custody(custody);
    }
    fn take_target_delta(&mut self) -> TargetDelta {
        self.scene.take_target_delta()
    }
    fn capture_targets(&self) -> &dyn CaptureTargets {
        self.scene.capture_targets()
    }
    fn stage_native(
        &mut self,
        batch: NativeBatch,
        identity: &mut dyn NativeIdentity<Pin>,
        now_ns: u64,
    ) -> NativeReceipt {
        self.scene.stage_native(batch, identity, now_ns)
    }
    fn place_last_counts(&mut self, identity: &mut dyn NativeIdentity<Pin>) -> bool {
        self.scene.place_last_counts(identity)
    }
    fn end_capture_coverage(&mut self, at_ns: u64) {
        self.scene.end_capture_coverage(at_ns);
    }
    fn note_native_lane(&mut self) {
        self.scene.note_native_lane();
    }
    fn note_scope_gap(&mut self, subject: String, reason: String) {
        self.scene.note_scope_gap(subject, reason);
    }
    fn note_refresh_loss(&mut self, reason: String) {
        self.scene.note_refresh_loss(reason);
    }
    fn stop_coordinator(&mut self) {
        self.host_stops += 1;
        self.scene.coordinator.stop();
    }
    fn note_discarded_collection(&mut self, collected: &CollectedPass) {
        self.scene.coordinator.note_discarded_collection(collected);
    }
}

impl PassDriver<Pin> for Driver {
    type Host = Self;
    fn host(&mut self) -> &mut Self {
        self
    }
    fn collector(&mut self) -> CollectJob {
        self.scene.scans += 1;
        self.scene.note("collect");
        if self.stop_in_collector {
            self.stop.set(true);
        }
        if self.stop_on_scan == Some(self.scene.scans) {
            self.stop.set(true);
        }
        if self.pending_on_collect {
            self.pending = true;
        }
        let catalog = self.scene.catalog();
        self.collected_ptr = catalog.processes.as_ptr() as usize;
        CollectJob::Legacy {
            job: Box::new(move || Ok(catalog)),
            progress: scopekit_cgroup::walk::CollectionProgress::new(),
        }
    }
    fn collection_control(&self) -> Option<CollectionControl> {
        self.control.clone()
    }
    fn apply(
        &mut self,
        collected: CollectedPass,
        identity: &mut dyn NativeIdentity<Pin>,
        now_ns: u64,
    ) -> Result<PassReport> {
        let CollectedPass::Legacy(Ok(catalog)) = &collected else {
            panic!("the loop must apply its original successful collection");
        };
        assert_eq!(catalog.processes.as_ptr() as usize, self.collected_ptr);
        self.applies += 1;
        let mut report = self.scene.apply(collected, identity, now_ns)?;
        report.pending_refresh = vec![self.scene.caller(PID)];
        self.report_ptr = report.pending_refresh.as_ptr() as usize;
        self.report_changed = report.engine_changed;
        if self.stop_in_apply {
            self.stop.set(true);
        }
        Ok(report)
    }
    fn commit(&mut self, changed: bool) -> Result<()> {
        if let Some(text) = self.commit_failures.pop_front() {
            self.legacy_commits += 1;
            anyhow::bail!("{text}");
        }
        self.legacy_commits += 1;
        self.scene.commit(changed)
    }
    fn poll_commit(&mut self, changed: bool) -> Result<PassCommitProgress> {
        self.changes.push(changed);
        if self.stop_after_poll == Some(self.changes.len()) {
            self.stop.set(true);
        }
        match self.polls.pop_front().unwrap_or(Poll::Published) {
            Poll::Pending => {
                self.scene.note("poll:pending");
                self.pending = true;
                Ok(PassCommitProgress::Pending)
            }
            Poll::Published => {
                self.scene.note("poll:published");
                self.pending = false;
                self.scene.commit(changed)?;
                Ok(PassCommitProgress::Published)
            }
            Poll::Fail => {
                // A failure flag is no ownership or completion oracle.
                self.pending = false;
                Err(anyhow!("original publication failure"))
            }
        }
    }
    fn publication_pending(&self) -> bool {
        self.pending
    }
    fn finish_pass(&mut self, report: &mut PassReport) -> Result<()> {
        self.scene.note("finish");
        self.finishes += 1;
        assert_eq!(report.pending_refresh.as_ptr() as usize, self.report_ptr);
        report.scan_callers = 73;
        report.events.push(CallerEvent::Exited {
            id: self.scene.caller(PID),
            reason: "controlled scoped completion".into(),
        });
        if self.fail_finish {
            anyhow::bail!("completion failed after mutating the original report");
        }
        Ok(())
    }
    fn on_native_service(&mut self, capture: Option<&mut dyn CaptureLane<Pin>>) {
        self.scene.note("native-service");
        if let Some(capture) = capture {
            self.native_domains.push(capture.domain());
        }
    }
    fn on_tick(&mut self) {
        self.scene.note("tick");
        self.ticks += 1;
        if self.pending_on_tick == Some(self.ticks) {
            self.pending = true;
        }
        if self.stop_after_tick == Some(self.ticks) {
            self.stop.set(true);
        }
    }
    fn on_publication_suspended(&mut self) {
        self.suspended += 1;
    }
    fn dispose_retained<L>(
        &mut self,
        block: RetainedBlock,
        run: &mut RetainedClassicRun<L>,
        _budget: &mut RetainedWorkBudget,
    ) -> Result<BlockDisposition> {
        self.dispose_calls += 1;
        if block == RetainedBlock::Native && run.stop_cause.is_none() {
            // N1 without a sampled stop waits for the in-loop sample;
            // no scripted driver step is spent on the wait.
            return Ok(BlockDisposition::Pending);
        }
        if !self.dispose_armed {
            return Ok(BlockDisposition::Pending);
        }
        match self.dispose_script.pop_front() {
            Some(DisposeStep::CommitPoll) => self.dispose_commit_polls += 1,
            Some(DisposeStep::FinishBegin) => self.dispose_finish_begins += 1,
            Some(DisposeStep::FinishPoll) => self.dispose_finish_polls += 1,
            Some(DisposeStep::Fail) => anyhow::bail!("scripted dispose failure"),
            None => {}
        }
        // The scripted publication stays pending while steps remain and
        // completes as the script drains: one driver step per call, and
        // resolved only once nothing is pending.
        self.pending = !self.dispose_script.is_empty();
        if self.publication_pending() {
            Ok(BlockDisposition::Pending)
        } else {
            Ok(BlockDisposition::Resolved)
        }
    }
    fn on_stop_requested(&mut self) {
        self.legacy_stops += 1;
    }
    fn on_lane_stopped(&mut self) {
        self.lane_stops += 1;
        self.scene
            .coordinator
            .note_post_pass_newcomers(&self.stopped_pids, self.stop_lost);
    }
}

fn drive(
    driver: &mut Driver,
    lane: ScriptedLane,
    windows: LaneWindows,
) -> ClassicOutcome<ScriptedLane> {
    drive_initial(driver, lane, windows, None)
}

fn drive_initial(
    driver: &mut Driver,
    lane: ScriptedLane,
    windows: LaneWindows,
    initial_error: Option<anyhow::Error>,
) -> ClassicOutcome<ScriptedLane> {
    let started = NativeLane::start(lane, driver, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let stop = Rc::clone(&driver.stop);
    let stop = || stop.get();
    let clock = LoopClock {
        deadline: Some(Instant::now() + GATE_TIMEOUT),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: driver.interval,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    run_classic_finalizing(
        driver,
        Some(started),
        &clock,
        initial_error,
        &mut |driver, point| {
            if let Publish::Pass { report, .. } = point {
                assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
                if driver.control.is_some() {
                    assert_eq!(
                        report.scan_callers, 73,
                        "emit the completed original report"
                    );
                    assert_eq!(
                        report.events.iter().filter(|event| matches!(event,
                            CallerEvent::Exited { reason, .. } if reason == "controlled scoped completion"
                        )).count(),
                        1,
                        "emit the scoped completion event once"
                    );
                }
                driver.scene.note("emit");
                driver.emissions += 1;
                if driver.stop_on_emission {
                    driver.stop.set(true);
                }
            }
            Ok(())
        },
    )
}

#[test]
fn pending_before_apply_preserves_the_original_collection() {
    let log = Log::default();
    let mut driver = Driver::new(
        &log,
        false,
        &[Poll::Pending, Poll::Published, Poll::Published],
    );
    driver.pending_on_collect = true;
    let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
    assert!(outcome.error.is_none(), "{outcome:?}");
    assert!(outcome.retained.is_none());
    assert_eq!(
        (driver.scene.scans, driver.applies, driver.emissions),
        (1, 1, 1)
    );
    let ClassicCompletion::Finalized {
        stopped,
        error,
        zero_pass,
    } = outcome.into_completion().unwrap()
    else {
        panic!("the completed original run must finalize");
    };
    assert!(stopped.is_some() && error.is_none() && zero_pass.is_none());
    assert_eq!(driver.changes, [false, false, driver.report_changed]);
    assert_eq!(driver.ticks, 1);
    let log = entries(&log);
    assert!(
        log.iter()
            .position(|line| line == "poll:published")
            .unwrap()
            < log.iter().position(|line| line == "scan").unwrap()
    );
}

#[test]
fn both_scoped_commit_polls_finish_and_emit_once() {
    let log = Log::default();
    let mut driver = Driver::new(
        &log,
        true,
        &[
            Poll::Pending,
            Poll::Published,
            Poll::Pending,
            Poll::Published,
        ],
    );
    let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
    assert!(outcome.error.is_none(), "{outcome:?}");
    assert!(outcome.retained.is_none());
    assert_eq!(
        (
            driver.scene.scans,
            driver.applies,
            driver.finishes,
            driver.emissions
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(driver.changes, [driver.report_changed, false, false, false]);
    assert_eq!(outcome.stopped.unwrap().summary.passes, 1);
    let log = entries(&log);
    let published: Vec<usize> = log
        .iter()
        .enumerate()
        .filter_map(|(i, line)| (line == "poll:published").then_some(i))
        .collect();
    let finish = log.iter().position(|line| line == "finish").unwrap();
    let extend = log.iter().position(|line| line == "extend[0,1]").unwrap();
    let emit = log.iter().position(|line| line == "emit").unwrap();
    assert_eq!(
        log.iter()
            .filter(|line| line.starts_with("extend["))
            .count(),
        2
    );
    assert!(
        published[0] < finish && finish < extend && extend < published[1] && published[1] < emit,
        "{log:?}"
    );
}

#[test]
fn pending_service_keeps_the_same_native_owner_and_hold_bounds() {
    let log = Log::default();
    let mut driver = Driver::new(&log, false, &[Poll::Pending; 4]);
    driver.stop_after_tick = Some(3);
    let mut lane = ScriptedLane::new(&log);
    let domain = lane.domain;
    lane.records_per_service = 1;
    let windows = LaneWindows {
        discovery_records: 1,
        pass_quanta: 1,
        held_records: 3,
        held_batches: 2,
        ..windows()
    };
    let outcome = drive(&mut driver, lane, windows);
    driver.assert_retained(&outcome);
    assert_eq!(driver.ticks, 3);
    assert_eq!(driver.native_domains, [domain; 3]);
    let held = live_native(outcome.retained.as_ref().unwrap());
    assert_eq!((held.held.len(), held.held_records), (2, 2));
    assert_eq!(
        held.capture.services, 3,
        "one pass quantum and two held quanta"
    );
    let log = entries(&log);
    assert_eq!(
        log.iter().filter(|line| *line == "stage:lifecycle").count(),
        1,
        "pending service holds new inputs: {log:?}"
    );
    for (i, line) in log
        .iter()
        .enumerate()
        .filter(|(_, line)| *line == "native-service")
    {
        assert_eq!(
            log[i + 1],
            "tick",
            "service precedes each display tick: {line}"
        );
    }
}

#[test]
fn pending_cancellation_returns_original_collection_or_report() {
    for (before_apply, scoped, stop_in_apply, polls, phase) in [
        (true, true, false, vec![Poll::Pending], None),
        (
            false,
            false,
            false,
            vec![Poll::Pending],
            Some(AppliedPassPhase::FirstCommit),
        ),
        (
            false,
            false,
            true,
            vec![Poll::Pending],
            Some(AppliedPassPhase::FirstCommit),
        ),
        (
            false,
            true,
            false,
            vec![Poll::Published, Poll::Pending],
            Some(AppliedPassPhase::ScopedReceipts),
        ),
    ] {
        let log = Log::default();
        let mut driver = Driver::new(&log, scoped, &polls);
        driver.pending_on_collect = before_apply;
        driver.stop_in_apply = stop_in_apply;
        driver.stop_after_poll = Some(polls.len());
        let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
        driver.assert_retained(&outcome);
        assert!(outcome.error.is_none(), "{outcome:?}");
        let retained = outcome.retained.as_ref().unwrap();
        assert_eq!(retained.stop_cause, Some(ZeroPassCause::OperatorStop));
        assert!(retained.elapsed < GATE_TIMEOUT);
        if scoped {
            assert!(retained.control.as_ref().unwrap().check().is_err());
        }
        match (&retained.pass, phase) {
            (RetainedPass::Collected { .. }, None) => {}
            (RetainedPass::Applied { phase: actual, .. }, Some(want)) => {
                assert_eq!(*actual, want)
            }
            _ => panic!("cancellation changed the original owned phase"),
        }
    }
}

#[test]
fn pending_poll_failure_returns_original_collection_or_report() {
    for (before_apply, scoped, polls, phase) in [
        (true, false, vec![Poll::Fail], None),
        (
            false,
            false,
            vec![Poll::Fail],
            Some(AppliedPassPhase::FirstCommitAttempted),
        ),
        (
            false,
            false,
            vec![Poll::Pending, Poll::Fail],
            Some(AppliedPassPhase::FirstCommitAttempted),
        ),
        (
            false,
            true,
            vec![Poll::Published, Poll::Pending, Poll::Fail],
            Some(AppliedPassPhase::ScopedReceiptsAttempted),
        ),
    ] {
        let log = Log::default();
        let mut driver = Driver::new(&log, scoped, &polls);
        driver.pending_on_collect = before_apply;
        let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
        driver.assert_retained(&outcome);
        assert_eq!(
            outcome.error.as_ref().unwrap().to_string(),
            "original publication failure"
        );
        assert!(
            !driver.pending,
            "ownership does not depend on a cleared readiness flag"
        );
        match (&outcome.retained.as_ref().unwrap().pass, phase) {
            (RetainedPass::Collected { .. }, None) => {}
            (RetainedPass::Applied { phase: actual, .. }, Some(want)) => {
                assert_eq!(*actual, want)
            }
            _ => panic!("publication failure changed the original owned phase"),
        }
    }
}

#[test]
fn sync_defaults_preserve_commit_order() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let (stopped, _) = run(&mut scene, ScriptedLane::new(&log), 1);
    assert_eq!(stopped.summary.passes, 1);
    assert_eq!(scene.scans, 1);
    let mut expected: Vec<String> = STARTUP.map(String::from).to_vec();
    expected.extend(pass("extend[0,1]"));
    expected.extend(STOP.map(String::from));
    assert_eq!(entries(&log), expected);
}

#[test]
fn compat_adapter_preserves_retained_failure_ownership() {
    let log = Log::default();
    let mut driver = Driver::new(&log, false, &[Poll::Pending, Poll::Fail]);
    let lane = NativeLane::start(ScriptedLane::new(&log), &mut driver, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let stop = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() + GATE_TIMEOUT),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut outcome = match run_classic(&mut driver, Some(lane), &clock, &mut |_, _| Ok(())) {
        Err(outcome) => outcome,
        Ok(_) => panic!("compatibility adapter flattened the retained failure"),
    };
    driver.assert_retained(&outcome);
    // Even a malformed mixed outcome must return both owners intact.
    let other_log = Log::default();
    let mut other_scene = Scene::new(&other_log);
    let (stopped, _) = run(&mut other_scene, ScriptedLane::new(&other_log), 1);
    outcome.stopped = Some(stopped);
    let mut outcome = match outcome.into_completion() {
        Err(outcome) => outcome,
        Ok(_) => panic!("a stopped+retained outcome was accepted"),
    };
    assert!(outcome.stopped.is_some() && outcome.retained.is_some());
    assert!(!entries(&log).iter().any(|line| line == "drop"));
    assert!(!entries(&other_log).iter().any(|line| line == "drop"));
    let stopped = outcome.stopped.take().unwrap();
    let ClassicCompletion::Retained { run, error } = outcome.into_completion().unwrap() else {
        panic!("the complete original run must survive conversion");
    };
    assert!(run.native.is_some());
    assert_eq!(error.unwrap().to_string(), "original publication failure");
    drop(stopped);
}

#[test]
fn failed_scoped_completion_preserves_the_mutated_report_and_lane() {
    let log = Log::default();
    let mut driver = Driver::new(&log, true, &[Poll::Published]);
    driver.fail_finish = true;
    let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
    driver.assert_retained(&outcome);
    assert!(
        !driver.publication_pending(),
        "first publication already completed"
    );
    assert_eq!(
        (driver.changes.len(), driver.finishes, driver.emissions),
        (1, 1, 0)
    );
    let RetainedPass::Applied { report, phase } = &outcome.retained.as_ref().unwrap().pass else {
        panic!("the mutated original report must remain owned");
    };
    assert_eq!(*phase, AppliedPassPhase::ScopedCompletionFailed);
    assert_eq!(report.scan_callers, 73);
    assert_eq!(
        report
            .events
            .iter()
            .filter(|event| matches!(event,
                CallerEvent::Exited { reason, .. } if reason == "controlled scoped completion"
            ))
            .count(),
        1
    );
    assert_eq!(
        outcome.error.as_ref().unwrap().to_string(),
        "completion failed after mutating the original report"
    );
    assert_eq!(
        entries(&log)
            .iter()
            .filter(|line| line.starts_with("extend["))
            .count(),
        1,
        "only startup extends; no after-cgroup hook"
    );
}

#[test]
fn before_collection_publication_resolves_before_any_new_work() {
    for (between_passes, scoped, polls) in [
        (
            false,
            false,
            vec![Poll::Pending, Poll::Published, Poll::Published],
        ),
        (
            false,
            true,
            vec![
                Poll::Pending,
                Poll::Published,
                Poll::Published,
                Poll::Published,
            ],
        ),
        (
            true,
            false,
            vec![Poll::Published, Poll::Pending, Poll::Published],
        ),
        (
            true,
            true,
            vec![
                Poll::Published,
                Poll::Published,
                Poll::Pending,
                Poll::Published,
            ],
        ),
    ] {
        let log = Log::default();
        let mut driver = Driver::new(&log, scoped, &polls);
        driver.pending = !between_passes;
        if between_passes {
            driver.pending_on_tick = Some(1);
            driver.stop_on_emission = false;
            driver.interval = Duration::from_secs(60);
            // Complete the original between-pass publication, then stop
            // before a second physical pass can start.
            driver.stop_after_poll = Some(polls.len());
        }
        let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
        assert!(outcome.error.is_none(), "{outcome:?}");
        assert!(outcome.retained.is_none());
        assert_eq!(
            (driver.scene.scans, driver.applies, driver.emissions),
            (1, 1, 1)
        );
        assert_eq!(driver.changes.len(), polls.len());
        assert_eq!(driver.finishes, usize::from(scoped));
        assert_eq!(outcome.stopped.unwrap().summary.passes, 1);
        let log = entries(&log);
        let published: Vec<usize> = log
            .iter()
            .enumerate()
            .filter_map(|(i, line)| (line == "poll:published").then_some(i))
            .collect();
        if between_passes {
            let tick = log.iter().position(|line| line == "tick").unwrap();
            let last = *published.last().unwrap();
            assert!(tick < last);
            assert!(
                !log[tick + 1..last]
                    .iter()
                    .any(|line| line.starts_with("stage:")),
                "pending service must hold fresh native inputs: {log:?}"
            );
        } else {
            let collect = log.iter().position(|line| line == "collect").unwrap();
            assert!(
                published[0] < collect,
                "resolve the existing publication before collection: {log:?}"
            );
            assert_eq!(driver.changes[0..2], [false, false]);
        }
    }
}

#[test]
fn before_collection_stop_preserves_original_owners_and_accounting() {
    for scoped in [false, true] {
        for stop_before_poll in [false, true] {
            let log = Log::default();
            let mut driver = Driver::new(&log, scoped, &[Poll::Pending]);
            driver.pending = true;
            driver.stop.set(stop_before_poll);
            driver.stop_after_poll = Some(1);
            let lane = ScriptedLane::new(&log);
            let domain = lane.domain;
            let control = driver.control.clone();
            let outcome = drive(&mut driver, lane, windows());
            driver.assert_retained(&outcome);
            let run = outcome.retained.as_ref().unwrap();
            assert!(matches!(run.pass, RetainedPass::BeforeCollection));
            assert_eq!(run.completed_passes, 0);
            assert_eq!(run.stop_cause, Some(ZeroPassCause::OperatorStop));
            assert!(run.elapsed < GATE_TIMEOUT);
            assert_eq!(live_native(run).capture.domain, domain);
            assert_eq!((driver.collected_ptr, driver.report_ptr), (0, 0));
            assert_eq!(driver.changes.len(), usize::from(!stop_before_poll));
            assert!(driver.scene.staged_lifecycle.is_empty());
            if let Some(control) = control {
                assert!(control.check().is_err(), "same original cancellation latch");
                assert!(run.control.as_ref().unwrap().check().is_err());
            }
        }

        let log = Log::default();
        let polls = if scoped {
            vec![Poll::Published, Poll::Published, Poll::Pending]
        } else {
            vec![Poll::Published, Poll::Pending]
        };
        let mut driver = Driver::new(&log, scoped, &polls);
        driver.pending_on_tick = Some(1);
        driver.stop_after_tick = Some(2);
        driver.stop_on_emission = false;
        driver.interval = Duration::from_secs(60);
        let lane = ScriptedLane::new(&log);
        let domain = lane.domain;
        let outcome = drive(&mut driver, lane, windows());
        driver.assert_retained(&outcome);
        let run = outcome.retained.as_ref().unwrap();
        assert!(matches!(run.pass, RetainedPass::BeforeCollection));
        assert_eq!(
            run.completed_passes, 1,
            "the previous pass remains counted once"
        );
        assert_eq!(run.stop_cause, Some(ZeroPassCause::OperatorStop));
        assert_eq!(live_native(run).capture.domain, domain);
        assert_eq!(driver.ticks, 2);
        assert_eq!(driver.native_domains, [domain; 2]);
        assert_eq!(
            driver.scene.staged_lifecycle.len(),
            if scoped { 3 } else { 2 },
            "no new native staging after the first tick made publication pending"
        );
        assert_eq!(
            live_native(run).held.len(),
            1,
            "pending native service retains the next quantum instead"
        );
    }
}

#[test]
fn before_collection_error_preserves_original_owners_and_first_error() {
    for scoped in [false, true] {
        let log = Log::default();
        let mut driver = Driver::new(&log, scoped, &[Poll::Fail]);
        driver.pending = true;
        let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
        driver.assert_retained(&outcome);
        assert!(matches!(
            outcome.retained.as_ref().unwrap().pass,
            RetainedPass::BeforeCollection
        ));
        assert_eq!(
            outcome.error.as_ref().unwrap().to_string(),
            "original publication failure"
        );
        assert_eq!(driver.changes, [false]);
        assert_eq!((driver.collected_ptr, driver.report_ptr), (0, 0));

        for stopped in [false, true] {
            let log = Log::default();
            let mut driver = Driver::new(&log, scoped, &[Poll::Fail]);
            driver.pending = true;
            driver.stop.set(stopped);
            let outcome = drive_initial(
                &mut driver,
                ScriptedLane::new(&log),
                windows(),
                Some(anyhow!("original prologue failure")),
            );
            driver.assert_retained(&outcome);
            let run = outcome.retained.as_ref().unwrap();
            assert!(matches!(run.pass, RetainedPass::BeforeCollection));
            assert_eq!(
                outcome.error.as_ref().unwrap().to_string(),
                "original prologue failure"
            );
            assert!(
                driver.changes.is_empty(),
                "an initial error cannot start another poll"
            );
            assert_eq!(
                run.stop_cause,
                stopped.then_some(ZeroPassCause::OperatorStop)
            );
            assert!(
                !entries(&log)
                    .iter()
                    .any(|line| line == "gap:inventory capture failed"),
                "do not mutate the unfinished publication with a fresh failure gap"
            );
        }

        let log = Log::default();
        let polls = if scoped {
            vec![Poll::Published, Poll::Published, Poll::Fail]
        } else {
            vec![Poll::Published, Poll::Fail]
        };
        let mut driver = Driver::new(&log, scoped, &polls);
        driver.pending_on_tick = Some(1);
        driver.stop_on_emission = false;
        driver.interval = Duration::from_secs(60);
        let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
        driver.assert_retained(&outcome);
        let run = outcome.retained.as_ref().unwrap();
        assert!(matches!(run.pass, RetainedPass::BeforeCollection));
        assert_eq!(run.completed_passes, 1);
        assert_eq!(
            outcome.error.as_ref().unwrap().to_string(),
            "original publication failure"
        );
        assert_eq!(driver.changes.len(), polls.len());
        assert_eq!(driver.ticks, 1);
    }
}

#[path = "publication_progress_tests/retained_completion_tests.rs"]
mod retained_completion_tests;
