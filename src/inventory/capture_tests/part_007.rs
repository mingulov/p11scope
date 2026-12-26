
/// 2-C3: the terminal count refresh happens after `begin_stop`: stop keeps
/// reading (each read staged) until a refresh sweep completes without gaps,
/// so every witnessed row's count gets its last word.
#[test]
fn a_stop_refreshes_counts_after_begin_stop_until_exact() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Read 1 is the pass's; read 2 is the pre-stop terminal sweep; reads 3
    // and 4 (after begin_stop) leave the refresh incomplete and gappy, and
    // read 5 exacts it.
    lane.partial_refresh_reads.extend([3]);
    lane.gappy_refresh_reads.extend([4]);
    let count = |count| CountSpec {
        endpoint: 0,
        ticket: TICKET,
        exec: 1,
        count,
    };
    lane.refreshes
        .extend([vec![], vec![], vec![count(9)], vec![count(12)], vec![]]);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert_eq!(stopped.capture.read_stamps.len(), 5);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let after: Vec<&str> = log[stopped_at..]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry == "read" || *entry == "stage:witness")
        .collect();
    assert_eq!(
        after,
        [
            "read",
            "stage:witness",
            "read",
            "stage:witness",
            "read",
            "stage:witness"
        ]
    );
    assert_eq!(scene.staged_counts, [0, 0, 1, 1, 0]);
}

/// The count of a row is told complete through the last whole reading of all
/// counters before the counting ends, so both stops read on until there is one,
/// and then they place all the counts it brought.
#[test]
fn both_stops_read_all_counters_before_the_counting_ends() {
    for phased in [false, true] {
        let log = Log::default();
        let mut host = ContinuationHost::new(&log, Vec::new());
        let mut lane = ScriptedLane::new(&log);
        // Read 1 is the pass's; the first one of the stop is incomplete.
        lane.partial_refresh_reads.insert(2);
        let mut started = NativeLane::start(lane, &mut host, windows(), None)
            .map_err(|(_, reason)| reason)
            .unwrap();
        started.after_pass(&mut host);
        if phased {
            let mut stop = started
                .into_finite_stop(NativeStopDisposition::Completed, None)
                .ok()
                .expect("a completed pass admits the phased stop");
            let clock = LoopClock {
                deadline: None,
                stop: &|| false,
                second_stop: &|| false,
                now: &Instant::now,
                interval: Duration::ZERO,
                tick: Duration::from_millis(1),
                collection_tick: Duration::ZERO,
            };
            loop {
                let now = Instant::now();
                match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
                    NativeStopProgress::Pending(next) => stop = next,
                    NativeStopProgress::Stopped(_) => break,
                }
            }
        } else {
            let _ = started.stop(&mut host, &|| false);
        }
        let log = entries(&log);
        let ended = log.iter().position(|entry| entry == "begin_stop").unwrap();
        let reads = log[..ended].iter().filter(|entry| *entry == "read").count();
        assert_eq!(reads, 3, "phased {phased}: {log:?}");
        assert_eq!(host.last_counts, 0, "phased {phased}");
    }
}

/// The terminal witness is exact only with its first-sight sweep: a
/// post-stop read whose refresh is exact but whose witness stops
/// mid-sweep reads on instead of finishing, so a key inserted behind
/// the pre-stop cursor is enrolled by the restarted traversal.
#[test]
fn a_stop_with_an_incomplete_witness_sweep_reads_past_the_first_exact_refresh() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Read 1 is the pass's; read 2 is the pre-stop terminal sweep; read 3
    // (after begin_stop) has an exact refresh but an incomplete witness,
    // and read 4 exacts both.
    lane.partial_reads.extend([3]);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert_eq!(stopped.capture.read_stamps.len(), 4);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let after: Vec<&str> = log[stopped_at..]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry == "read" || *entry == "stage:witness")
        .collect();
    assert_eq!(
        after,
        ["read", "stage:witness", "read", "stage:witness"],
        "the witness-incomplete read stages and the next exact read finishes"
    );
}

/// A post-stop read whose witness completes with gaps reads on
/// like an incomplete one: only a gap-free first-sight sweep is exact.
#[test]
fn a_stop_with_a_gappy_witness_sweep_reads_past_the_first_exact_refresh() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Read 3 (after begin_stop) completes with witness gaps while its
    // refresh is exact; read 4 exacts both.
    lane.gappy_reads.extend([3]);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert_eq!(stopped.capture.read_stamps.len(), 4);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let after: Vec<&str> = log[stopped_at..]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry == "read" || *entry == "stage:witness")
        .collect();
    assert_eq!(
        after,
        ["read", "stage:witness", "read", "stage:witness"],
        "the gappy read stages and the next exact read finishes"
    );
}

/// When the terminal witness budget expires without a gap-free
/// first-sight sweep, the stop reports the incomplete witness: callers
/// first used just before stop may be missing, never silently exact.
#[test]
fn a_terminal_witness_that_never_completes_is_reported() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    lane.partial_reads.extend(3..=300);
    lane.read_delay = Duration::from_millis(10);
    let _ = run(&mut scene, lane, 1);
    let log = entries(&log);
    let losses: Vec<&str> = log
        .iter()
        .filter(|entry| entry.starts_with("refresh-loss:"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        losses,
        [
            "refresh-loss:terminal witness sweep incomplete: no gap-free first-sight sweep completed \
          within 500 ms after stop began; callers first used just before stop may be missing"
        ],
        "the stop reports its incomplete terminal witness exactly once: {log:?}"
    );
    assert!(
        matches!(scene.coverage(), UseCoverage::Counted { lossy: true, .. }),
        "the incomplete terminal witness demotes the retained count: {:?}",
        scene.coverage()
    );
}

/// A witness sweep that completes with gaps is not exact either: the
/// stop reads on (bounded) and reports when no gap-free first-sight
/// sweep lands.
#[test]
fn a_terminal_witness_with_gaps_is_reported() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    lane.gappy_reads.extend(3..=300);
    lane.read_delay = Duration::from_millis(10);
    let _ = run(&mut scene, lane, 1);
    let log = entries(&log);
    let losses: Vec<&str> = log
        .iter()
        .filter(|entry| entry.starts_with("refresh-loss:"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        losses,
        [
            "refresh-loss:terminal witness sweep incomplete: no gap-free first-sight sweep completed \
          within 500 ms after stop began; callers first used just before stop may be missing"
        ],
        "the stop reports its gappy terminal witness exactly once: {log:?}"
    );
    assert!(
        matches!(scene.coverage(), UseCoverage::Counted { lossy: true, .. }),
        "the gappy terminal witness demotes the retained count: {:?}",
        scene.coverage()
    );
}

/// Both terminal sweeps inexact in the same read is a counted, named
/// gap, never exact: the loss names the refresh sweep and carries the
/// first-sight clause.
#[test]
fn a_terminal_sweep_with_both_traversals_inexact_is_reported() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    lane.partial_reads.extend(3..=300);
    lane.partial_refresh_reads.extend(3..=300);
    lane.read_delay = Duration::from_millis(10);
    let _ = run(&mut scene, lane, 1);
    let log = entries(&log);
    let losses: Vec<&str> = log
        .iter()
        .filter(|entry| entry.starts_with("refresh-loss:"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        losses,
        [
            "refresh-loss:terminal count refresh incomplete: no gap-free count-refresh sweep completed \
          within 500 ms after stop began; witnessed counts keep their last read as a lower bound; \
          the first-sight sweep was also incomplete"
        ],
        "the stop reports its both-inexact terminal sweep exactly once: {log:?}"
    );
    assert!(
        matches!(scene.coverage(), UseCoverage::Counted { lossy: true, .. }),
        "the both-inexact terminal sweep demotes the retained count: {:?}",
        scene.coverage()
    );
}

/// 2-C3: the terminal refresh is bounded: a refresh that never completes
/// stops reading at the budget and the stop goes on.
#[test]
fn a_terminal_refresh_that_never_completes_is_bounded() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // 10 ms reads, partial up to read 300: the 500 ms budget allows ~50.
    lane.partial_refresh_reads.extend(3..=300);
    lane.read_delay = Duration::from_millis(10);
    let (stopped, _) = run(&mut scene, lane, 1);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let reads = log[stopped_at..]
        .iter()
        .filter(|entry| *entry == "read")
        .count();
    assert!((1..150).contains(&reads), "{reads}");
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
}

/// P1-4: when the terminal refresh budget expires without a gap-free
/// sweep, the stop reports the incomplete refresh: witnessed counts
/// keep their last read as a lower bound, never a fresh terminal word.
/// P1-5 terminal-first: the retained count demotes to lossy, so the
/// terminal observation withholds quiet (a scope gap alone would leave
/// the edge loss-free).
#[test]
fn a_terminal_refresh_that_never_completes_is_reported() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    lane.partial_refresh_reads.extend(3..=300);
    lane.read_delay = Duration::from_millis(10);
    let _ = run(&mut scene, lane, 1);
    let log = entries(&log);
    assert!(
        log.iter()
            .any(|entry| entry.contains("terminal count refresh incomplete")),
        "the stop reports its incomplete terminal refresh: {log:?}"
    );
    assert!(
        matches!(scene.coverage(), UseCoverage::Counted { lossy: true, .. }),
        "the incomplete terminal refresh demotes the retained count: {:?}",
        scene.coverage()
    );
}

/// The terminal exact refresh waits for owed re-sight work: an exact
/// post-stop sweep that stages a row the scene never admitted leaves a
/// re-sight attempt owed, so the stop reads on within its budget
/// instead of finishing at once — the finish files only work the
/// continuations actually attempted.
#[test]
fn a_stop_with_owed_resight_work_reads_past_the_first_exact_refresh() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Read 1 is the pass's; read 2 is the pre-stop terminal sweep;
    // read 3 (after begin_stop) is exact and stages a row for a tgid
    // the scene never admitted, so its re-sight attempt is still
    // owed when the exact sweep lands.
    lane.reads.extend([
        vec![],
        vec![],
        vec![RowSpec {
            endpoint: 0,
            tgid: 4242,
            ticket: TICKET,
        }],
    ]);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert_eq!(stopped.capture.read_stamps.len(), 4);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let after: Vec<&str> = log[stopped_at..]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry == "read" || *entry == "stage:witness")
        .collect();
    assert_eq!(
        after,
        ["read", "stage:witness", "read", "stage:witness"],
        "the exact read stages the row and the continuation attempts it"
    );
}

/// A host serving canned native receipts: post-stop witness receipts
/// report `decision_owed` from the scripted queue (exhausted, or
/// pre-stop: clear), so the stop-gate twins drive the continuation
/// without a hot scene. (The binder's genuine reporting is pinned at
/// the coordinator level; these twins pin that each driver honors the
/// receipt.)
struct ContinuationHost {
    log: Log,
    set: InventoryAttachSet,
    delta: TargetDelta,
    stopped: bool,
    owed: VecDeque<bool>,
    owed_always: bool,
    finishes: usize,
    refresh_losses: Vec<String>,
    scope_gaps: Vec<String>,
    /// Steps the placing of the last counts still needs.
    last_counts: usize,
}

impl ContinuationHost {
    fn new(log: &Log, owed: Vec<bool>) -> Self {
        Self {
            log: Rc::clone(log),
            set: InventoryAttachSet::new(InventoryBudget::new(32768, 32768 * 8).unwrap()),
            delta: fabricated_delta(0),
            stopped: false,
            owed: owed.into(),
            owed_always: false,
            finishes: 0,
            refresh_losses: Vec::new(),
            scope_gaps: Vec::new(),
            last_counts: 3,
        }
    }

    fn note(&self, entry: impl Into<String>) {
        self.log.borrow_mut().push(entry.into());
    }
}

impl LaneHost<Pin> for ContinuationHost {
    fn begin_capture_coverage(&mut self, _scope: CaptureScopeCoverage) {}
    fn abandon_capture_coverage(&mut self) {}
    fn note_extend_receipt(&mut self, _receipt: &ExtendReceipt, _kind: ReceiptKind) {}
    fn note_capture_custody(&mut self, _custody: &ScopeCustody) {}
    fn place_last_counts(&mut self, _identity: &mut dyn NativeIdentity<Pin>) -> bool {
        assert!(!self.stopped, "nothing is placed after the counting ended");
        self.last_counts = self.last_counts.saturating_sub(1);
        self.last_counts > 0
    }
    fn take_target_delta(&mut self) -> TargetDelta {
        std::mem::take(&mut self.delta)
    }
    fn capture_targets(&self) -> &dyn CaptureTargets {
        &self.set
    }
    fn stage_native(
        &mut self,
        batch: NativeBatch,
        _identity: &mut dyn NativeIdentity<Pin>,
        _now_ns: u64,
    ) -> NativeReceipt {
        self.note(match &batch {
            NativeBatch::Witness(_) => "stage:witness",
            NativeBatch::Lifecycle(_) => "stage:lifecycle",
            NativeBatch::Finish { .. } => "stage:finish",
            NativeBatch::Semantic(_) => "stage:semantic",
            NativeBatch::Info(_) => "stage:info",
        });
        if matches!(batch, NativeBatch::Finish { .. }) {
            self.finishes += 1;
        }
        let decision_owed = if matches!(batch, NativeBatch::Witness(_)) && self.stopped {
            self.owed_always || self.owed.pop_front().unwrap_or(false)
        } else {
            false
        };
        NativeReceipt {
            decision_owed,
            ..NativeReceipt::default()
        }
    }
    fn end_capture_coverage(&mut self, _at_ns: u64) {
        self.stopped = true;
    }
    fn note_native_lane(&mut self) {}
    fn note_scope_gap(&mut self, subject: String, _reason: String) {
        self.scope_gaps.push(subject);
    }
    fn note_refresh_loss(&mut self, reason: String) {
        self.note("refresh-loss");
        self.refresh_losses.push(reason);
    }
}

/// The shared terminal-refresh decision: the full truth table over
/// exactness, owed continuation and deadline expiry.
#[test]
fn the_shared_terminal_refresh_step_finishes_only_past_continuation() {
    use TerminalRefreshStep::{FinishExact, ReadOn, RefreshLoss};
    for (exact, owed, expired, expected) in [
        (true, false, false, FinishExact),
        (true, false, true, FinishExact),
        (true, true, false, ReadOn),
        (true, true, true, FinishExact),
        (false, false, false, ReadOn),
        (false, false, true, RefreshLoss),
        (false, true, false, ReadOn),
        (false, true, true, RefreshLoss),
    ] {
        assert_eq!(
            terminal_refresh_step(exact, owed, expired),
            expected,
            "exact={exact} owed={owed} expired={expired}"
        );
    }
}

/// The blocking stop reads past an exact refresh while a covered exit
/// decision is owed: the first exact post-stop read reports its held
/// decision, so the stop reads on for the budgeted retry instead of
/// finishing at once.
#[test]
fn a_stop_with_an_owed_exit_decision_reads_past_the_first_exact_refresh() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, vec![true]);
    let lane = ScriptedLane::new(&log);
    let mut started = NativeLane::start(lane, &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let _ = started.stop(&mut host, &|| false);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let after: Vec<&str> = log[stopped_at..]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry == "read" || *entry == "stage:witness")
        .collect();
    assert_eq!(
        after,
        ["read", "stage:witness", "read", "stage:witness"],
        "the exact read reports the held decision and the retry runs: {after:?}"
    );
    assert_eq!(host.finishes, 1, "the retry finishes the domain");
    assert!(
        host.refresh_losses.is_empty(),
        "an exact refresh never reports a loss: {:?}",
        host.refresh_losses
    );
}

/// The phased stop honors the same continuation: its terminal refresh
/// reads past the first exact sweep while a covered exit decision is
/// owed, through the shared step function.
#[test]
fn a_phased_stop_with_an_owed_exit_decision_reads_past_the_first_exact_refresh() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, vec![true]);
    let lane = ScriptedLane::new(&log);
    let mut started = NativeLane::start(lane, &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let mut stop = started
        .into_finite_stop(NativeStopDisposition::Completed, None)
        .ok()
        .expect("a completed pass admits the phased stop");
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::ZERO,
    };
    loop {
        let now = Instant::now();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(_) => break,
        }
    }
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let after: Vec<&str> = log[stopped_at..]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry == "read" || *entry == "stage:witness")
        .collect();
    assert_eq!(
        after,
        ["read", "stage:witness", "read", "stage:witness"],
        "the exact read reports the held decision and the retry runs: {after:?}"
    );
    assert_eq!(host.finishes, 1, "the retry finishes the domain");
    assert!(
        host.refresh_losses.is_empty(),
        "an exact refresh never reports a loss: {:?}",
        host.refresh_losses
    );
}

/// An owed exit decision past its deadline finishes exact: the stop
/// reads on past the first exact refresh within its budget, then
/// finishes without a refresh-loss misreport.
#[test]
fn a_stop_with_an_owed_exit_decision_past_its_deadline_finishes_exact() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    host.owed_always = true;
    let mut lane = ScriptedLane::new(&log);
    lane.read_delay = Duration::from_millis(10);
    let bounded = LaneWindows {
        terminal_sweep_budget: Duration::from_millis(50),
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut host, bounded, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let _ = started.stop(&mut host, &|| false);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let reads = log[stopped_at..]
        .iter()
        .filter(|entry| *entry == "read")
        .count();
    assert!(
        reads >= 2,
        "the stop reads on past the first exact refresh: {reads}"
    );
    assert_eq!(host.finishes, 1, "the deadline finishes the domain");
    assert!(
        host.refresh_losses.is_empty(),
        "an exact refresh never reports a loss: {:?}",
        host.refresh_losses
    );
}

/// A phased stop with an owed exit decision past its deadline
/// finishes exact: like the blocking driver, the deadline re-entry
/// consults the last staged sweep through the shared step instead of
/// misreporting a refresh loss after exact sweeps, and takes the held rows.
#[test]
fn a_phased_stop_with_an_owed_exit_decision_past_its_deadline_finishes_exact() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    host.owed_always = true;
    let mut lane = ScriptedLane::new(&log);
    lane.read_delay = Duration::from_millis(10);
    lane.info_ring_cap = Some(400);
    let bounded = LaneWindows {
        terminal_sweep_budget: Duration::from_millis(50),
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut host, bounded, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    started.capture.arrive_info(30);
    started.collecting_tick(true);
    assert_eq!(started.held_info.len(), 1, "a tick holds the rows");
    let mut stop = started
        .into_finite_stop(NativeStopDisposition::Completed, None)
        .ok()
        .expect("a completed pass admits the phased stop");
    // Scripted stop clock: every step decides under the fixture's
    // time, never the wall clock, so the run proves the expiry arm
    // ran however slow the host is.
    let t0 = Instant::now();
    let scripted = std::cell::Cell::new(t0);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop: &|| false,
        now: &|| scripted.get(),
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::ZERO,
    };
    let mut advanced = false;
    loop {
        let now = scripted.get();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => {
                stop = next;
                // Advance past the deadline after the first
                // terminal-refresh staging (past begin_stop:
                // pass-time and terminal stages do not count): the
                // cooperative driver then observes the expired
                // deadline on its next step, like a real retained
                // run that yields between steps.
                if !advanced {
                    let logged = entries(&log);
                    if let Some(stopped_at) = logged.iter().position(|entry| entry == "begin_stop")
                    {
                        let refresh_stages = logged[stopped_at..]
                            .iter()
                            .filter(|entry| *entry == "stage:witness")
                            .count();
                        if refresh_stages >= 1 {
                            // The staging decided under a pre-deadline
                            // clock, so its Stage arm must have yielded
                            // ReadOn: the expiry arm below is the only
                            // decider this run can reach.
                            assert!(
                                matches!(stop.phase, NativeStopPhase::PostWitness),
                                "the first staging reads on for the expiry arm"
                            );
                            scripted.set(t0 + Duration::from_millis(100));
                            advanced = true;
                        }
                    }
                }
            }
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert!(advanced, "the run staged its terminal refresh");
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let reads = log[stopped_at..]
        .iter()
        .filter(|entry| *entry == "read")
        .count();
    assert_eq!(
        reads, 1,
        "one exact refresh stages, then the deadline re-entry decides: {reads}"
    );
    assert_eq!(host.finishes, 1, "the deadline finishes the domain");
    // The library, token and key-size rows a tick held are taken before the
    // domain ends, then the last cut: a finish without them loses both unsaid.
    let info: Vec<_> = log[stopped_at..]
        .iter()
        .filter(|entry| *entry == "stage:info" || *entry == "stage:finish")
        .collect();
    assert_eq!(info, ["stage:info", "stage:info", "stage:finish"]);
    assert!(
        host.refresh_losses.is_empty(),
        "an exact refresh never reports a loss: {:?}",
        host.refresh_losses
    );
}

/// A phased stop past its deadline still reports the loss when no
/// refresh sweep completed gap-free: the deadline re-entry finishes
/// only on a genuinely exact last sweep.
#[test]
fn a_phased_stop_with_no_exact_refresh_past_its_deadline_reports_the_loss() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    host.owed_always = true;
    let mut lane = ScriptedLane::new(&log);
    lane.read_delay = Duration::from_millis(10);
    lane.post_stop_partial_refresh = true;
    let bounded = LaneWindows {
        terminal_sweep_budget: Duration::from_millis(50),
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut host, bounded, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let mut stop = started
        .into_finite_stop(NativeStopDisposition::Completed, None)
        .ok()
        .expect("a completed pass admits the phased stop");
    // Scripted stop clock, like the exact twin: the loss below is
    // the deadline re-entry's, never a read-straddling race, however
    // slow the host is.
    let t0 = Instant::now();
    let scripted = std::cell::Cell::new(t0);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop: &|| false,
        now: &|| scripted.get(),
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::ZERO,
    };
    let mut advanced = false;
    loop {
        let now = scripted.get();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => {
                stop = next;
                // Advance past the deadline after the first
                // terminal-refresh staging, like the exact twin.
                if !advanced {
                    let logged = entries(&log);
                    if let Some(stopped_at) = logged.iter().position(|entry| entry == "begin_stop")
                    {
                        let refresh_stages = logged[stopped_at..]
                            .iter()
                            .filter(|entry| *entry == "stage:witness")
                            .count();
                        if refresh_stages >= 1 {
                            assert!(
                                matches!(stop.phase, NativeStopPhase::PostWitness),
                                "the first staging reads on for the expiry arm"
                            );
                            scripted.set(t0 + Duration::from_millis(100));
                            advanced = true;
                        }
                    }
                }
            }
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert!(advanced, "the run staged its terminal refresh");
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let reads = log[stopped_at..]
        .iter()
        .filter(|entry| *entry == "read")
        .count();
    assert_eq!(
        reads, 1,
        "one inexact refresh stages, then the deadline re-entry decides: {reads}"
    );
    assert_eq!(host.finishes, 1, "the deadline finishes the domain");
    assert_eq!(
        host.refresh_losses.len(),
        1,
        "an inexact refresh reports its loss exactly once: {:?}",
        host.refresh_losses
    );
}

/// A phased stop with no exact witness past its deadline still reports
/// the loss: the deadline re-entry finishes only on a genuinely exact
/// last sweep, witness and refresh alike.
#[test]
fn a_phased_stop_with_no_exact_witness_past_its_deadline_reports_the_loss() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    let mut lane = ScriptedLane::new(&log);
    lane.read_delay = Duration::from_millis(10);
    // Pre-stop sweeps stay exact, so the stop reaches its terminal
    // phase; every post-stop read stays witness-inexact.
    lane.post_stop_partial_witness = true;
    let bounded = LaneWindows {
        terminal_sweep_budget: Duration::from_millis(50),
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut host, bounded, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let mut stop = started
        .into_finite_stop(NativeStopDisposition::Completed, None)
        .ok()
        .expect("a completed pass admits the phased stop");
    let t0 = Instant::now();
    let scripted = std::cell::Cell::new(t0);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop: &|| false,
        now: &|| scripted.get(),
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::ZERO,
    };
    let mut advanced = false;
    loop {
        let now = scripted.get();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => {
                stop = next;
                if !advanced {
                    let logged = entries(&log);
                    if let Some(stopped_at) = logged.iter().position(|entry| entry == "begin_stop")
                    {
                        let refresh_stages = logged[stopped_at..]
                            .iter()
                            .filter(|entry| *entry == "stage:witness")
                            .count();
                        if refresh_stages >= 1 {
                            assert!(
                                matches!(stop.phase, NativeStopPhase::PostWitness),
                                "the first staging reads on for the expiry arm"
                            );
                            scripted.set(t0 + Duration::from_millis(100));
                            advanced = true;
                        }
                    }
                }
            }
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert!(advanced, "the run staged its terminal witness");
    assert_eq!(
        host.refresh_losses,
        [
            "terminal witness sweep incomplete: no gap-free first-sight sweep completed within 50 ms \
          after stop began; callers first used just before stop may be missing"
        ],
        "an inexact witness reports its loss exactly once: {:?}",
        host.refresh_losses
    );
}

/// A phased stop with no exact sweep of either traversal past its
/// deadline reports the both-inexact loss: the deadline re-entry names
/// the refresh sweep and carries the first-sight clause.
#[test]
fn a_phased_stop_with_both_traversals_inexact_reports_the_loss() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    let mut lane = ScriptedLane::new(&log);
    lane.read_delay = Duration::from_millis(10);
    // Pre-stop sweeps stay exact; every post-stop read stays inexact in
    // both traversals.
    lane.post_stop_partial_witness = true;
    lane.post_stop_partial_refresh = true;
    let bounded = LaneWindows {
        terminal_sweep_budget: Duration::from_millis(50),
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut host, bounded, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let mut stop = started
        .into_finite_stop(NativeStopDisposition::Completed, None)
        .ok()
        .expect("a completed pass admits the phased stop");
    let t0 = Instant::now();
    let scripted = std::cell::Cell::new(t0);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop: &|| false,
        now: &|| scripted.get(),
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::ZERO,
    };
    let mut advanced = false;
    loop {
        let now = scripted.get();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => {
                stop = next;
                if !advanced {
                    let logged = entries(&log);
                    if let Some(stopped_at) = logged.iter().position(|entry| entry == "begin_stop")
                    {
                        let refresh_stages = logged[stopped_at..]
                            .iter()
                            .filter(|entry| *entry == "stage:witness")
                            .count();
                        if refresh_stages >= 1 {
                            assert!(
                                matches!(stop.phase, NativeStopPhase::PostWitness),
                                "the first staging reads on for the expiry arm"
                            );
                            scripted.set(t0 + Duration::from_millis(100));
                            advanced = true;
                        }
                    }
                }
            }
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert!(advanced, "the run staged its terminal sweep");
    assert_eq!(
        host.refresh_losses,
        [
            "terminal count refresh incomplete: no gap-free count-refresh sweep completed within 50 ms \
          after stop began; witnessed counts keep their last read as a lower bound; the \
          first-sight sweep was also incomplete"
        ],
        "a both-inexact sweep reports its loss exactly once: {:?}",
        host.refresh_losses
    );
}

/// A lane whose ring still holds records after the last witness read: the
/// retirement drain cannot finish before the stop budget ends.
fn lane_with_an_endless_retirement_drain(log: &Log) -> (ScriptedLane, LaneWindows) {
    let mut lane = ScriptedLane::new(log);
    // One read in the pass and the terminal one precede the retirement drain.
    lane.undrained_after_reads = Some((2, usize::MAX));
    let bounded = LaneWindows {
        retirement_base: Duration::from_millis(20),
        retirement_per_link: Duration::ZERO,
        ..windows()
    };
    (lane, bounded)
}

/// The blocking stop names a retirement drain its deadline cut.
#[test]
fn a_stop_names_a_lifecycle_drain_cut_by_its_deadline() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    let (lane, bounded) = lane_with_an_endless_retirement_drain(&log);
    let mut started = NativeLane::start(lane, &mut host, bounded, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let _ = started.stop(&mut host, &|| false);
    assert_eq!(host.scope_gaps, [TERMINAL_DRAIN_CUT_SUBJECT]);
}

/// The phased stop names the same cut.
#[test]
fn a_phased_stop_names_a_lifecycle_drain_cut_by_its_deadline() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    let (lane, bounded) = lane_with_an_endless_retirement_drain(&log);
    let mut started = NativeLane::start(lane, &mut host, bounded, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let mut stop = started
        .into_finite_stop(NativeStopDisposition::Completed, None)
        .ok()
        .expect("a completed pass admits the phased stop");
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::ZERO,
    };
    loop {
        let now = Instant::now();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert_eq!(host.scope_gaps, [TERMINAL_DRAIN_CUT_SUBJECT]);
}
