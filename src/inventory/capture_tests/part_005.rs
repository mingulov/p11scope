
/// The stop notes the lane backlog still deferred when it lands — and
/// nothing else: the host delta stays untouched (no target delta is
/// taken after the stop). The backlog forms through a real pass (512
/// attached, 88 deferred). The scripted host reports two resumed
/// credits before empty, and the blocking stop drains every credit —
/// note, drain, drain, drain, then the coverage end — instead of
/// stopping after one credit.
#[test]
fn stop_notes_the_lane_backlog_without_taking_the_host_delta() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(600));
    host.drain_true_remaining = 2;
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (512, 88));
    host.delta = fabricated_delta(3);
    lane.stop(&mut host, &|| false);
    assert_eq!(
        host.stop_backlogs.len(),
        1,
        "one terminal note per stop: {:?}",
        host.stop_backlogs
            .iter()
            .map(|backlog| backlog.endpoints.len())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        host.stop_backlogs[0]
            .endpoints
            .iter()
            .map(|endpoint| endpoint.id.0)
            .collect::<Vec<_>>(),
        (512..600).collect::<Vec<_>>(),
        "the pass-deferred lane backlog only"
    );
    assert_eq!(
        host.delta.endpoints.len(),
        3,
        "the host delta stays untouched: no take after the stop"
    );
    assert_eq!(
        host.drain_calls, 3,
        "two resumed credits plus the empty check"
    );
    assert_eq!(
        host.order,
        vec![
            "note_stop_backlog",
            "drain_stop_backlog",
            "drain_stop_backlog",
            "drain_stop_backlog",
            "end_capture_coverage",
        ],
        "the final false drain precedes the coverage end"
    );
}

/// The blocking stop folds tick-produced INFO counts and a multi-credit
/// backlog together: a real pass defers hundreds of endpoints, one tick
/// reports INFO counts, and the blocking stop forwards the receipt and
/// drains every credit before the coverage ends. The lane stops against
/// a coordinator that missed the pass receipts (host switch through
/// public methods only — no private lane state is mutated), the only
/// way to give a real coordinator an unfolded backlog: every same-host
/// backlog is receipt-covered by construction (see the receipt-covered
/// invariant note in the inventory schema).
#[test]
fn blocking_stop_folds_tick_info_and_multi_credit_backlog() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(1200));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (512, 688));
    lane.capture.extend_info = ScriptedExtendInfo {
        deferred: 3,
        refused_hazard: 2,
        revoked: 5,
        revoke_failed: 1,
    };
    lane.tick(&mut host);
    lane.capture.extend_info = ScriptedExtendInfo::default();
    // 688 deferred minus the 64 the tick drained: nine full credits
    // plus a remainder of 48.
    assert_eq!(lane.backlog.endpoints.len(), 624);
    let mut coordinator = info_coordinator();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    lane.stop(&mut coordinator, &|| false);
    let (_, observations) = coordinator.provider_info_snapshot();
    assert_eq!(
        observations.gaps.return_deferred, 3,
        "the stop flush forwards the tick's deferred info returns"
    );
    assert_eq!(
        observations.gaps.return_refused_hazard, 2,
        "the stop flush forwards the tick's refused-hazard info returns"
    );
    coordinator.commit_batch(false).unwrap();
    let gaps = coordinator.registry().gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap
                .reason
                .contains("info revocation failed for 1 endpoint(s)")),
        "the stop flush forwards the tick's revocation failure: {gaps:?}"
    );
    let summary = gaps.iter().find(|gap| {
        gap.subject == crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
            && gap
                .reason
                .contains("624 endpoint(s) with no recorded module")
    });
    assert!(
        summary.is_some(),
        "the blocking stop folds all ten credits: {gaps:?}"
    );
    assert_eq!(
        summary.unwrap().reason.as_str(),
        "attach unfinished at stop: 624 endpoint(s) with no recorded module deferred at stop \
         (624 still deferred at stop); counted uses are lower bounds",
        "every stashed id reaches the stop summary"
    );
}

/// A lane with a real pass-formed backlog plus one tick's attached
/// progress and INFO counts buffered since that pass: the stop about
/// to run must forward the tick receipt before anything else.
fn lane_with_buffered_tick_info(log: Log) -> (Log, ReceiptHost, NativeLane<ScriptedLane>) {
    let mut host = ReceiptHost::with_delta(fabricated_delta(600));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (512, 88));
    lane.capture.extend_info = ScriptedExtendInfo {
        deferred: 3,
        refused_hazard: 2,
        revoked: 5,
        revoke_failed: 1,
    };
    lane.tick(&mut host);
    lane.capture.extend_info = ScriptedExtendInfo::default();
    assert_eq!(lane.backlog.endpoints.len(), 24);
    (log, host, lane)
}

/// Drives a cooperative stop to completion with a generous slice.
fn drive_cooperative_stop_to_completion<H>(lane: NativeLane<ScriptedLane>, host: &mut H)
where
    H: LaneHost<Pin>,
{
    let stop = lane
        .into_finite_stop(NativeStopDisposition::Error, None)
        .ok()
        .expect("the error disposition is always admissible");
    let keep_running = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(60)),
        stop: &keep_running,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut stop = stop;
    let mut steps = 0u32;
    loop {
        steps += 1;
        assert!(steps <= 10_000, "the cooperative stop finishes its phases");
        let now = Instant::now();
        match stop.step(host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(_) => break,
        }
    }
}

/// The cooperative stop forwards the buffered tick receipt on its first
/// action: the real coordinator's join counts the tick's deferred and
/// refused-hazard info returns, and the revocation failure reaches the
/// registry gaps. Deleting the cooperative flush loses all of them.
#[test]
fn cooperative_stop_forwards_the_buffered_tick_receipt() {
    let log = Log::default();
    let (_log, _host, lane) = lane_with_buffered_tick_info(log);
    // The lane stops against a coordinator that missed the pass
    // receipts (host switch through public methods only — no private
    // lane state is mutated), the only way to give a real coordinator
    // an unfolded backlog: every same-host backlog is receipt-covered
    // by construction (see the inventory schema).
    let mut coordinator = info_coordinator();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    drive_cooperative_stop_to_completion(lane, &mut coordinator);
    let (_, observations) = coordinator.provider_info_snapshot();
    assert_eq!(
        observations.gaps.return_deferred, 3,
        "the cooperative flush forwards the tick's deferred info returns"
    );
    assert_eq!(
        observations.gaps.return_refused_hazard, 2,
        "the cooperative flush forwards the tick's refused-hazard info returns"
    );
    coordinator.commit_batch(false).unwrap();
    let gaps = coordinator.registry().gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap
                .reason
                .contains("info revocation failed for 1 endpoint(s)")),
        "the cooperative flush forwards the tick's revocation failure: {gaps:?}"
    );
}

/// The cooperative stop flush carries every attach-side INFO count the
/// tick produced, in one forwarded receipt: deferred, refused-hazard,
/// revoked and revoke-failed alike.
#[test]
fn cooperative_stop_flush_carries_every_tick_info_count() {
    let log = Log::default();
    let (_log, mut host, lane) = lane_with_buffered_tick_info(log);
    drive_cooperative_stop_to_completion(lane, &mut host);
    assert_eq!(
        host.receipts,
        vec![(0, 0), (512, 88), (64, 0)],
        "activation, pass, then the cooperative flush: {:?}",
        host.receipts
    );
    assert_eq!(
        host.receipt_info,
        vec![(0, 0, 0, 0), (0, 0, 0, 0), (3, 2, 5, 1)],
        "the cooperative flush forwards the tick's INFO counts: {:?}",
        host.receipt_info
    );
}

/// Healthy twin: a stop with an empty backlog notes nothing — the
/// terminal note fires only for endpoints still deferred when it lands.
#[test]
fn stop_without_backlog_notes_nothing() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(TargetDelta::default());
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert!(lane.backlog.endpoints.is_empty());
    lane.stop(&mut host, &|| false);
    assert!(
        host.stop_backlogs.is_empty(),
        "no terminal note without deferred endpoints: {:?}",
        host.stop_backlogs
            .iter()
            .map(|backlog| backlog.endpoints.len())
            .collect::<Vec<_>>()
    );
}

/// The drain default reports nothing pending: hosts without a fold
/// must not hold the coverage end open (a lying default wedges every
/// stop driver — the blocking loop never exits and the cooperative
/// gate never advances).
#[test]
fn drain_default_reports_nothing_pending() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    assert!(
        !host.drain_stop_backlog(),
        "hosts without a fold report an empty drain"
    );
}

/// The cooperative stop notes the lane backlog too: its first action
/// stashes what is still deferred, before the coverage ends — the same
/// terminal accounting as the blocking stop. The backlog forms through
/// a real pass; the scripted host drains empty, so the coverage ends
/// on the first gated step.
#[test]
fn cooperative_stop_notes_the_lane_backlog() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(600));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (512, 88));
    let stop = lane
        .into_finite_stop(NativeStopDisposition::Error, None)
        .ok()
        .expect("the error disposition is always admissible");
    let keep_running = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(60)),
        stop: &keep_running,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut stop = stop;
    let mut steps = 0u32;
    loop {
        steps += 1;
        assert!(steps <= 10_000, "the cooperative stop finishes its phases");
        let now = Instant::now();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert_eq!(
        host.stop_backlogs.len(),
        1,
        "one terminal note per cooperative stop"
    );
    assert_eq!(
        host.stop_backlogs[0]
            .endpoints
            .iter()
            .map(|endpoint| endpoint.id.0)
            .collect::<Vec<_>>(),
        (512..600).collect::<Vec<_>>(),
        "the cooperative stop notes the pass-deferred backlog"
    );
}

/// The cooperative coverage end resumes the drain: while the host
/// reports more work the stop stays on its coverage step instead of
/// ending the coverage, so a multi-credit backlog folds completely
/// before the stop summary splits it.
#[test]
fn cooperative_coverage_end_resumes_until_the_drain_empties() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(600));
    host.drain_true_remaining = 2;
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    let stop = lane
        .into_finite_stop(NativeStopDisposition::Error, None)
        .ok()
        .expect("the error disposition is always admissible");
    let keep_running = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(60)),
        stop: &keep_running,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut stop = stop;
    let mut steps = 0u32;
    loop {
        steps += 1;
        assert!(steps <= 10_000, "the cooperative stop finishes its phases");
        let now = Instant::now();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert_eq!(
        host.drain_calls, 3,
        "two resumed credits plus the empty check: the coverage ends only \
         after the drain empties"
    );
}

/// The retiring line counts tick progress buffered since the last pass: one
/// pass defers an endpoint, an inter-pass tick drains it, and the stop lands
/// before any second pass — so only the pre-publish flush puts the tick
/// attach into `publish:retiring`. Without it the line undercounts `attached`
/// (1, not 2) against the links the stop then retires.
#[test]
fn retiring_line_counts_tick_attaches_buffered_since_the_last_pass() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.defer_next = 1;
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // The stop fires once the first pass published and an inter-pass tick
    // extended: three extends logged (startup, pass 1, the draining tick).
    // No wall clock: the stop cannot fire before the tick drains, however
    // slow or fast the host runs, and the loop breaks before a second pass
    // could flush the buffered attach first.
    let stop_log = Rc::clone(&log);
    let stop = move || {
        let entries = stop_log.borrow();
        entries.iter().any(|entry| entry == "publish:pass")
            && entries
                .iter()
                .filter(|entry| entry.starts_with("extend["))
                .count()
                >= 3
    };
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::from_secs(600),
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let stopped = run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            match point {
                Publish::Pass { .. } => scene.note("publish:pass"),
                Publish::Retiring {
                    attached, budget, ..
                } => scene.note(format!(
                    "publish:retiring {attached} {}",
                    budget.as_millis()
                )),
                Publish::Stop { .. } => scene.note("publish:stop"),
            }
            Ok(())
        },
    )
    .unwrap()
    .expect("the owned stop still drains");
    assert_eq!(stopped.summary.passes, 1, "no second pass runs");
    assert_eq!(
        stopped.summary.attached,
        2,
        "the pass attach plus the tick attach: {:?}",
        entries(&log)
    );
    let captured = entries(&log);
    let published = captured
        .iter()
        .position(|entry| entry == "publish:pass")
        .expect("the pass publishes");
    assert!(
        captured[published + 1] == "service"
            && captured[published + 2] == "stage:lifecycle"
            && captured[published + 3].starts_with("extend["),
        "the inter-pass tick services the ring before it extends: {:?}",
        &captured[published + 1..published + 4]
    );
    let retiring = captured
        .iter()
        .find(|entry| entry.starts_with("publish:retiring "))
        .cloned()
        .expect("the run publishes its retiring line");
    assert_eq!(
        retiring.split_whitespace().nth(1),
        Some("2"),
        "the retiring line counts the buffered tick attach: {retiring}"
    );
}

/// first scan with its receipt forwarded at once, then per pass scan →
/// delta → extend → receipt → lifecycle → witness → commit → publish, then
/// the terminal read before the coverage ends, retirement under service, one
/// more read, Finish, commit.
#[test]
fn the_lane_follows_the_contract_order_from_startup_through_stop() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let (stopped, _) = run(&mut scene, lane, 2);
    let mut expected: Vec<String> = STARTUP.map(String::from).to_vec();
    expected.extend(pass("extend[0,1]"));
    expected.extend(pass("extend[]"));
    expected.extend(STOP.map(String::from));
    assert_eq!(entries(&log), expected);
    assert_eq!(stopped.summary.passes, 2);
    assert_eq!(stopped.summary.attached, 2);
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
    // Keymeta Task 7 (spec §17.4): per-pass INFO quanta stay
    // provisional; only the terminal cut marks its batch, reporting
    // the observed backlog.
    assert_eq!(
        scene.staged_info_terminal,
        [false, false, true],
        "only the terminal INFO batch is marked"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): while the stop budget
/// allows, the terminal drain services bounded quanta until one
/// completes — each non-terminal until the last, which marks
/// terminal over settled retirement. Only that last batch carries
/// the cut outcome.
#[test]
fn terminal_info_cut_drains_bounded_quanta_until_complete() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Two passes drain incomplete mid-run quanta; the terminal loop
    // then drains one more incomplete quantum before completing.
    lane.info_incomplete_services = 3;
    let (stopped, _) = run(&mut scene, lane, 2);
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
    assert_eq!(
        scene.staged_info_terminal,
        [false, false, false, true],
        "only the last terminal-loop quantum is marked"
    );
    assert_eq!(
        scene.staged_info_retired,
        [false, false, false, true],
        "only the terminal cut carries settled retirement"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): the cooperative stop
/// drains INFO before the domain finishes, like the classic stop.
/// A record and a nonzero evidence cell arriving after the final
/// normal pass reach the host on the stop path, ahead of Finish.
#[test]
fn cooperative_stop_drains_pending_info_before_finish() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    let mut stop_quantum = InfoBatch::empty(lane.domain);
    stop_quantum.records = vec![[0xAB; 176]];
    stop_quantum.evidence_delta = [0, 0, 0, 1, 0, 0];
    stop_quantum.complete = true;
    stop_quantum.produced_fresh = true;
    lane.staged_info.push_back(stop_quantum);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let stop = started
        .into_finite_stop(NativeStopDisposition::Error, None)
        .ok()
        .expect("the error disposition is always admissible");
    let keep_running = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(60)),
        stop: &keep_running,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut stop = stop;
    let mut steps = 0u32;
    let _stopped = loop {
        steps += 1;
        assert!(steps <= 10_000, "the cooperative stop finishes its phases");
        let now = Instant::now();
        match stop.step(&mut scene, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(stopped) => break stopped,
        }
    };
    assert_eq!(
        scene.staged_info_records,
        [1],
        "the cooperative stop stages the pending INFO record: {:?}",
        scene.staged_info_records
    );
    assert_eq!(
        scene.staged_info_evidence.last(),
        Some(&[0, 0, 0, 1, 0, 0]),
        "the stop-time evidence cell stages: {:?}",
        scene.staged_info_evidence
    );
    let log = entries(&log);
    let info_at = log.iter().position(|entry| entry == "stage:info");
    let finish_at = log.iter().position(|entry| entry == "stage:finish");
    assert!(
        info_at.is_some_and(|info| finish_at.is_some_and(|finish| info < finish)),
        "INFO stages before Finish: {log:?}"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): the classic stop
/// stages stop-time INFO content — a record and a nonzero evidence
/// cell arriving after the final normal pass land on the terminal
/// cut ahead of Finish.
#[test]
fn classic_stop_stages_late_info_content_on_the_terminal_cut() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    let domain = lane.domain;
    lane.staged_info.push_back(InfoBatch::empty(domain));
    let mut stop_quantum = InfoBatch::empty(domain);
    stop_quantum.records = vec![[0xAB; 176]];
    stop_quantum.evidence_delta = [1, 0, 0, 0, 0, 0];
    stop_quantum.complete = true;
    stop_quantum.produced_fresh = true;
    lane.staged_info.push_back(stop_quantum);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
    assert_eq!(
        scene.staged_info_records,
        [0, 1],
        "the terminal cut carries the late record: {:?}",
        scene.staged_info_records
    );
    assert_eq!(
        scene.staged_info_evidence.last(),
        Some(&[1, 0, 0, 0, 0, 0]),
        "the terminal cut carries the late evidence: {:?}",
        scene.staged_info_evidence
    );
    assert_eq!(
        scene.staged_info_terminal.last(),
        Some(&true),
        "settled retirement still marks terminal"
    );
    let log = entries(&log);
    let info_at = log.iter().rposition(|entry| entry == "stage:info");
    let finish_at = log.iter().position(|entry| entry == "stage:finish");
    assert!(
        info_at.is_some_and(|info| finish_at.is_some_and(|finish| info < finish)),
        "INFO stages before Finish: {log:?}"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): an unsettled
/// retirement never marks its INFO cut terminal — the last
/// quantum stays provisional and the retirement gap carries the
/// outcome, on timeout...
#[test]
fn unsettled_retirement_cuts_info_without_terminal_mark() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let (stopped, _) = run(&mut scene, lane, 1);
    assert!(matches!(
        stopped.summary.retirement,
        Retirement::Unsettled(_)
    ));
    assert_eq!(
        scene.staged_info_terminal.last(),
        Some(&false),
        "a cut over unsettled retirement never marks terminal: {:?}",
        scene.staged_info_terminal
    );
    assert_eq!(
        scene.staged_info_retired.last(),
        Some(&false),
        "an unsettled terminal cut never claims retirement"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): the classic stop's
/// INFO quanta run inside the retirement window — never a fresh
/// normal discovery window past it. With retirement unsettled past
/// its budget, every stop-time INFO window reads at or before the
/// retirement deadline the polls already passed.
#[test]
fn classic_stop_infos_run_inside_the_retirement_window() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let info_windows = Rc::clone(&lane.info_windows);
    let io_deadlines = Rc::clone(&lane.io_deadlines);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert!(matches!(
        stopped.summary.retirement,
        Retirement::Unsettled(_)
    ));
    let retirement_deadline = io_deadlines
        .borrow()
        .iter()
        .find_map(|(kind, deadline)| (*kind == "retirement").then_some(*deadline))
        .expect("the stop polled retirement");
    let windows = info_windows.borrow();
    // One mid-run quantum per pass runs on a fresh window; every
    // later quantum belongs to the stop's terminal cut.
    assert!(
        windows.len() >= 2,
        "the stop serviced INFO after the pass: {}",
        windows.len()
    );
    for (index, window) in windows.iter().enumerate().skip(1) {
        assert!(
            window <= &retirement_deadline,
            "stop-time INFO quantum {index} stays inside the retirement window: \
             {window:?} vs {retirement_deadline:?}"
        );
    }
}

/// ...on poll error...
#[test]
fn poll_error_cuts_info_without_terminal_mark() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retirement_error = true;
    let (stopped, _) = run(&mut scene, lane, 1);
    assert!(matches!(
        stopped.summary.retirement,
        Retirement::Unsettled(_)
    ));
    assert_eq!(
        scene.staged_info_terminal.last(),
        Some(&false),
        "a cut over a poll error never marks terminal: {:?}",
        scene.staged_info_terminal
    );
    assert_eq!(
        scene.staged_info_retired.last(),
        Some(&false),
        "a poll-error cut never claims retirement"
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4): an unsettled
/// retirement names the live INFO scrub outcome beside the detach
/// outcome — a concrete scrub failure survives the timeout, and a
/// running scrub reports its progress instead of reading as a pure
/// detach stall.
#[test]
fn unsettled_retirement_names_the_live_scrub_outcome() {
    let failed = InfoTeardown::Failed {
        error: "cells broke".into(),
    };
    let Retirement::Unsettled(reason) = classify_retirement(
        false,
        false,
        None,
        None,
        &failed,
        Duration::from_millis(300),
    ) else {
        panic!("a timed-out retirement reads unsettled");
    };
    assert!(
        reason.contains("did not detach within 300 ms"),
        "the detach outcome stays: {reason}"
    );
    assert!(
        reason.contains("cells broke"),
        "the concrete scrub error survives the timeout: {reason}"
    );
    let Retirement::Unsettled(reason) = classify_retirement(
        false,
        false,
        Some("controlled retirement poll failure".into()),
        None,
        &failed,
        Duration::from_millis(300),
    ) else {
        panic!("a poll error reads unsettled");
    };
    assert!(
        reason.contains("controlled retirement poll failure"),
        "the poll error stays: {reason}"
    );
    assert!(
        reason.contains("cells broke"),
        "the scrub failure rides the poll error too: {reason}"
    );
    let pending = InfoTeardown::Pending { cleared: 41 };
    let Retirement::Unsettled(reason) = classify_retirement(
        true,
        false,
        None,
        None,
        &pending,
        Duration::from_millis(300),
    ) else {
        panic!("a timed-out retirement reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("41"),
        "the running scrub reports its progress: {reason}"
    );
    let Retirement::Unsettled(reason) = classify_retirement(
        false,
        false,
        None,
        None,
        &InfoTeardown::Proven,
        Duration::from_millis(300),
    ) else {
        panic!("a timed-out retirement reads unsettled");
    };
    assert_eq!(
        reason, "the probes did not detach within 300 ms",
        "a proven scrub leaves the detach message alone: {reason}"
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4): when cleanup
/// proves the probes detached and only INFO teardown blocks the
/// transfer, the unsettled report names the completed detach and
/// the live scrub outcome — never a detach timeout.
#[test]
fn detached_but_untransferred_retirement_names_completed_detach() {
    let failed = InfoTeardown::Failed {
        error: "cells broke".into(),
    };
    let Retirement::Unsettled(reason) =
        classify_retirement(true, false, None, None, &failed, Duration::from_millis(300))
    else {
        panic!("an untransferred retirement reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        !reason.contains("did not detach"),
        "no detach timeout past completed detach: {reason}"
    );
    assert!(
        reason.contains("cells broke"),
        "the concrete scrub error survives: {reason}"
    );
    let pending = InfoTeardown::Pending { cleared: 41 };
    let Retirement::Unsettled(reason) = classify_retirement(
        true,
        false,
        None,
        None,
        &pending,
        Duration::from_millis(300),
    ) else {
        panic!("an untransferred retirement reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("41"),
        "the running scrub reports its progress: {reason}"
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4): a scrub still
/// waiting for detach leaves the detach timeout bare instead of
/// reporting progress it never made.
#[test]
fn waiting_scrub_leaves_the_detach_timeout_bare() {
    let Retirement::Unsettled(reason) = classify_retirement(
        false,
        false,
        None,
        None,
        &InfoTeardown::Pending { cleared: 0 },
        Duration::from_millis(300),
    ) else {
        panic!("a timed-out retirement reads unsettled");
    };
    assert_eq!(
        reason, "the probes did not detach within 300 ms",
        "a waiting scrub adds no progress clause: {reason}"
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4), end to end: a
/// stop whose links detached but whose scrub fails reports the
/// completed detach with the concrete scrub cause.
#[test]
fn unsettled_stop_with_completed_detach_names_the_scrub_failure() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    lane.detach_done = true;
    lane.teardown = InfoTeardown::Failed {
        error: "cells broke".into(),
    };
    let (stopped, _) = run(&mut scene, lane, 1);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("an untransferred stop reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("cells broke"),
        "the concrete scrub cause survives the stop: {reason}"
    );
}
