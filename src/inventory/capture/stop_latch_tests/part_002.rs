
#[test]
fn sleep_cancellation_latches_before_tick_work() {
    // The stop flips deterministically mid-sleep: the first pass
    // makes four stop() calls before its first sleep can end
    // (pass-top gate, post-collection gate, post-apply gate, first
    // sleep-top check), so a stop that reads true from the fifth
    // call lands during a sleep on every run. A tick that stages
    // while the stop is pending mints successors on an unstopped
    // host.
    const FLIP_AFTER: u64 = 4;
    let mut driver = F9Driver::new();
    let calls = Rc::new(Cell::new(0u64));
    driver.host.stop_calls = Some(Rc::clone(&calls));
    let started = NativeLane::start(F9Lane::new(), driver.host(), LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let stop_calls = Rc::clone(&calls);
    let stop = move || {
        let next = stop_calls.get() + 1;
        stop_calls.set(next);
        next > FLIP_AFTER
    };
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(60)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::from_secs(60),
        tick: Duration::from_millis(1),
        collection_tick: Duration::from_millis(10),
    };
    let mut pass_publications = 0;
    let outcome =
        run_classic_finalizing(&mut driver, Some(started), &clock, None, &mut |_, point| {
            if matches!(point, Publish::Pass { .. }) {
                pass_publications += 1;
            }
            Ok(())
        });
    assert!(outcome.error.is_none());
    let stopped = outcome.stopped.expect("the owned stop still drains");
    assert!(
        calls.get() > FLIP_AFTER,
        "the stop flipped during the run ({} calls)",
        calls.get()
    );
    assert_eq!(driver.applies, 1, "the completed pass still applies");
    assert_eq!(
        driver.commits, 2,
        "the applied pass commits, then the stop's terminal commit runs"
    );
    assert_eq!(pass_publications, 1, "the completed pass is published");
    assert_eq!(
        driver.host.stops, 1,
        "the latch stops the host exactly once"
    );
    assert!(
        !driver
            .host
            .stage_marks
            .iter()
            .any(|(at, stops)| *at >= FLIP_AFTER && *stops == 0),
        "no tick work stages while a stop is pending: {:?}",
        driver.host.stage_marks
    );
    assert!(
        driver.host.stage_marks.iter().any(|(_, stops)| *stops == 1),
        "the owned drain still stages after the latch: {:?}",
        driver.host.stage_marks
    );
    assert_eq!(stopped.capture.begin_stops, 1, "retirement still begins");
}

#[test]
fn deadline_during_pass0_collection_keeps_the_completed_collection_scan_only() {
    // P1-2 (owner rule 2026-11-09): pass-0 collection outlasts the
    // deadline, so the stop lands mid-pass on a run with no
    // completed pass. The completed collection is scan-valid data:
    // it applies once (scan-only — the probe has no native lane),
    // publishes as the run's single pass, and the run ends 0 with
    // one pass instead of the zero-pass gap. The loop clock is
    // controlled: it reads before the deadline until the collection
    // itself advances it past, so expiry-during-collection is
    // established by construction. The pre-pass gate runs before the
    // collector starts (program order, one thread) and the worker is
    // the clock's only writer, so the gate cannot observe expiry; the
    // worker joins before the post-collection gate, so that gate
    // always does — on every schedule, with no sleeps.
    let mut driver = F9Driver::new();
    let base = Instant::now();
    let since_base_ms = Arc::new(AtomicU64::new(0));
    driver.on_collect = Some({
        let since_base_ms = Arc::clone(&since_base_ms);
        Arc::new(move || since_base_ms.store(200, Ordering::SeqCst))
    });
    let now_ms = Arc::clone(&since_base_ms);
    let now = move || base + Duration::from_millis(now_ms.load(Ordering::SeqCst));
    let stop = || false;
    let clock = LoopClock {
        deadline: Some(base + Duration::from_millis(150)),
        stop: &stop,
        second_stop: &|| false,
        now: &now,
        interval: Duration::from_secs(60),
        tick: Duration::from_millis(10),
        collection_tick: Duration::from_millis(10),
    };
    let mut pass_publications = 0;
    let mut stop_publications = 0;
    let outcome = run_classic_finalizing(
        &mut driver,
        None::<NativeLane<F9Lane>>,
        &clock,
        None,
        &mut |_, point| {
            match point {
                Publish::Pass { .. } => pass_publications += 1,
                Publish::Stop { .. } => stop_publications += 1,
                Publish::Retiring { .. } => {}
            }
            Ok(())
        },
    );
    assert!(outcome.error.is_none(), "exit 0 is preserved");
    assert!(outcome.stopped.is_none());
    assert_eq!(driver.collects, 1, "the pass-0 collection already ran");
    assert_eq!(
        driver.applies, 1,
        "the completed collection applies once, scan-only"
    );
    assert_eq!(driver.commits, 1, "the kept pass commits once");
    assert_eq!(
        pass_publications, 1,
        "the completed collection publishes as one pass"
    );
    assert_eq!(
        stop_publications, 0,
        "a kept pass needs no terminal diagnostic marker"
    );
    assert_eq!(
        driver.host.stops, 1,
        "the latch stops the host exactly once"
    );
    assert!(
        outcome.zero_pass.is_none(),
        "a kept pass is not a zero-pass run"
    );
    assert!(
        driver.host.gaps.is_empty(),
        "a scan run's kept pass needs no marker: {:?}",
        driver.host.gaps
    );
}

#[test]
fn in_budget_run_stages_no_zero_pass_gap() {
    // Snapshot shape: no deadline, no stop — the single pass completes
    // and no diagnostic fires.
    let mut driver = F9Driver::new();
    let stop = || false;
    let clock = probe_clock(&stop);
    let mut pass_publications = 0;
    let mut stop_publications = 0;
    let outcome = run_classic_finalizing(
        &mut driver,
        None::<NativeLane<F9Lane>>,
        &clock,
        None,
        &mut |_, point| {
            match point {
                Publish::Pass { .. } => pass_publications += 1,
                Publish::Stop { .. } => stop_publications += 1,
                Publish::Retiring { .. } => {}
            }
            Ok(())
        },
    );
    assert!(outcome.error.is_none());
    assert_eq!(pass_publications, 1, "the snapshot pass is published");
    assert_eq!(
        stop_publications, 0,
        "a completed snapshot needs no terminal marker"
    );
    assert_eq!(driver.applies, 1);
    assert!(outcome.zero_pass.is_none(), "no zero-pass stop happened");
    assert!(driver.host.gaps.is_empty(), "{:?}", driver.host.gaps);
}

#[test]
fn pre_requested_stop_reports_zero_pass_gap_with_stop_cause() {
    let mut driver = F9Driver::new();
    let stop = || true;
    let clock = probe_clock(&stop);
    let mut pass_publications = 0;
    let mut stop_publications = 0;
    let outcome = run_classic_finalizing(
        &mut driver,
        None::<NativeLane<F9Lane>>,
        &clock,
        None,
        &mut |_, point| {
            match point {
                Publish::Pass { .. } => pass_publications += 1,
                Publish::Stop { .. } => stop_publications += 1,
                Publish::Retiring { .. } => {}
            }
            Ok(())
        },
    );
    assert!(outcome.error.is_none(), "exit 0 is preserved");
    assert_eq!(driver.collects, 0, "no new scan after a pre-requested stop");
    assert_eq!(driver.applies, 0);
    assert_eq!(
        driver.commits, 1,
        "only the zero-pass diagnostic gap publishes"
    );
    assert_eq!(pass_publications, 0, "no pass was published");
    assert_eq!(
        stop_publications, 1,
        "the diagnostic gap streams under one terminal marker"
    );
    let zero = outcome.zero_pass.expect("a zero-pass stop is reported");
    assert_eq!(zero.cause, ZeroPassCause::OperatorStop);
    assert_eq!(zero.discarded, 0);
    assert_eq!(
        driver.host.gaps,
        vec![(
            ZERO_PASS_GAP_SUBJECT.to_string(),
            "operator stop requested before pass 0 started; no collection ran".to_string()
        )],
    );
    assert_eq!(
        zero.stderr_line(),
        "p11scope: stopped with 0 completed passes (operator stop requested before \
             pass 0 started; no collection ran)"
    );
}

#[test]
fn initial_error_keeps_only_the_failure_gap() {
    let mut driver = F9Driver::new();
    let stop = || false;
    let clock = probe_clock(&stop);
    let mut stop_publications = 0;
    let outcome = run_classic_finalizing(
        &mut driver,
        None::<NativeLane<F9Lane>>,
        &clock,
        Some(anyhow!("started append failure")),
        &mut |_, point| {
            if matches!(point, Publish::Stop { .. }) {
                stop_publications += 1;
            }
            Ok(())
        },
    );
    assert!(outcome.error.is_some());
    assert_eq!(
        stop_publications, 0,
        "error runs keep their markerless shape"
    );
    assert!(outcome.zero_pass.is_none(), "errors keep no zero-pass note");
    assert_eq!(driver.host.gaps.len(), 1, "{:?}", driver.host.gaps);
    assert_eq!(driver.host.gaps[0].0, "inventory capture failed");
}

#[test]
fn mid_pass_discard_after_a_published_pass_stays_silent() {
    // The ordinary trailing discard: pass 0 publishes, then the stop
    // lands during pass-1 collection. Results exist, so no gap and no
    // line — only true zero-pass runs report.
    let mut driver = F9Driver::new();
    let count = Rc::new(Cell::new(0usize));
    driver.collect_count = Some(Rc::clone(&count));
    let stop_count = Rc::clone(&count);
    let stop = move || stop_count.get() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::from_millis(1),
        tick: Duration::from_millis(1),
        collection_tick: Duration::from_millis(10),
    };
    let mut pass_publications = 0;
    let mut stop_publications = 0;
    let outcome = run_classic_finalizing(
        &mut driver,
        None::<NativeLane<F9Lane>>,
        &clock,
        None,
        &mut |_, point| {
            match point {
                Publish::Pass { .. } => pass_publications += 1,
                Publish::Stop { .. } => stop_publications += 1,
                Publish::Retiring { .. } => {}
            }
            Ok(())
        },
    );
    assert!(outcome.error.is_none());
    assert_eq!(driver.collects, 2, "pass-1 collection ran, then discarded");
    assert_eq!(driver.applies, 1, "only the completed pass applies");
    assert_eq!(pass_publications, 1, "the completed pass is published");
    assert_eq!(stop_publications, 0, "a trailing discard stays silent");
    assert!(
        outcome.zero_pass.is_none(),
        "a trailing discard stays silent"
    );
    assert!(driver.host.gaps.is_empty(), "{:?}", driver.host.gaps);
    assert_eq!(driver.host.stops, 1, "the host stops exactly once");
}
