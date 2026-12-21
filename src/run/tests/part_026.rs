
/// H5 Decision 3: backlog service between frames keeps frame cadence.
/// The gate prioritizes a due frame, then a pending owned stop, then
/// backlog; a backlog pass counts no frame, forces no sweep and moves
/// no frame clock. Live: 600 staged renewals behind a long frame
/// interval drain in bounded 256-item quanta with a quiet end, pure
/// renewals report no plan change, and nothing is truncated. Both
/// loop arms service through the shared quantum and hand its dispatch
/// flag to the existing resync branch, without touching maps, the
/// snapshot, the render or the frame counter.
#[test]
fn discovery_backlog_service_keeps_frame_cadence() {
    use crate::discovery::engine::EngineSession as _;
    use crate::discovery::engine::session_fixture::ScriptedSession;

    // Due priority over one read: a due frame wins over everything, a
    // pending owned stop wins over backlog, backlog wins over idleness.
    let drain = Duration::from_secs(1);
    assert_eq!(
        discovery_due(drain, drain, || true, || true),
        Some(DiscoveryPass::Frame)
    );
    assert_eq!(
        discovery_due(Duration::ZERO, drain, || true, || true),
        Some(DiscoveryPass::PendingStop)
    );
    assert_eq!(
        discovery_due(Duration::ZERO, drain, || false, || true),
        Some(DiscoveryPass::Backlog)
    );
    assert_eq!(
        discovery_due(Duration::ZERO, drain, || false, || false),
        None
    );

    // A backlog pass is cadence-free: no frame counted, no forced
    // sweep, no frame-clock move.
    let mut frames = 41u64;
    let counted = count_discovery_pass(&mut frames, DiscoveryPass::Backlog);
    assert_eq!((frames, counted.force_full), (41, false));
    let tick = Instant::now();
    let mut frame_clock = tick;
    advance_trace_frame_clock(&mut frame_clock, DiscoveryPass::Backlog, tick + drain);
    assert_eq!(frame_clock, tick);

    // Live backlog behind a long frame interval: 600 staged EXEC
    // renewals over 200 pids stay under the 256-entry request map, so
    // every quantum is ordinary FIFO dispatch with no pressure episode.
    let mut engine = Engine::empty_for_test();
    let records = (0..600u32).map(|offset| {
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
        record.pid_tgid = u64::from(5_000_000 + offset % 200) << 32;
        record.hook_ts_ns = u64::MAX;
        record
    });
    let mut session = ScriptedSession::with_records(records, 0);
    session
        .stage_discovery(600, engine.discovery_held_len())
        .unwrap();
    assert_eq!(session.staged_discovery_len(), 600);
    assert!(
        engine.discovery_backlog_pending(session.staged_discovery_len()),
        "staged transfers are schedulable backlog"
    );
    assert_eq!(
        discovery_due(
            Duration::ZERO,
            drain,
            || false,
            || engine.discovery_backlog_pending(session.staged_discovery_len())
        ),
        Some(DiscoveryPass::Backlog)
    );

    // One bounded quantum per opportunity: 256, then 256, then the 88
    // remainder. Each service returns with work outstanding instead of
    // draining internally, so the loop keeps its EVENTS/cancellation
    // turn between quanta.
    for (pass, expected) in [(1, 344), (2, 88), (3, 0)] {
        let outcome = engine.service_backlog_quantum(&mut session).unwrap();
        assert!(outcome.progressed, "pass {pass} moves retained work");
        assert_eq!(
            outcome.pending,
            expected != 0,
            "pass {pass} reports its remainder"
        );
        assert!(
            !outcome.changed,
            "pass {pass}: pure renewals change no plan, so no consumer resync"
        );
        assert_eq!(session.staged_discovery_len(), expected);
        assert_eq!(
            engine.pending_discovery_records_for_test(),
            0,
            "pass {pass} sheds nothing back"
        );
    }
    // The quiet end: nothing pending, no work, no signal.
    let quiet = engine.service_backlog_quantum(&mut session).unwrap();
    assert_eq!(
        (quiet.changed, quiet.progressed, quiet.pending),
        (false, false, false)
    );
    assert_eq!(
        engine.unvalidated_discovery_for_test(),
        0,
        "the staged drain loses nothing"
    );

    // Both loop arms share the contract: service through the bounded
    // quantum, schedule a zero sleep only on progressed remainder, hand
    // the dispatch flag to the existing resync branch, and touch no
    // maps, snapshot, render or frame count.
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, tick) in [("capture_profile", profile), ("capture_trace", trace)] {
        let arm = tick
            .split_once("DiscoveryPass::Backlog =>")
            .unwrap_or_else(|| panic!("{function} must match a backlog pass"))
            .1
            .split_once(".add_phase(SchedulingPhase::Discovery")
            .unwrap_or_else(|| panic!("{function}: backlog arm ends at the shared phase charge"))
            .0;
        assert!(
            arm.contains("service_backlog_quantum("),
            "{function}: the backlog arm services through the shared quantum"
        );
        assert!(
            arm.contains("note_discovery_backlog(outcome.pending && outcome.progressed)"),
            "{function}: only progressed remainder schedules a zero sleep"
        );
        assert!(
            arm.contains("(outcome.changed, false)"),
            "{function}: the dispatch flag reaches the existing resync branch"
        );
        for forbidden in [
            "metrics::read",
            "collection.fresh",
            "profile_tick_snapshot",
            "live_display",
            "frame_tick",
            "render",
            "drain_discovery_tick",
        ] {
            assert!(
                !arm.contains(forbidden),
                "{function}: the backlog arm touches no {forbidden}"
            );
        }
        assert_eq!(
            tick.matches("discovery_backlog_pending(").count(),
            1,
            "{function} reads the backlog predicate once per tick"
        );
        assert!(
            tick.contains("note_discovery_backlog(false)"),
            "{function} resets the backlog sleep flag every tick"
        );
    }
    // The cadence survived the whole scenario: counting the backlog
    // passes above moved nothing.
    assert_eq!(frames, 41);
}

/// H5 storage: quiescence staging is bounded in both modes. The
/// production splitter stages a live tick prefix, then repeated
/// production polls stage N+1 input up to the shared cap: peak
/// occupancy never exceeds it, the first unstaged record stays
/// unread, malformed items hold credits like records, and the owned
/// prefix drains in order. Unresolved N+1 reports truncation failure;
/// an empty quiescence stages nothing and reports nothing, and a
/// staged-at-cap poll over a proven-empty transport is the lossless
/// positive, never overflow. Both capture loops stage through the
/// shared helper — never a test-only
/// duplicate — and skip discovery polling once overflow trips while
/// EVENTS/stop polling continues.
#[test]
fn quiescence_discovery_storage_is_bounded_in_both_modes() {
    use crate::discovery::engine::DISCOVERY_HELD_CAP;
    use crate::events::DiscoveryItem;

    fn record(pid: u32) -> p11scope_ebpf_common::DiscoveryRecord {
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.pid_tgid = (u64::from(pid)) << 32;
        record
    }

    // A live tick prefix through the production splitter: 4,095
    // staged records as if the ticks staged them, with the engine
    // holding nothing else, so the quiescence cap is the full 4,096.
    let engine = Engine::empty_for_test();
    let quiesce_cap = DISCOVERY_HELD_CAP.saturating_sub(engine.discovery_held_len());
    assert_eq!(quiesce_cap, 4_096);
    let prefix: Vec<DiscoveryItem> = (0..4_095u32)
        .map(|pid| DiscoveryItem::Record(record(pid)))
        .collect();
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(prefix);
    assert_eq!((staged_records.len(), staged_malformed), (4_095, 0));

    // N+1 across repeated polls: room for exactly one more unit. The
    // first poll stages it; the second record stays unread and the
    // overflow trips; a third poll stages nothing further.
    let mut script = vec![
        Some(DiscoveryItem::Record(record(4_095))),
        Some(DiscoveryItem::Record(record(4_096))),
    ]
    .into_iter();
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| false,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!(staged_records.len(), 4_096, "peak occupancy is the cap");
    assert_eq!(staged_malformed, 0);
    assert!(overflow, "N+1 trips overflow");
    assert_eq!(script.len(), 1, "the first unstaged record stays unread");
    let mut script = vec![Some(DiscoveryItem::Record(record(4_097)))].into_iter();
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| false,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!(staged_records.len(), 4_096, "no poll grows past the cap");
    assert_eq!(script.len(), 1, "a full poll consumes nothing");
    // The owned prefix drains in order: tick-staged items first, then
    // the quiesced item in arrival order.
    let order: Vec<u32> = staged_records
        .iter()
        .map(|record| (record.pid_tgid >> 32) as u32)
        .collect();
    assert_eq!(order, (0..4_096u32).collect::<Vec<_>>());

    // Malformed N+1 holds a credit like a record: it stages, trips
    // overflow, and the record behind it stays unread.
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(
        (0..4_095u32)
            .map(|pid| DiscoveryItem::Record(record(pid)))
            .collect(),
    );
    let mut script = vec![
        Some(DiscoveryItem::Malformed),
        Some(DiscoveryItem::Record(record(4_200))),
    ]
    .into_iter();
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| false,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!((staged_records.len(), staged_malformed), (4_095, 1));
    assert!(overflow);
    assert_eq!(script.len(), 1, "the record behind malformed stays unread");

    // A simulated 96-item engine hold shrinks the same cap: the helper
    // bounds prefix plus polls against 4,000, not 4,096.
    let held_cap = DISCOVERY_HELD_CAP.saturating_sub(96);
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(
        (0..3_999u32)
            .map(|pid| DiscoveryItem::Record(record(pid)))
            .collect(),
    );
    let mut script = vec![
        Some(DiscoveryItem::Record(record(3_999))),
        Some(DiscoveryItem::Record(record(4_000))),
    ]
    .into_iter();
    let mut overflow = false;
    for _ in 0..3 {
        stage_quiesced_discovery_items(
            &mut script,
            |script| script.next().unwrap(),
            |_| false,
            &mut staged_records,
            &mut staged_malformed,
            held_cap,
            &mut overflow,
        );
    }
    assert_eq!(staged_records.len(), 4_000);
    assert!(overflow);
    assert_eq!(script.len(), 1);

    // Unresolved N+1 reports failure through the production note: the
    // sticky truncation fails a strict lossless verdict.
    let mut engine = Engine::empty_for_test();
    assert_eq!(engine.unvalidated_discovery_for_test(), 0);
    engine.note_quiesced_discovery_overflow();
    assert_eq!(engine.unvalidated_discovery_for_test(), 1);
    engine.note_quiesced_discovery_overflow();
    assert_eq!(
        engine.unvalidated_discovery_for_test(),
        2,
        "each unresolved quiescence is sticky evidence"
    );

    // The empty-Q positive: empty polls stage nothing, trip nothing,
    // and report nothing.
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(Vec::new());
    let mut overflow = false;
    for _ in 0..3 {
        stage_quiesced_discovery_items(
            &mut (),
            |_| None,
            |_| panic!("the probe runs only at the cap"),
            &mut staged_records,
            &mut staged_malformed,
            quiesce_cap,
            &mut overflow,
        );
    }
    assert!(staged_records.is_empty() && staged_malformed == 0 && !overflow);
    let engine = Engine::empty_for_test();
    assert_eq!(
        engine.unvalidated_discovery_for_test(),
        0,
        "no overflow means no failure to report"
    );

    // The exact-N empty positive: staged at the cap with a
    // proven-empty transport stages nothing, trips nothing, and
    // consumes nothing — full occupancy alone is never loss.
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(
        (0..4_096u32)
            .map(|pid| DiscoveryItem::Record(record(pid)))
            .collect(),
    );
    let mut script = vec![None].into_iter();
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| true,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!(staged_records.len(), 4_096);
    assert!(!overflow, "a proven-empty transport is lossless");
    assert_eq!(script.len(), 1, "the probe dequeues nothing");

    // The N+1 twin: staged at the cap with anything still unread
    // trips overflow and leaves the record unread.
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(
        (0..4_096u32)
            .map(|pid| DiscoveryItem::Record(record(pid)))
            .collect(),
    );
    let mut script = vec![Some(DiscoveryItem::Record(record(4_096)))].into_iter();
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| false,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!(staged_records.len(), 4_096);
    assert!(overflow, "an unread record past the cap trips overflow");
    assert_eq!(script.len(), 1, "the N+1 record stays unread");

    // Both modes stage through the shared helper: exactly one call per
    // loop, the per-poll overflow guard plus the report guard, exactly
    // one failure report, and the shared-allowance cap computation.
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, tick) in [("capture_profile", profile), ("capture_trace", trace)] {
        assert_eq!(
            tick.matches("stage_quiesced_discovery_items(").count(),
            1,
            "{function} stages quiescence through the shared helper"
        );
        assert_eq!(
            tick.matches("if quiesce_overflow {").count(),
            2,
            "{function} guards both the poll and the report on overflow"
        );
        assert_eq!(
            tick.matches("note_quiesced_discovery_overflow()").count(),
            1,
            "{function} reports unresolved N+1 exactly once"
        );
        assert!(
            tick.contains("DISCOVERY_HELD_CAP"),
            "{function} caps quiescence against the shared allowance"
        );
    }
}

/// The exact-N/N+1 twins through the production quiescence
/// callback: a real discovery drain over scripted records, the
/// production dequeue closure, and the production position probe
/// (`producer == consumer` proves empty). At the cap over an empty
/// drain the probe returns lossless without dequeuing; with one
/// record still queued it trips overflow and the record stays
/// unread, decoding back intact afterwards.
#[test]
fn quiescence_exact_n_probes_production_drain_positions() {
    use crate::discovery::engine::DISCOVERY_HELD_CAP;
    use crate::events::{
        DiscoveryDrain, DiscoveryItem, ScriptedRecords, discovery_drain_positions,
    };

    fn record(pid: u32) -> p11scope_ebpf_common::DiscoveryRecord {
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.pid_tgid = (u64::from(pid)) << 32;
        record
    }
    fn discovery_bytes(record: &p11scope_ebpf_common::DiscoveryRecord) -> Vec<u8> {
        // SAFETY: the shared repr(C) record is transported as these
        // exact raw bytes by the kernel ring buffer.
        unsafe {
            std::slice::from_raw_parts(
                (record as *const p11scope_ebpf_common::DiscoveryRecord).cast::<u8>(),
                size_of::<p11scope_ebpf_common::DiscoveryRecord>(),
            )
            .to_vec()
        }
    }
    // One production quiescence poll: the overflow guard plus the
    // shared helper with the production closures, verbatim.
    fn poll(
        drain: &mut DiscoveryDrain<ScriptedRecords>,
        staged_records: &mut Vec<p11scope_ebpf_common::DiscoveryRecord>,
        staged_malformed: &mut u64,
        quiesce_cap: usize,
        quiesce_overflow: &mut bool,
    ) {
        if *quiesce_overflow {
            return;
        }
        stage_quiesced_discovery_items(
            drain,
            |drain| drain.dequeue(),
            |drain| {
                let positions = discovery_drain_positions(drain);
                positions.producer == positions.consumer
            },
            staged_records,
            staged_malformed,
            quiesce_cap,
            quiesce_overflow,
        );
    }

    let engine = Engine::empty_for_test();
    let quiesce_cap = DISCOVERY_HELD_CAP.saturating_sub(engine.discovery_held_len());
    assert_eq!(quiesce_cap, 4_096);

    // Exact-N over a proven-empty drain: lossless, and the probe
    // dequeues nothing.
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(
        (0..4_096u32)
            .map(|pid| DiscoveryItem::Record(record(pid)))
            .collect(),
    );
    let mut drain = DiscoveryDrain::over(ScriptedRecords::records([], 0));
    let mut overflow = false;
    poll(
        &mut drain,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!(staged_records.len(), 4_096);
    assert!(!overflow, "a proven-empty transport is lossless");
    let positions = discovery_drain_positions(&drain);
    assert_eq!(
        (positions.producer, positions.consumer),
        (0, 0),
        "the probe dequeues nothing"
    );

    // N+1 over a drain with one record still queued: overflow trips
    // and the record stays unread, decoding back intact afterwards.
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(
        (0..4_096u32)
            .map(|pid| DiscoveryItem::Record(record(pid)))
            .collect(),
    );
    let mut queued = record(4_096);
    queued.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    let mut drain = DiscoveryDrain::over(ScriptedRecords::records([discovery_bytes(&queued)], 1));
    let mut overflow = false;
    poll(
        &mut drain,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!(staged_records.len(), 4_096);
    assert!(overflow, "an unread record past the cap trips overflow");
    let positions = discovery_drain_positions(&drain);
    assert_eq!(
        (positions.producer, positions.consumer),
        (8, 0),
        "the N+1 record stays unread"
    );
    let Some(DiscoveryItem::Record(back)) = drain.dequeue() else {
        panic!("the queued record reads back as a record");
    };
    assert_eq!(
        back.pid_tgid, queued.pid_tgid,
        "the unread record decodes back intact"
    );
}
#[cfg(feature = "h6-reexec-diagnostic")]
#[test]
fn reexec_diagnostic_actual_trace_branches_preserve_results() {
    use crate::attach::reexec_diagnostic::{Diagnostic, TraceCounts};
    struct Writer {
        error: Option<std::io::ErrorKind>,
        writes: usize,
    }
    impl Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.writes += 1;
            match self.error {
                Some(kind) => Err(kind.into()),
                None => Ok(bytes.len()),
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let expected = [
        TraceCounts {
            calls: 1,
            accepted: 1,
            attempted: 1,
            ..Default::default()
        },
        TraceCounts {
            calls: 1,
            rejected: 1,
            attempted: 1,
            ..Default::default()
        },
        TraceCounts {
            calls: 1,
            accepted: 1,
            limit_skipped: 1,
            ..Default::default()
        },
        TraceCounts {
            calls: 1,
            accepted: 1,
            prior_error_skipped: 1,
            ..Default::default()
        },
        TraceCounts {
            calls: 1,
            accepted: 1,
            attempted: 1,
            write_errors: 1,
            ..Default::default()
        },
        TraceCounts {
            calls: 1,
            accepted: 1,
            attempted: 1,
            stdout_closed: 1,
            ..Default::default()
        },
        TraceCounts {
            calls: 1,
            accepted: 1,
            attempted: 1,
            stdout_closed: 1,
            ..Default::default()
        },
    ];
    for (mode, want) in expected.into_iter().enumerate() {
        let diag = Diagnostic::selected(true, true).unwrap();
        diag.matched_exec();
        let run = |diagnostic: Option<&Diagnostic>| {
            let plan = crate::plan::AttachPlan::from_slots(vec![]);
            let anchor = crate::events::EventsDomain::test_standin(901);
            let mut state =
                semantics::State::for_capture(&plan, CapturePolicy::Allowlisted, anchor.clone());
            let mut tracker = process::Tracker::for_producer(anchor, 16);
            let mut tracer = trace::Tracer::new(&plan);
            let mut event = call_event();
            event.image.task_cookie = if mode == 1 { 0 } else { 37 };
            let pid = u64::from(std::process::id());
            event.pid_tgid = (pid << 32) | pid;
            let domain = tracker.producer_domain();
            let mut remaining = Some(if mode == 2 { 0 } else { 2 });
            let mut writer = Writer {
                error: match mode {
                    4 => Some(std::io::ErrorKind::Other),
                    6 => Some(std::io::ErrorKind::BrokenPipe),
                    _ => None,
                },
                writes: 0,
            };
            let mut open = mode != 5;
            let mut file: Option<Vec<u8>> = None;
            let mut error = if mode == 3 {
                Some(anyhow::anyhow!("prior error"))
            } else {
                None
            };
            let result = reduce_trace_event_with_identities(
                domain,
                (
                    &mut remaining,
                    &mut state,
                    &mut tracker,
                    &Scope::Pid(std::process::id()),
                    &mut tracer,
                ),
                None,
                diagnostic,
                (&mut writer, &mut open, &mut file),
                &mut error,
                event,
            );
            (
                result.is_ok(),
                remaining,
                open,
                error.is_some(),
                writer.writes,
                tracer.raw_calls(),
                state.semantic_evidence(),
                tracker.evidence(),
            )
        };
        let control = run(None);
        let observed = run(Some(&diag));
        assert_eq!(
            control.6.semantic_history_drops,
            u64::from(mode == 1),
            "fixture must reach the intended history branch {mode}"
        );
        assert_eq!(
            observed, control,
            "diagnostics changed actual branch {mode}"
        );
        assert_eq!(diag.trace_counts(), want, "actual reducer branch {mode}");
    }
}

#[test]
fn pause_always_arm_failure_degrades_to_unpaused_with_gap() {
    // Never-stop: --pause always that fails to arm collects unpaused
    // with a named pause_unavailable gap (PARTIAL), not an abort.
    // RED: currently Err, aborting the capture.
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let child = spawn(sleeper.to_str().unwrap(), &[]);
    let signals = SignalState::new();
    let mut held = HeldPause::default();
    let mut coordinator = {
        let mut io = HeldPauseIo {
            child: &child,
            held: &mut held,
            signals: &signals,
        };
        PauseCoordinator::preflight(crate::cli::PausePolicy::Always, &child, &mut io).unwrap()
    };
    held.arm_error = Some("scripted arm failure".into());
    let error = {
        let mut io = HeldPauseIo {
            child: &child,
            held: &mut held,
            signals: &signals,
        };
        coordinator
            .arm(&mut io)
            .expect_err("scripted arm must fail")
    };
    assert!(error.required());
    assert!(!error.lifecycle());
    retire_pause_policy(error).expect("always arm failure gaps, not aborts");
    // The caller records one unavailable attempt (as the production
    // tick paths do); the status is partial and the verdict is PARTIAL.
    coordinator.note_unavailable();
    assert_eq!(coordinator.counters().unavailable, 1);
    assert_eq!(
        coordinator.counters().status(),
        crate::discovery::pause::PauseStatus::Partial
    );
}

#[test]
fn pause_always_successful_arm_needs_no_gap() {
    // Healthy twin: a successful --pause always arm needs no gap.
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let child = spawn(sleeper.to_str().unwrap(), &[]);
    let signals = SignalState::new();
    let mut held = HeldPause::default();
    let mut coordinator = {
        let mut io = HeldPauseIo {
            child: &child,
            held: &mut held,
            signals: &signals,
        };
        PauseCoordinator::preflight(crate::cli::PausePolicy::Always, &child, &mut io).unwrap()
    };
    let outcome = {
        let mut io = HeldPauseIo {
            child: &child,
            held: &mut held,
            signals: &signals,
        };
        coordinator.arm(&mut io).expect("arm succeeds")
    };
    assert_eq!(outcome, ArmResult::Armed);
    assert_eq!(coordinator.counters().unavailable, 0);
}

/// One unread unrelated cell is a typed per-cell gap, not a capture
/// abort: exact ring loss still emits its LOST line and the report
/// succeeds carrying the unknown bit. An unread ring cell keeps the
/// last report instead of failing, so the next exact tick self-heals.
#[test]
fn trace_loss_report_survives_an_unrelated_unread_cell() {
    use crate::metrics::{KernelEvidence, LEGACY_UNKNOWN_CELLS, LEGACY_UNKNOWN_RING_LOSS};
    for (cell, bit) in LEGACY_UNKNOWN_CELLS {
        let mut last = 5u64;
        let mut stdout = Vec::new();
        let mut open = true;
        let mut out_file: Option<Vec<u8>> = Some(Vec::new());
        let unknown = report_trace_loss_with(
            || {
                Ok(KernelEvidence {
                    ring_loss: 7,
                    unknown_cells: *bit,
                    ..KernelEvidence::default()
                })
            },
            &mut last,
            &mut stdout,
            &mut open,
            &mut out_file,
        )
        .unwrap();
        assert_eq!(unknown, *bit, "{cell} rides its typed gap bit");
        if *bit == LEGACY_UNKNOWN_RING_LOSS {
            assert_eq!(last, 5, "unread ring loss keeps the last report");
            assert!(stdout.is_empty(), "{cell} must not emit from unknown loss");
            assert!(out_file.as_ref().unwrap().is_empty());
        } else {
            assert_eq!(last, 7, "{cell} leaves exact loss reporting intact");
            assert_eq!(stdout, b"LOST 7 events\n", "{cell}");
            assert_eq!(out_file.as_ref().unwrap(), b"LOST 7 events\n", "{cell}");
        }
    }
}

/// Healthy and fatal twins: clean growth emits once, clean stillness
/// stays silent, and a missing map still fails instead of inventing
/// loss accounting.
#[test]
fn trace_loss_report_healthy_and_missing_map_twins() {
    use crate::metrics::KernelEvidence;
    let mut last = 5u64;
    let mut stdout = Vec::new();
    let mut open = true;
    let mut out_file: Option<Vec<u8>> = Some(Vec::new());
    let unknown = report_trace_loss_with(
        || {
            Ok(KernelEvidence {
                ring_loss: 7,
                ..KernelEvidence::default()
            })
        },
        &mut last,
        &mut stdout,
        &mut open,
        &mut out_file,
    )
    .unwrap();
    assert_eq!(unknown, 0);
    assert_eq!(last, 7);
    assert_eq!(stdout, b"LOST 7 events\n");
    assert_eq!(out_file.as_ref().unwrap(), b"LOST 7 events\n");
    stdout.clear();
    out_file.as_mut().unwrap().clear();
    let unknown = report_trace_loss_with(
        || {
            Ok(KernelEvidence {
                ring_loss: 7,
                ..KernelEvidence::default()
            })
        },
        &mut last,
        &mut stdout,
        &mut open,
        &mut out_file,
    )
    .unwrap();
    assert_eq!(unknown, 0);
    assert_eq!(last, 7);
    assert!(stdout.is_empty());
    assert!(out_file.as_ref().unwrap().is_empty());
    let mut last = 0u64;
    let mut stdout = Vec::new();
    let mut open = true;
    let mut out_file: Option<Vec<u8>> = None;
    let unknown = report_trace_loss_with(
        || Ok(KernelEvidence::default()),
        &mut last,
        &mut stdout,
        &mut open,
        &mut out_file,
    )
    .unwrap();
    assert_eq!(unknown, 0);
    assert_eq!(last, 0);
    assert!(stdout.is_empty());
    let before = last;
    let error = report_trace_loss_with(
        || Err::<KernelEvidence, _>(anyhow::anyhow!("EVIDENCE map")),
        &mut last,
        &mut stdout,
        &mut open,
        &mut out_file,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("EVIDENCE map"));
    assert_eq!(last, before);
    assert!(stdout.is_empty());
}
