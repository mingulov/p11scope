
/// Design §10.3: exec, kill/reap, cancellation, pause, and environment
/// failures stay distinct finite categories. They are not collapsed into
/// one generic runtime failure, and none of them is answered with
/// `PARTIAL` instead of a refusal.
#[test]
fn every_owned_run_error_category_is_named_and_distinct() {
    let _signal_guard = ActualSignalTestGuard::hold();
    // exec: named as its own category before anything is forked.
    let exec = format!(
        "{:#}",
        run_owned(&run_args(
            cli::PausePolicy::Never,
            &["/definitely/missing/p11scope-taxonomy"],
        ))
        .expect_err("a command that cannot execute must refuse")
    );
    assert!(exec.contains("exec"), "{exec}");
    for other in ["pause", "attach session", "reaping", "handing back"] {
        assert!(!exec.contains(other), "exec was relabelled {other}: {exec}");
    }

    // kill/reap and cancellation: separate categories from each other and
    // from exec, each stated in the operator's own words.
    let mut child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
    let reap = child.wait_for(None, false).unwrap_err().to_string();
    let cancellation = child.forward_signal(libc::SIGTERM).unwrap_err().to_string();
    let exec_failure = ExecFailure {
        errno: libc::ENOENT,
        exit_code: 127,
    }
    .to_string();
    let categories = [reap.as_str(), cancellation.as_str(), exec_failure.as_str()];
    for (index, one) in categories.iter().enumerate() {
        assert!(!one.is_empty(), "an unnamed category is not a category");
        for other in &categories[index + 1..] {
            assert_ne!(one, other, "two categories rendered identically");
        }
    }
    assert!(reap.contains("reaped"), "{reap}");
    assert!(cancellation.contains("generation"), "{cancellation}");
    assert!(exec_failure.contains("exec"), "{exec_failure}");

    // A required pause adds its own category to whatever actually failed;
    // it never replaces it, and it never attaches to an unrelated failure.
    let capture_available = crate::doctor::verdict(&crate::doctor::probe(None, None)) == 0;
    if !capture_available {
        // Required host admission now precedes the hazard preflight.
        // Both are finite environment refusals before a child is forked.
        let never = format!(
            "{:#}",
            run_owned(&run_args(cli::PausePolicy::Never, &["/bin/true"]))
                .expect_err("an unavailable capture lane must refuse")
        );
        // HIGH-1: without privilege the self-probe's refusal names the
        // missing privilege instead of a hazard; either is the
        // environment's own category, never a pause failure.
        let environment =
            |text: &str| text.contains("refusing to attach") || text.contains("live capture ");
        assert!(environment(&never), "{never}");
        assert!(
            !never.contains("pause"),
            "an environment failure is not a pause failure: {never}"
        );
        // Behind the override, the environment failure keeps its own
        // category: the session still cannot start without BPF.
        let mut overridden = run_args(cli::PausePolicy::Never, &["/bin/true"]);
        overridden.allow_confined_uretprobe = true;
        let behind_override = format!(
            "{:#}",
            run_owned(&overridden).expect_err("an unavailable capture lane must refuse")
        );
        assert!(
            behind_override.contains("attach session") || behind_override.contains("live capture "),
            "{behind_override}"
        );
        assert!(
            !behind_override.contains("pause"),
            "an environment failure is not a pause failure: {behind_override}"
        );
        let always = format!(
            "{:#}",
            run_owned(&run_args(cli::PausePolicy::Always, &["/bin/true"]))
                .expect_err("an unavailable capture lane must refuse")
        );
        assert!(always.contains("pause"), "{always}");
        assert!(
            environment(&always),
            "the required-pause category must not hide the real cause: {always}"
        );
    }
}

// ---- capture-loop tests, moved with the loops from src/main.rs ----

struct FailingWriter {
    kind: std::io::ErrorKind,
    fail_flush: bool,
}

struct FailAfterLines {
    allowed_lines: usize,
    bytes: Vec<u8>,
    attempts: Vec<Vec<u8>>,
}

impl Write for FailAfterLines {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.attempts.push(buf.to_vec());
        if self.bytes.iter().filter(|byte| **byte == b'\n').count() >= self.allowed_lines {
            return Err(std::io::Error::other("scripted write failure"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        if self.fail_flush {
            Ok(0)
        } else {
            Err(std::io::Error::from(self.kind))
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.fail_flush {
            Err(std::io::Error::from(self.kind))
        } else {
            Ok(())
        }
    }
}

fn call_event() -> p11scope_ebpf_common::Event {
    p11scope_ebpf_common::Event {
        event_type: p11scope_ebpf_common::event_type::CALL,
        pid_tgid: u64::from(std::process::id()) << 32,
        ..Default::default()
    }
}

#[test]
fn first_use_probe_records_the_actual_profile_drain_before_reduction() {
    use crate::events::{EventDrain, ScriptedRecords};
    let pid = std::process::id();
    let probe = crate::first_use_probe::test_probe(pid);
    let plan = crate::plan::AttachPlan::from_slots(vec![]);
    let mut state = semantics::State::new(&plan);
    let mut tracker = process::Tracker::new();
    let mut event = call_event();
    event.ts_ns = 100;
    event.duration_ns = 20;
    event.image.task_cookie = 29;
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events([event], 1), 91);
    drain_profile_events(
        &mut drain,
        &mut state,
        &mut tracker,
        &Scope::System,
        Some(1),
    )
    .unwrap();
    let journal = serde_json::to_value(probe.finish()).unwrap();
    let facts = journal["facts"].as_array().unwrap();
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0]["fact"], "call");
    assert_eq!(facts[0]["domain"], 91);
    assert_eq!(facts[0]["task_cookie"], 29);
    assert_eq!(facts[0]["entry_ns"], 80);
    assert!(
        facts[0]["endpoint"].is_null(),
        "no later display-plan fallback"
    );
    assert!(facts[0]["consumed_ns"].as_u64().unwrap() > 0);
}

/// One event past the quantum, then a record the live profile poll must
/// never take: the loop's duration/signal check runs between quanta.
#[test]
fn a_live_profile_poll_returns_at_its_quantum_with_the_backlog_still_queued() {
    use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
    let plan = crate::plan::AttachPlan::from_slots(vec![]);
    let mut state = semantics::State::new(&plan);
    let mut tracker = process::Tracker::new();
    let events = (0..=LIVE_POLL_QUANTUM).map(|_| call_event());
    let mut drain =
        EventDrain::over_test_domain(ScriptedRecords::events(events, LIVE_POLL_QUANTUM), 1);

    let (malformed, may_remain) = drain_profile_events(
        &mut drain,
        &mut state,
        &mut tracker,
        &Scope::Pid(std::process::id()),
        Some(LIVE_POLL_QUANTUM),
    )
    .unwrap();

    assert_eq!(malformed, 0);
    assert!(may_remain, "the quantum stop reports its backlog");
    assert_eq!(drain.source().remaining(), 1);
}

#[test]
fn cgroup_process_creation_inherits_once_and_tags_into_cgroup_no_inherit() {
    use crate::events::{EventDrain, ScriptedRecords};

    let event = p11scope_ebpf_common::Event {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 0,
        },
        child_image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 42,
            exec_id: 0,
        },
        event_type: p11scope_ebpf_common::event_type::FORK,
        pid_tgid: 41u64 << 32,
        session: 42,
        ..Default::default()
    };
    let plan = crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_OpenSession").unwrap() + 1,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
        names: vec!["C_OpenSession".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_OpenSession").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    }]);
    let mut state = semantics::State::new(&plan);
    let adapter = super::history_tests::Adapter::new();
    adapter.bind(41, 41);
    adapter.bind(42, 42);
    let mut tracker = process::Tracker::with_membership(1, 16, 16, Box::new(adapter));
    let parent_event = p11scope_ebpf_common::Event {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 0,
        },
        pid_tgid: 41u64 << 32,
        ..Default::default()
    };
    let parent_process = identify_tracked(
        tracker.producer_domain(),
        &mut tracker,
        &mut state,
        &parent_event,
    )
    .unwrap();
    state.observe_process(
        parent_process,
        &p11scope_ebpf_common::Event {
            event_type: p11scope_ebpf_common::event_type::CALL,
            pid_tgid: 41u64 << 32,
            session: 7,
            slot_id: 3,
            slot: 0,
            capture: p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ..Default::default()
        },
    );
    assert!(state.pid_has_process_state(41));
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events([event], usize::MAX), 1);
    let scope = Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };

    assert_eq!(
        drain_profile_events(&mut drain, &mut state, &mut tracker, &scope, None,).unwrap(),
        (0, false)
    );
    assert!(
        state.pid_has_process_state(42),
        "cgroup scope retains existing semantic inheritance"
    );
    assert_eq!(drain.source().remaining(), 0, "fork records are handled");

    let into_event = p11scope_ebpf_common::Event {
        event_type: p11scope_ebpf_common::event_type::FORK_INTO_CGROUP,
        pid_tgid: 41u64 << 32,
        session: 43,
        ..Default::default()
    };
    let mut drain =
        EventDrain::over_test_domain(ScriptedRecords::events([into_event], usize::MAX), 1);
    assert_eq!(
        drain_profile_events(&mut drain, &mut state, &mut tracker, &scope, None,).unwrap(),
        (0, false)
    );
    assert!(
        !state.pid_has_process_state(43),
        "destination cgroup membership is unproven"
    );
}

fn trace_fixture() -> (semantics::State, process::Tracker, trace::Tracer) {
    let plan = crate::plan::AttachPlan::from_slots(vec![]);
    (
        semantics::State::new(&plan),
        process::Tracker::new(),
        trace::Tracer::new(&plan),
    )
}

/// `--max-events` is a stop, not a filter: at zero the live poll breaks
/// and the run loop ends the capture; what is still queued waits for the
/// post-detach terminal drain.
#[test]
fn a_live_trace_poll_stops_at_the_last_permitted_line() {
    use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
    let (mut state, mut tracker, mut tracer) = trace_fixture();
    let mut remaining = Some(2);
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut out_file: Option<Vec<u8>> = None;
    let events = (0..5).map(|_| call_event());
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, 2), 1);

    let (malformed, may_remain) = drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut remaining,
            &mut state,
            &mut tracker,
            &Scope::Pid(std::process::id()),
            &mut tracer,
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut stdout, &mut stdout_open, &mut out_file),
        Some(LIVE_POLL_QUANTUM),
    )
    .unwrap();

    assert_eq!(malformed, 0);
    assert!(
        !may_remain,
        "a reached limit owns no more live work for the readiness loop"
    );
    assert_eq!(remaining, Some(0));
    assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 2);
    assert_eq!(
        drain.source().remaining(),
        3,
        "the rest waits for the terminal drain"
    );
}

/// The live trace poll also yields at the quantum while lines remain.
#[test]
fn a_live_trace_poll_returns_at_its_quantum_with_lines_still_permitted() {
    use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
    let (mut state, mut tracker, mut tracer) = trace_fixture();
    let mut remaining = Some(u64::MAX);
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut out_file: Option<Vec<u8>> = None;
    let events = (0..=LIVE_POLL_QUANTUM).map(|_| call_event());
    let mut drain =
        EventDrain::over_test_domain(ScriptedRecords::events(events, LIVE_POLL_QUANTUM), 1);

    drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut remaining,
            &mut state,
            &mut tracker,
            &Scope::Pid(std::process::id()),
            &mut tracer,
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut stdout, &mut stdout_open, &mut out_file),
        Some(LIVE_POLL_QUANTUM),
    )
    .unwrap();

    assert_eq!(drain.source().remaining(), 1);
    assert_eq!(remaining, Some(u64::MAX - LIVE_POLL_QUANTUM as u64));
}

/// May-remain re-poll: while the ring still has backlog and no bound
/// binds, the readiness loop polls again instead of sleeping.
#[test]
fn readiness_poll_repolls_until_the_ring_reads_empty() {
    let script = std::cell::RefCell::new(vec![true, true, false].into_iter());
    let calls = std::cell::Cell::new(0);
    let budget = ReadyBudget::for_test(usize::MAX, Duration::from_secs(60));
    let outcome = poll_ready(false, &budget, 4096, &mut || false, || {
        calls.set(calls.get() + 1);
        Ok((1, script.borrow_mut().next().unwrap()))
    })
    .unwrap();

    assert_eq!(calls.get(), 3);
    assert_eq!(
        outcome,
        ReadyOutcome {
            malformed: 3,
            repolls: 2,
            budget_exhausted: false,
            may_remain: false,
        }
    );
}

/// Finite quanta: the per-tick record budget stops the loop with the
/// backlog explicitly flagged, never an unbounded drain.
#[test]
fn readiness_poll_stops_at_its_record_budget_with_backlog_flagged() {
    let calls = std::cell::Cell::new(0);
    let budget = ReadyBudget::for_test(8192, Duration::from_secs(60));
    let outcome = poll_ready(false, &budget, 4096, &mut || false, || {
        calls.set(calls.get() + 1);
        Ok((0, true))
    })
    .unwrap();

    assert_eq!(calls.get(), 2);
    assert!(outcome.may_remain);
    assert!(outcome.budget_exhausted);
    assert_eq!(outcome.repolls, 1);
}

/// Fairness: an interrupt or elapsed duration stops the loop between
/// quanta, and that yield is not a budget exhaustion.
#[test]
fn readiness_poll_yields_between_quanta_without_calling_it_exhaustion() {
    let calls = std::cell::Cell::new(0);
    let budget = ReadyBudget::for_test(usize::MAX, Duration::from_secs(60));
    let outcome = poll_ready(false, &budget, 4096, &mut || calls.get() >= 1, || {
        calls.set(calls.get() + 1);
        Ok((0, true))
    })
    .unwrap();

    assert_eq!(calls.get(), 1);
    assert!(outcome.may_remain);
    assert!(!outcome.budget_exhausted);
    assert_eq!(outcome.repolls, 0);
}

/// The terminal drain takes exactly one poll: its bound is explicit,
/// and backlog past it is truncation, not a re-poll.
#[test]
fn readiness_poll_terminal_takes_one_poll_and_reports_truncation() {
    let calls = std::cell::Cell::new(0);
    let budget = ReadyBudget::for_test(usize::MAX, Duration::from_secs(60));
    let outcome = poll_ready(true, &budget, 65536, &mut || false, || {
        calls.set(calls.get() + 1);
        Ok((0, true))
    })
    .unwrap();

    assert_eq!(calls.get(), 1);
    assert!(outcome.may_remain);
    assert!(!outcome.budget_exhausted);
    assert_eq!(outcome.repolls, 0);
}

/// Wall-time budget: a hot ring stops the tick even when the record
/// budget would allow more.
#[test]
fn readiness_poll_wall_budget_stops_a_hot_ring() {
    let calls = std::cell::Cell::new(0);
    let budget = ReadyBudget::for_test(usize::MAX, Duration::ZERO);
    let outcome = poll_ready(false, &budget, 4096, &mut || false, || {
        calls.set(calls.get() + 1);
        Ok((0, true))
    })
    .unwrap();

    assert_eq!(calls.get(), 1);
    assert!(outcome.may_remain);
    assert!(outcome.budget_exhausted);
}

/// The accumulator snapshot carries every scheduling counter, split,
/// and phase timer into the published evidence shape.
#[test]
fn scheduling_snapshot_maps_counters_splits_and_phases() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_live_drain(&ReadyOutcome {
        malformed: 0,
        repolls: 2,
        budget_exhausted: true,
        may_remain: true,
    });
    acc.add_phase(SchedulingPhase::Discovery, Duration::from_millis(7));
    acc.add_phase(SchedulingPhase::Drain, Duration::from_millis(3));
    acc.add_phase(SchedulingPhase::Detach, Duration::from_secs(61));
    let before = Instant::now();
    acc.note_drain_at(before);
    acc.note_drain_at(before + Duration::from_millis(40));
    acc.note_loop_end(10, 3, None, crate::render::LOOP_END_UNSTARTED);
    acc.note_terminal(14, 3);

    let ev = acc.snapshot(65536);

    assert_eq!(ev.drain_repolls, 2);
    assert_eq!(ev.drain_budget_exhaustions, 1);
    assert!(acc.last_drain_had_backlog());
    assert_eq!(ev.capture_event_loss, 10);
    assert_eq!(ev.detach_event_loss, 4);
    assert_eq!(ev.capture_discovery_loss, 3);
    assert_eq!(ev.detach_discovery_loss, 0);
    assert_eq!(ev.terminal_drain_bound, 65536);
    assert!(!ev.terminal_drain_truncated);
    assert_eq!(ev.phase_ms.discovery, 7);
    assert_eq!(ev.phase_ms.drain, 3);
    assert_eq!(ev.phase_ms.detach, 61_000);
    assert_eq!(ev.max_inter_drain_gap_ms, 40);
}

/// The published maximum is the true process peak: the kernel
/// high-water mark wins over the sparse periodic samples, and the
/// periodic maximum survives only as the fallback when the peak
/// read failed.
#[test]
fn resource_evidence_reports_the_kernel_peak_over_the_sampled_max() {
    let mut timeline = crate::timing::ResourceTimeline::new();
    timeline.note(
        crate::timing::ResourcePoint::Periodic,
        crate::timing::ResourceSample {
            rss_kb: Some(100),
            ..Default::default()
        },
    );
    let ev = resource_evidence_of(&timeline, Some(900));
    assert_eq!(ev.max_rss_kb, Some(900));
    assert_eq!(ev.samples, 1);
    let ev = resource_evidence_of(&timeline, None);
    assert_eq!(ev.max_rss_kb, Some(100));
    let ev = resource_evidence_of(&crate::timing::ResourceTimeline::new(), None);
    assert_eq!(ev.max_rss_kb, None);
}

/// The scheduling snapshot re-reads the kernel high-water mark: the
/// one production caller of `resource_evidence_of` passes a live
/// `read_peak_rss_kb()`, never `None` or a cached value.
#[test]
fn scheduling_snapshot_reads_the_kernel_peak_rss() {
    let _ = crate::test_support::split_sources::item_body("src/run.rs", "fn resource_evidence_of");
    let snapshot = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "SchedulingAccumulator::snapshot",
    );
    assert_eq!(
        snapshot
            .matches(
                "resource: resource_evidence_of(&self.resource, crate::timing::read_peak_rss_kb()),"
            )
            .count(),
        1,
        "the snapshot passes a live high-water read"
    );
    absent_elsewhere(
        "resource_evidence_of(",
        &["SchedulingAccumulator::snapshot"],
        "the definition and its one snapshot caller",
    );
}

/// The inter-drain gap is a capture-loop quantity: drains after
/// loop end (the undrained detach window, then the terminal drain)
/// must not extend it — the detach window is separately counted
/// (split) and timed (detach phase), and mixing it into the gap
/// misleads the E-system-tick acceptance (57 s of detach reads as
/// a 57 s drain stall).
#[test]
fn inter_drain_gap_freezes_at_loop_end() {
    let mut acc = SchedulingAccumulator::default();
    let before = Instant::now();
    acc.note_drain_at(before);
    acc.note_drain_at(before + Duration::from_millis(40));
    acc.note_loop_end(0, 0, None, crate::render::LOOP_END_UNSTARTED);
    acc.note_drain_at(before + Duration::from_secs(60));

    let ev = acc.snapshot(65536);

    assert_eq!(ev.max_inter_drain_gap_ms, 40);
}

/// Terminal discovery work meters separately from tick discovery:
/// the post-detach terminal drain can dominate the cumulative
/// timer on system runs, hiding the per-frame tick slice the
/// G-discovery-tick-slice confirmation needs. The cumulative
/// Discovery timer keeps counting both (no semantic break).
#[test]
fn terminal_discovery_meters_separately_from_tick_discovery() {
    let mut acc = SchedulingAccumulator::default();
    acc.add_phase(SchedulingPhase::Discovery, Duration::from_millis(7));
    acc.add_phase(
        SchedulingPhase::DiscoveryTerminal,
        Duration::from_millis(50),
    );
    acc.add_phase(SchedulingPhase::Discovery, Duration::from_millis(50));

    let ev = acc.snapshot(65536);

    assert_eq!(ev.phase_ms.discovery, 57);
    assert_eq!(ev.phase_ms.discovery_terminal, 50);
}

/// The first forced full sweep defers past attach: attach just
/// completed a full discovery, so forcing frame 1 re-sweeps cold
/// seconds-old state and blocks the drain path ~2.5s (the system
/// max-gap spike, every run at +1.8s). Steady-state frequency is
/// unchanged (every Nth frame still sweeps).
#[test]
fn first_forced_sweep_defers_past_attach() {
    assert!(!force_full_frame(1));
    assert!(!force_full_frame(4));
    assert!(force_full_frame(5));
    assert!(!force_full_frame(6));
    assert!(force_full_frame(10));
}

/// A terminal drain that stops at its bound reports truncation into
/// the published evidence.
#[test]
fn terminal_truncation_reaches_the_scheduling_snapshot() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_terminal_drain(true);

    let ev = acc.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64);

    assert!(ev.terminal_drain_truncated);
    assert_eq!(ev.terminal_drain_bound, 65_536);
    assert!(!acc.last_drain_had_backlog());
}

/// T2/G-14 (RED): authoritative phase stamps noted on the accumulator
/// reach the published snapshot exactly.
#[test]
fn accumulator_carries_authoritative_phase_timestamps_into_snapshot() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_attach(Some(100));
    acc.note_loop_start(Some(200));
    acc.note_loop_end(10, 3, Some(300), crate::render::LOOP_END_EXPIRY);

    let ev = acc.snapshot(65536);

    assert_eq!(ev.phase_mono_ns.attach_mono_ns, Some(100));
    assert_eq!(ev.phase_mono_ns.loop_start_mono_ns, Some(200));
    assert_eq!(ev.phase_mono_ns.loop_end_mono_ns, Some(300));
    assert_eq!(
        ev.phase_mono_ns.loop_end_reason,
        crate::render::LOOP_END_EXPIRY
    );
    // The loss path is unchanged by the new arguments.
    assert_eq!(ev.capture_event_loss, 10);
    assert_eq!(ev.capture_discovery_loss, 3);
}

#[test]
fn capture_longrun_tick_budget_distinguishes_exact_bound_and_one_ns_over() {
    for (elapsed, over) in [
        (Duration::from_millis(1_895), false),
        (Duration::from_millis(1_895) + Duration::from_nanos(1), true),
    ] {
        let mut acc = SchedulingAccumulator::default();
        acc.note_longrun_first_loss(Some(0), 0, true);
        acc.note_longrun_tick(1, elapsed);
        acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
        let report = acc.longrun_report(true).unwrap();
        assert_eq!(report.ticks_observed, 1);
        assert_eq!(
            report
                .findings
                .iter()
                .any(|f| f.code == crate::longrun::FINDING_TICK_OVER_BUDGET),
            over
        );
    }
}

// Identity budget (RED): a synced spent budget plus a stalled
// newcomer queue warn on default stderr with counts, never clean.
#[test]
fn accumulator_identity_and_newcomer_sync_warn_with_counts() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_health(&crate::metrics::KernelControl {
        identity_unavailable: 7,
        identity_budget_exhausted: true,
        ..Default::default()
    });
    let mut stats = crate::timing::NewcomerStats::new();
    stats.pending = 66;
    stats.oldest_pending_age_ms = Some(6_916_817);
    acc.note_newcomer_stats(stats);
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_has_findings(true));
    let line = acc.longrun_line(true);
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_BUDGET_EXHAUSTED),
        "{line}"
    );
    assert!(
        line.contains(crate::longrun::FINDING_NEWCOMER_QUEUE_STALLED),
        "{line}"
    );
    assert!(line.contains('7'), "{line}");
    assert!(line.contains("66"), "{line}");
    assert!(!line.contains("clean"), "{line}");
}

// Identity budget (RED twin): healthy synced identity and
// newcomer state keep the detector quiet.
#[test]
fn accumulator_healthy_identity_and_newcomer_stay_quiet() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_health(&crate::metrics::KernelControl::default());
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(!acc.longrun_has_findings(true));
    assert!(acc.longrun_line(true).contains("clean"));
}

// Identity health (RED): a failed final identity-health read with
// no earlier sample — successful loss/tick samples, quiet newcomer
// queue — never yields "clean": the line names the unread state
// and warns on default stderr.
#[test]
fn failed_final_identity_sample_is_not_clean() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    let failed: Result<crate::metrics::KernelControl, ()> = Err(());
    acc.sync_identity_health_result(failed);
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_has_findings(true));
    let line = acc.longrun_line(true);
    assert!(line.contains("identity_health_unknown"), "{line}");
    assert!(!line.contains("clean"), "{line}");
}

// Identity health (twin): a spent sample synced from an earlier
// tick survives a failed final read beside the unknown tail —
// the known counts stand instead of degrading to unknown alone
// or clean.
#[test]
fn spent_identity_sample_survives_a_failed_final_read() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_health(&crate::metrics::KernelControl {
        identity_unavailable: 7,
        identity_budget_exhausted: true,
        ..Default::default()
    });
    // The final read failed: the loop-end helper records the
    // failure while the spent counts stand.
    let failed: Result<crate::metrics::KernelControl, ()> = Err(());
    acc.sync_identity_health_result(failed);
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_has_findings(true));
    let line = acc.longrun_line(true);
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_BUDGET_EXHAUSTED),
        "{line}"
    );
    assert!(line.contains('7'), "{line}");
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_HEALTH_UNKNOWN),
        "{line}"
    );
    assert!(!line.contains("clean"), "{line}");
}

// Identity health (RED): a per-tick snapshot whose COOKIE_CTL cell
// read unknown contributes nothing — the last good sample stands —
// instead of overwriting it with unread zeros.
#[test]
fn unknown_cookie_cell_keeps_the_last_good_sample() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_health(&crate::metrics::KernelControl {
        identity_unavailable: 7,
        identity_budget_exhausted: true,
        ..Default::default()
    });
    acc.sync_identity_evidence(&crate::metrics::KernelEvidence {
        control: crate::metrics::KernelControl::default(),
        unknown_cells: crate::metrics::LEGACY_UNKNOWN_COOKIE,
        ..Default::default()
    });
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    let line = acc.longrun_line(true);
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_BUDGET_EXHAUSTED),
        "{line}"
    );
    assert!(line.contains('7'), "{line}");
    assert!(!line.contains("clean"), "{line}");
}

// Identity health (RED twin): a readable spent COOKIE_CTL applies
// beside unrelated unknown EVIDENCE cells — only the cookie bit
// gates the sync.
#[test]
fn readable_cookie_cell_applies_beside_unrelated_evidence_gaps() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_evidence(&crate::metrics::KernelEvidence {
        control: crate::metrics::KernelControl {
            identity_unavailable: 7,
            identity_budget_exhausted: true,
            ..Default::default()
        },
        unknown_cells: crate::metrics::LEGACY_UNKNOWN_RING_LOSS,
        ..Default::default()
    });
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    let line = acc.longrun_line(true);
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_BUDGET_EXHAUSTED),
        "{line}"
    );
    assert!(line.contains('7'), "{line}");
}

// Identity health (RED): profile loop — a healthy tick sample
// followed by an unread COOKIE snapshot and a failed final read
// is unknown, never clean. The last-good healthy counts stand,
// but the verdict cannot claim health through the end.
#[test]
fn profile_healthy_then_failed_final_is_unknown_never_clean() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_evidence(&crate::metrics::KernelEvidence {
        control: crate::metrics::KernelControl::default(),
        unknown_cells: 0,
        ..Default::default()
    });
    acc.sync_identity_evidence(&crate::metrics::KernelEvidence {
        control: crate::metrics::KernelControl::default(),
        unknown_cells: crate::metrics::LEGACY_UNKNOWN_COOKIE,
        ..Default::default()
    });
    // The final read failed: the loop-end helper records the
    // failure instead of skipping the sync.
    let failed: Result<crate::metrics::KernelControl, ()> = Err(());
    acc.sync_identity_health_result(failed);
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_has_findings(true));
    let line = acc.longrun_line(true);
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_HEALTH_UNKNOWN),
        "{line}"
    );
    assert!(!line.contains("clean"), "{line}");
}
