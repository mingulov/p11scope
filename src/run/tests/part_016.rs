
// Identity health (RED): trace loop — a healthy per-tick control
// read followed by a failed final read is unknown, never clean.
#[test]
fn trace_healthy_then_failed_final_is_unknown_never_clean() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_health(&crate::metrics::KernelControl::default());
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

// Identity health (twin): a healthy tick sample followed by a
// successful healthy final keeps the clean line — the helper's Ok
// path refreshes the sample and clears the unread tail.
#[test]
fn healthy_sample_then_successful_final_stays_clean() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_health(&crate::metrics::KernelControl::default());
    acc.sync_identity_health_result::<()>(Ok(crate::metrics::KernelControl::default()));
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(!acc.longrun_has_findings(true));
    assert!(acc.longrun_line(true).contains("clean"));
}

/// CLI text: only a detector with findings warns on default
/// stderr; a clean or unavailable detector stays diagnostics.
#[test]
fn longrun_findings_gate_the_stderr_warning() {
    let quiet = SchedulingAccumulator::default();
    assert!(!quiet.longrun_has_findings(true));
    let mut clean = SchedulingAccumulator::default();
    clean.note_longrun_first_loss(Some(0), 0, true);
    clean.note_longrun_tick(1, Duration::from_millis(50));
    clean.sync_identity_health(&crate::metrics::KernelControl::default());
    clean.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(!clean.longrun_has_findings(true));
    let mut loud = SchedulingAccumulator::default();
    loud.note_longrun_first_loss(Some(0), 0, true);
    loud.note_longrun_tick(1, Duration::from_millis(1_895) + Duration::from_nanos(1));
    loud.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(loud.longrun_has_findings(true));
}

#[test]
fn capture_longrun_gap_and_loss_stop_at_capture_end() {
    let mut acc = SchedulingAccumulator::default();
    let start = Instant::now();
    acc.note_longrun_first_loss(Some(2), 3, true);
    acc.note_longrun_first_loss(Some(99), 99, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.note_drain_at(start);
    acc.note_drain_at(start + Duration::from_millis(10_001));
    acc.note_loop_end(6, 9, Some(300), render::LOOP_END_EXPIRY);
    let report = acc.longrun_report(true).unwrap();
    assert_eq!(report.early_event_loss, Some(2));
    assert_eq!(report.steady_event_loss, Some(4));
    assert_eq!(report.early_discovery_loss, Some(3));
    assert_eq!(report.steady_discovery_loss, Some(6));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == crate::longrun::FINDING_LOOP_STALLED)
    );
    acc.note_terminal(100, 100);
    acc.note_drain_at(start + Duration::from_secs(60));
    acc.note_longrun_tick(2, Duration::from_secs(30));
    assert_eq!(acc.longrun_report(true).unwrap(), report);
}

#[test]
fn capture_longrun_exact_stall_bound_is_clean() {
    let mut acc = SchedulingAccumulator::default();
    let start = Instant::now();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(10));
    acc.sync_identity_health(&crate::metrics::KernelControl::default());
    acc.note_drain_at(start);
    acc.note_drain_at(start + Duration::from_millis(10_000));
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_report(true).unwrap().is_clean());
}

#[test]
fn capture_longrun_unavailable_samples_never_become_clean_zeros() {
    let mut acc = SchedulingAccumulator::default();
    assert!(acc.longrun_report(true).is_none());
    acc.note_longrun_first_loss(None, 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(10));
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_report(true).is_none());

    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(10));
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_report(false).is_none());
}

#[test]
fn capture_longrun_metrics_has_no_event_stream_and_preserves_report_fields() {
    let mut observed = SchedulingAccumulator::default();
    observed.note_longrun_first_loss(None, 3, false);
    observed.note_longrun_tick(1, Duration::from_millis(10));
    observed.note_loop_end(0, 6, Some(300), render::LOOP_END_EXPIRY);
    let report = observed.longrun_report(true).unwrap();
    assert_eq!(report.early_event_loss, None);
    assert_eq!(report.steady_event_loss, None);
    assert_eq!(report.early_discovery_loss, Some(3));
    assert_eq!(report.steady_discovery_loss, Some(3));
    assert!(observed.longrun_line(true).contains("max gap n/a"));
    let mut control = SchedulingAccumulator::default();
    control.note_loop_end(0, 6, Some(300), render::LOOP_END_EXPIRY);
    let mut observed_value = serde_json::to_value(observed.snapshot(65536)).unwrap();
    let mut control_value = serde_json::to_value(control.snapshot(65536)).unwrap();
    // VmHWM is process-wide and other test threads allocate at the
    // same time, so exact RSS equality is timing-dependent, not
    // behavioral. This test pins longrun metrics plus report fields
    // (asserted above and via every other snapshot key here); mask RSS.
    observed_value["resource"]["max_rss_kb"] = serde_json::json!(0);
    control_value["resource"]["max_rss_kb"] = serde_json::json!(0);
    assert_eq!(observed_value, control_value);
}

/// T2/G-14: a fresh accumulator snapshots unreached phases as null with
/// the unstarted reason — never 0, never an estimate.
#[test]
fn fresh_accumulator_snapshot_marks_phases_unstarted() {
    let ev = SchedulingAccumulator::default().snapshot(65536);

    assert_eq!(ev.phase_mono_ns.attach_mono_ns, None);
    assert_eq!(ev.phase_mono_ns.loop_start_mono_ns, None);
    assert_eq!(ev.phase_mono_ns.loop_end_mono_ns, None);
    assert_eq!(
        ev.phase_mono_ns.loop_end_reason,
        crate::render::LOOP_END_UNSTARTED
    );
}

/// T2/G-14 (RED): every loop ending maps to its closed reason label.
#[test]
fn capture_end_maps_to_closed_loop_end_reason() {
    assert_eq!(
        CaptureEnd::DurationExpired.reason_label(),
        crate::render::LOOP_END_EXPIRY
    );
    assert_eq!(
        CaptureEnd::Signal.reason_label(),
        crate::render::LOOP_END_OPERATOR_STOP
    );
    assert_eq!(
        CaptureEnd::TargetExit.reason_label(),
        crate::render::LOOP_END_TARGET_EXIT
    );
    assert_eq!(
        CaptureEnd::LimitReached.reason_label(),
        crate::render::LOOP_END_LIMIT_REACHED
    );
    assert_eq!(
        CaptureEnd::Error.reason_label(),
        crate::render::LOOP_END_ERROR
    );
}

/// No sleeps while backlog exists; the pause slice still wins; an
/// idle tick re-polls for readiness instead of idling out the frame.
#[test]
fn ready_sleep_skips_only_on_backlog() {
    let frame_due_in = Duration::from_secs(1);
    assert_eq!(
        ready_sleep_duration(true, true, frame_due_in),
        Duration::from_millis(1)
    );
    assert_eq!(
        ready_sleep_duration(false, true, frame_due_in),
        Duration::ZERO
    );
    assert_eq!(
        ready_sleep_duration(false, false, frame_due_in),
        READY_IDLE_POLL
    );
    assert_eq!(
        ready_sleep_duration(false, false, Duration::from_millis(1)),
        Duration::from_millis(1)
    );
    assert_eq!(
        ready_sleep_duration(true, false, frame_due_in),
        Duration::from_millis(1)
    );
}

/// F-T4-2, the gate alone on scripted times. A frame ran at 0. The pause
/// helper's hook fires 1 ms later and its stop stays pending from then on.
/// The loop ticks every `READY_IDLE_POLL`, as an idle capture does. At
/// every drain interval (trace's 200 ms, profile's 1 s, the 60 s maximum),
/// the first tick after the hook must admit the pause service, well inside
/// the stop's 500 ms causal budget. The frame-only gate waited for the
/// next frame instead: 999 ms after the hook at the profile default. With
/// no stop pending the gate still admits frames only, once per drain
/// interval, and never asks the pause on a frame tick.
#[test]
fn a_pending_pause_stop_is_due_on_the_next_tick_at_any_drain_interval() {
    let budget = Duration::from_nanos(crate::discovery::pause::CYCLE_NS);
    let hook = Duration::from_millis(1);
    let drains = [TRACE_CADENCE, PROFILE_CADENCE, Duration::from_secs(60)];
    // The first tick the gate admits, its pass, and whether it asked for
    // the pause state although it was a frame tick.
    let first_due = |drain: Duration, hook: Option<Duration>| {
        let mut since_frame = Duration::ZERO;
        loop {
            since_frame += READY_IDLE_POLL;
            let mut asked = false;
            let pass = discovery_due(
                since_frame,
                drain,
                || {
                    asked = true;
                    hook.is_some_and(|hook| since_frame >= hook)
                },
                || false,
            );
            if let Some(pass) = pass {
                return (since_frame, pass, asked && pass == DiscoveryPass::Frame);
            }
        }
    };

    let pending: Vec<_> = drains
        .iter()
        .map(|&drain| (drain, first_due(drain, Some(hook))))
        .collect();
    for (drain, (due, _, _)) in &pending {
        let waited = *due - hook;
        assert!(
            waited <= budget,
            "drain {drain:?}: the first due tick came {waited:?} after the hook, \
                 past the {budget:?} causal budget"
        );
    }
    for (drain, (due, pass, _)) in &pending {
        assert_eq!(
            *pass,
            DiscoveryPass::PendingStop,
            "drain {drain:?}: a pending stop between frames must admit the pause \
                 service alone, not a frame"
        );
        assert!(
            *due - hook <= READY_IDLE_POLL,
            "drain {drain:?}: the stop waited {:?}, more than one idle tick",
            *due - hook
        );
    }

    for drain in drains {
        let (due, pass, asked_on_frame) = first_due(drain, None);
        assert_eq!(
            (due, pass),
            (drain, DiscoveryPass::Frame),
            "drain {drain:?}: without a pending stop only the frame is due"
        );
        assert!(
            !asked_on_frame,
            "drain {drain:?}: a frame tick must not pay for the pause check"
        );
    }
}

/// Both capture loops idle on ring readiness, not on a fixed sleep: a
/// revert of either loop body to `thread::sleep` keeps every
/// behavioral unit test green (the loops only run live), so pin the
/// call sites statically, sliced like
/// `terminal_capture_modes_wire_shared_finish_and_drain_helpers`.
#[test]
fn capture_loops_idle_on_readiness() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, body) in [("capture_profile", profile), ("capture_trace", trace)] {
        assert_eq!(
            body.matches("wait_until_ready(").count(),
            1,
            "{function} must idle on exactly one ring-readiness wait"
        );
        assert!(
            !body.contains("thread::sleep"),
            "{function} idles on a fixed sleep instead of ring readiness"
        );
    }
}

/// F-T4-2's loop wiring, which the BPF-free tick tests cannot reach. Both
/// capture loops ask the one gate with the owned pending-stop check,
/// count the gated pass through the shared cadence step, and send a
/// pending stop to the between-frames service. The count lives in the
/// shared step — the per-iteration body (the preamble plus the tick
/// closure, sliced from the capture loop) names the counter alias
/// exactly twice (the borrow plus the shared-step call), so no direct
/// `*frame_tick` mutation outside the step can shift the cadence — and
/// the backing counter exactly once (the borrow), so no `frames`
/// mutation anywhere before the borrow, preamble included, can shift
/// it either — and trace's frame clock advances through its own
/// shared step, never directly, so a pending-stop pass leaves the
/// frame and discovery cadence unchanged. Sliced like
/// `capture_loops_idle_on_readiness`.
#[test]
fn capture_loops_service_a_pending_stop_between_frames() {
    let tick_of = |body: &'static str| -> &'static str {
        body.split_once("    loop {")
            .unwrap()
            .1
            .split_once("let mut finish_context =")
            .unwrap()
            .0
    };
    let profile = tick_of(crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn capture_profile",
    ));
    let trace = tick_of(crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn capture_trace",
    ));
    for (function, tick) in [("capture_profile", profile), ("capture_trace", trace)] {
        assert_eq!(
            tick.matches("discovery_due(").count(),
            1,
            "{function} must gate discovery once per tick"
        );
        let pending_stop_check = if function == "capture_trace" {
            "owned_stop_pending(engine, session, owned.as_deref(), interrupted)"
        } else {
            "owned_stop_pending(context.0, context.1, context.2.as_deref(), interrupted)"
        };
        assert!(
            tick.contains(pending_stop_check),
            "{function} must ask the gate for a pending pause stop"
        );
        if function == "capture_trace" {
            assert!(
                tick.find(pending_stop_check).unwrap()
                    < tick.find("with_trace_identity_frame(").unwrap(),
                "trace must decide the pending-stop pass before granting frame proof work"
            );
        }
        assert_eq!(
            tick.matches("count_discovery_pass(frame_tick, pass)")
                .count(),
            1,
            "{function} must count the gated pass through the shared cadence step"
        );
        assert_eq!(
            tick.matches("frame_tick").count(),
            2,
            "{function} must touch the frame counter only through the shared step: \
                 the borrow plus the shared-step call, no direct mutation"
        );
        assert_eq!(
            tick.matches("frames").count(),
            1,
            "{function} must name the backing counter only for the borrow: \
                 no direct mutation before it"
        );
        assert!(
            tick.contains("match counted.pass {"),
            "{function} must dispatch on the counted pass"
        );
        assert!(
            tick.contains("DiscoveryPass::PendingStop => service_pending_stop("),
            "{function} must service a pending stop between frames"
        );
        let frame = tick
            .split_once("DiscoveryPass::Frame => ")
            .and_then(|(_, rest)| rest.split_once("DiscoveryPass::PendingStop =>"))
            .unwrap_or_else(|| panic!("{function} must match the frame pass first"))
            .0;
        assert!(
            frame.contains("drain_discovery_tick(") && frame.contains("counted.force_full"),
            "{function}: only a frame pass runs the full pass, with its counted sweep verdict"
        );
        assert_eq!(
            tick.matches("drain_discovery_tick(").count(),
            1,
            "{function} must run the full pass from exactly one arm"
        );
    }
    assert_eq!(
        trace
            .matches("advance_trace_frame_clock(frame_clock, pass, Instant::now())")
            .count(),
        1,
        "trace must advance its frame clock through the shared step once per tick"
    );
    assert!(
        !trace.contains("*frame_clock ="),
        "trace must not advance its frame clock outside the shared step"
    );
}

/// View-collapse fix7 21:10 addendum (immediate round on release):
/// both capture loops fold the handles-freed take into the
/// immediate-frame request — a round owed on release rewinds the
/// frame clock exactly like the learned/exec-recovery takes, so the
/// next iteration runs its frame instead of sleeping to cadence.
/// Sliced like `capture_loops_service_a_pending_stop_between_frames`.
#[test]
fn capture_loops_request_immediate_round_on_handles_freed() {
    let tick_of = |body: &'static str| -> &'static str {
        body.split_once("    loop {")
            .unwrap()
            .1
            .split_once("let mut finish_context =")
            .unwrap()
            .0
    };
    let profile = tick_of(crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn capture_profile",
    ));
    let trace = tick_of(crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn capture_trace",
    ));
    for (function, tick) in [("capture_profile", profile), ("capture_trace", trace)] {
        assert_eq!(
            tick.matches("take_handles_freed_frame()").count(),
            1,
            "{function} must take the handles-freed round exactly once per tick"
        );
        let immediate = tick
            .split_once("request_profile_recovery_frame(")
            .unwrap_or_else(|| panic!("{function} must request its recovery frame"))
            .1
            .split_once(");")
            .unwrap_or_else(|| panic!("{function} must close its recovery-frame request"))
            .0;
        assert!(
            immediate.contains("take_handles_freed_frame()")
                && immediate.contains("take_learned_frame()"),
            "{function} must join the handles-freed take into the immediate-frame request"
        );
    }
}

/// F-T8-1, one tick on scripted clock reads. The gate reads the frame clock
/// at drain − 1 ms, and the tick's work (a 30 ms event drain) then crosses
/// the frame boundary, so any later read sees drain + 29 ms. With separate
/// reads the snapshot and render decisions came from those later reads.
/// The frame rendered and reset the clock with no discovery pass:
/// `(false, true, true)`. With one read per tick, this tick skips the whole
/// frame and the next tick does all of it.
#[test]
fn a_profile_tick_does_the_whole_frame_or_none_of_it() {
    let drain = PROFILE_CADENCE;
    let decide = |reads: [Duration; 3]| {
        let mut reads = reads.into_iter();
        let frame = profile_frame_decisions(|| reads.next().expect("at most three reads"), drain);
        let discovery = discovery_due(frame.since_frame, drain, || false, || false)
            == Some(DiscoveryPass::Frame);
        (discovery, frame.fresh_snapshot, frame.render)
    };
    let crossing = drain + Duration::from_millis(29);
    assert_eq!(
        decide([drain - Duration::from_millis(1), crossing, crossing]),
        (false, false, false),
        "a tick that starts before the frame boundary does none of the frame"
    );
    let next = drain + Duration::from_millis(30);
    assert_eq!(
        decide([next, next, next]),
        (true, true, true),
        "the next tick does all of it"
    );
}

#[test]
fn immediate_exec_recovery_request_schedules_a_whole_profile_frame_once() {
    let drain = PROFILE_CADENCE;
    let rendered = Instant::now();
    let mut last_frame = rendered;
    let after_long_tick = rendered + Duration::from_millis(500);
    request_profile_recovery_frame(&mut last_frame, drain, true, || after_long_tick);
    let mut reads = 0;
    let frame = profile_frame_decisions(
        || {
            reads += 1;
            after_long_tick.duration_since(last_frame)
        },
        drain,
    );
    assert_eq!(reads, 1);
    assert_eq!(
        discovery_due(frame.since_frame, drain, || false, || false),
        Some(DiscoveryPass::Frame)
    );
    assert!(frame.fresh_snapshot && frame.render);
    let mut cache = Some(7);
    assert_eq!(
        profile_tick_snapshot(frame, &mut cache, || Ok(11)).unwrap(),
        11
    );

    // The next completed render takes over the ordinary cadence. A
    // consumed signal cannot keep requesting frames or read another clock.
    last_frame = after_long_tick;
    request_profile_recovery_frame(&mut last_frame, drain, false, || {
        panic!("ordinary cadence needs no recovery clock read")
    });
    let next = profile_frame_decisions(
        || (after_long_tick + Duration::from_millis(1)).duration_since(last_frame),
        drain,
    );
    assert_eq!(
        discovery_due(next.since_frame, drain, || false, || false),
        None
    );
    assert!(!next.fresh_snapshot && !next.render);
}

#[test]
fn no_exec_recovery_request_preserves_profile_cadence_and_pending_stop() {
    let drain = PROFILE_CADENCE;
    let rendered = Instant::now();
    let mut last_frame = rendered;
    request_profile_recovery_frame(&mut last_frame, drain, false, || {
        panic!("ordinary cadence reads no recovery clock")
    });
    assert_eq!(last_frame, rendered);
    let frame = profile_frame_decisions(|| Duration::from_millis(1), drain);
    assert_eq!(
        discovery_due(frame.since_frame, drain, || true, || false),
        Some(DiscoveryPass::PendingStop)
    );
    assert!(!frame.fresh_snapshot && !frame.render);
}

/// One scripted profile tick, offset from the loop's first tick.
#[derive(Clone, Copy)]
struct ScriptedTick {
    start: Duration,
    /// Its passes and its event drain. The gate reads the frame clock
    /// before this work; any later frame decision reads after it.
    work: Duration,
    stop_pending: bool,
}

/// What one scripted tick decided: its discovery pass, whether it read the
/// maps fresh, and whether it rendered.
type TickFrame = (Option<DiscoveryPass>, bool, bool);

/// Drives scripted ticks through the production frame decisions, as
/// `capture_profile` does. Each tick gets `profile_frame_decisions` for its
/// frame, then `discovery_due` on its read for the pass. A render resets the
/// frame clock at the tick's end, where the render block runs. The clock
/// starts a full interval before the first tick, as `capture_profile` sets
/// it.
fn run_profile_ticks(drain: Duration, ticks: &[ScriptedTick]) -> Vec<TickFrame> {
    // Absolute times are shifted by one interval, so the clock starts at 0.
    let mut last_frame = Duration::ZERO;
    ticks
        .iter()
        .map(|tick| {
            let start = drain + tick.start;
            let mut reads = 0;
            let frame = profile_frame_decisions(
                || {
                    reads += 1;
                    let at = if reads == 1 { start } else { start + tick.work };
                    at.saturating_sub(last_frame)
                },
                drain,
            );
            let pass = discovery_due(frame.since_frame, drain, || tick.stop_pending, || false);
            if frame.render {
                last_frame = start + tick.work;
            }
            (pass, frame.fresh_snapshot, frame.render)
        })
        .collect()
}

fn frame_passes(decided: &[TickFrame]) -> usize {
    decided
        .iter()
        .filter(|(pass, _, _)| *pass == Some(DiscoveryPass::Frame))
        .count()
}

fn assert_whole_profile_frames(decided: &[TickFrame]) {
    for (index, &(pass, fresh_snapshot, render)) in decided.iter().enumerate() {
        let frame = pass == Some(DiscoveryPass::Frame);
        assert!(
            frame == fresh_snapshot && frame == render,
            "tick {index}: pass {pass:?}, fresh snapshot {fresh_snapshot}, render {render}"
        );
    }
}

/// F-T8-1: busy 30 ms ticks back to back for 20 s at the 1 s profile
/// default. Every frame must keep its discovery pass, at least 19. The
/// separate reads gave one, the very first. Each later tick that crossed
/// a boundary rendered and reset the clock without a pass, so the next
/// rendering tick's gate always fell 10 ms short.
#[test]
fn busy_profile_ticks_keep_one_discovery_pass_per_frame() {
    let drain = PROFILE_CADENCE;
    let ms = Duration::from_millis;
    let busy: Vec<_> = (0u32..)
        .map(|k| ScriptedTick {
            start: ms(30) * k,
            work: ms(30),
            stop_pending: false,
        })
        .take_while(|tick| tick.start < Duration::from_secs(20))
        .collect();
    let decided = run_profile_ticks(drain, &busy);
    assert!(
        frame_passes(&decided) >= 19,
        "20 s of busy 30 ms ticks gave {} discovery passes",
        frame_passes(&decided)
    );
    assert_whole_profile_frames(&decided);
}

/// F-T8-1: a 200 ms pending-stop service straddles the frame boundary
/// between idle 2 ms ticks. It must not cost the next tick its frame pass.
#[test]
fn a_profile_pending_stop_cannot_skip_the_next_frames_discovery() {
    let drain = PROFILE_CADENCE;
    let ms = Duration::from_millis;
    let idle = |start| ScriptedTick {
        start,
        work: Duration::ZERO,
        stop_pending: false,
    };
    let mut straddle: Vec<_> = (0u32..500).map(|k| idle(ms(2) * k)).collect();
    let service = straddle.len();
    straddle.push(ScriptedTick {
        start: ms(999),
        work: ms(200),
        stop_pending: true,
    });
    // The 1 ms pause slice follows the service, then 2 ms idle polls.
    straddle.extend((0u32..900).map(|k| idle(ms(1200) + ms(2) * k)));
    let decided = run_profile_ticks(drain, &straddle);
    assert_eq!(
        decided[service],
        (Some(DiscoveryPass::PendingStop), false, false),
        "the straddling service does none of the frame"
    );
    assert_eq!(
        decided[service + 1],
        (Some(DiscoveryPass::Frame), true, true),
        "the tick after the service runs the frame's discovery pass"
    );
    assert_whole_profile_frames(&decided);
    assert_eq!(frame_passes(&decided), 3, "frames at 0, 1.2 s and 2.2 s");
}

/// What one scripted tick did through the shared tick path: its
/// discovery pass, its snapshot/render decisions, and the counted frame
/// state after it.
struct TickEffect {
    pass: Option<DiscoveryPass>,
    fresh_snapshot: bool,
    render: bool,
    /// Cumulative frame count after this tick (shared counter).
    frames: u64,
    /// This tick's discovery forced a full sweep (shared cadence).
    force_full: bool,
}

/// Cumulative effect counters over scripted ticks.
#[derive(Default)]
struct TickEffectTotals {
    forced_sweeps: usize,
    fresh_snapshots: usize,
    cached_snapshots: usize,
    renders: usize,
    pending_stops: usize,
}

/// Drives scripted ticks through the production tick path, as
/// `capture_profile` does: `profile_frame_decisions` for the frame, the
/// gate for the pass, the shared counted pass for discovery, the shared
/// snapshot step for the maps, and the frame's render verdict. Discovery,
/// snapshot and render effects are recorded fakes; the decisions, the
/// frame counting and the forced-sweep cadence are production code. The
/// clock starts a full interval before the first tick and a render resets
/// it at the tick's end, as `capture_profile` sets them.
fn run_profile_ticks_with_effects(
    drain: Duration,
    ticks: &[ScriptedTick],
) -> (Vec<TickEffect>, TickEffectTotals) {
    // Absolute times are shifted by one interval, so the clock starts at 0.
    let mut last_frame = Duration::ZERO;
    let mut frames = 0u64;
    let mut cache: Option<u64> = None;
    let mut snapshot_seq = 0u64;
    let mut totals = TickEffectTotals::default();
    let mut effects = Vec::new();
    for tick in ticks {
        let start = drain + tick.start;
        let mut reads = 0;
        let frame = profile_frame_decisions(
            || {
                reads += 1;
                let at = if reads == 1 { start } else { start + tick.work };
                at.saturating_sub(last_frame)
            },
            drain,
        );
        let pass = discovery_due(frame.since_frame, drain, || tick.stop_pending, || false);
        let mut force_full = false;
        if let Some(pass) = pass {
            let counted = count_discovery_pass(&mut frames, pass);
            force_full = counted.force_full;
            match counted.pass {
                DiscoveryPass::Frame => {
                    if force_full {
                        totals.forced_sweeps += 1;
                    }
                }
                DiscoveryPass::PendingStop => {
                    totals.pending_stops += 1;
                }
                // This harness gates with no backlog, so no pass here.
                DiscoveryPass::Backlog => {
                    unreachable!("profile cadence harness admits no backlog pass")
                }
            }
        }
        let mut read_fresh = false;
        profile_tick_snapshot(frame, &mut cache, || {
            read_fresh = true;
            snapshot_seq += 1;
            Ok(snapshot_seq)
        })
        .unwrap();
        if read_fresh {
            totals.fresh_snapshots += 1;
        } else {
            totals.cached_snapshots += 1;
        }
        if frame.render {
            totals.renders += 1;
            last_frame = start + tick.work;
        }
        effects.push(TickEffect {
            pass,
            fresh_snapshot: frame.fresh_snapshot,
            render: frame.render,
            frames,
            force_full,
        });
    }
    (effects, totals)
}

/// What one scripted trace tick did through the shared tick path: its
/// discovery pass, the frame-clock stamp after it, and the counted
/// frame state after it.
struct TraceTickEffect {
    pass: Option<DiscoveryPass>,
    /// Frame-clock stamp after this tick, as an offset from the
    /// driver's clock start (production stamps `Instant::now()` on a
    /// frame pass).
    frame_stamp: Duration,
    /// Cumulative frame count after this tick (shared counter).
    frames: u64,
    /// This tick's discovery forced a full sweep (shared cadence).
    force_full: bool,
}

/// Cumulative effect counters over scripted trace ticks.
#[derive(Default)]
struct TraceTickEffectTotals {
    forced_sweeps: usize,
    pending_stops: usize,
}

/// Drives scripted ticks through the production trace tick path, as
/// `capture_trace` does: `discovery_due` on the frame-clock elapsed,
/// the shared clock-advance step, and the shared counted pass for
/// discovery. Discovery effects are recorded fakes; the gate, the
/// clock advance, the frame counting and the forced-sweep cadence are
/// production code. The clock starts a full interval before the first
/// tick, as `capture_trace` sets it. The gate and the advance share
/// one scripted read per tick: production stamps a fresh `now` right
/// after the gate, before the discovery drain, so the tick's work
/// never shifts the stamp and `work` stays unused here.
fn run_trace_ticks_with_effects(
    drain: Duration,
    ticks: &[ScriptedTick],
) -> (Vec<TraceTickEffect>, TraceTickEffectTotals) {
    let start = Instant::now();
    let mut last_frame = start;
    let mut frames = 0u64;
    let mut totals = TraceTickEffectTotals::default();
    let mut effects = Vec::new();
    for tick in ticks {
        let now = start + drain + tick.start;
        let pass = discovery_due(
            now.duration_since(last_frame),
            drain,
            || tick.stop_pending,
            || false,
        );
        let mut force_full = false;
        if let Some(pass) = pass {
            advance_trace_frame_clock(&mut last_frame, pass, now);
            let counted = count_discovery_pass(&mut frames, pass);
            force_full = counted.force_full;
            match counted.pass {
                DiscoveryPass::Frame => {
                    if force_full {
                        totals.forced_sweeps += 1;
                    }
                }
                DiscoveryPass::PendingStop => {
                    totals.pending_stops += 1;
                }
                // This harness gates with no backlog, so no pass here.
                DiscoveryPass::Backlog => {
                    unreachable!("trace cadence harness admits no backlog pass")
                }
            }
        }
        effects.push(TraceTickEffect {
            pass,
            frame_stamp: last_frame.duration_since(start),
            frames,
            force_full,
        });
    }
    (effects, totals)
}
