
/// Data always, degraded terminal order: `run_terminal` publishes the `-o`
/// report before failing with the terminal read error, so a degraded
/// snapshot still seals its report and the run exits nonzero. The degraded
/// read error joins the stored seal union (never a second tail that a
/// pinned failure would shadow), and that union's return follows the
/// commit. Deleting the union member or the return must fail this test.
#[test]
fn degraded_terminal_publishes_before_failing_with_terminal_error() {
    let terminal =
        crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    assert_eq!(
        terminal
            .matches("terminal_seal_errors(snapshot_error, &snapshot, pinned_error)")
            .count(),
        1,
        "run_terminal stores the degraded read error with the other seal errors"
    );
    assert!(
        !terminal.contains("snapshot.terminal_error()"),
        "no separate degraded tail that a coincident pinned failure would shadow"
    );
    let union = terminal
        .find("terminal_seal_errors(")
        .expect("run_terminal builds the seal union");
    let commit = terminal
        .find("commit_streamed_report(out_file)")
        .expect("run_terminal publishes the -o report");
    let failure = terminal
        .rfind("if let Some(error) = terminal_error {\n            return Err(error);")
        .expect("run_terminal fails with the stored seal errors");
    assert!(
        union < commit && commit < failure,
        "the union is stored before publication and fails the run after the commit"
    );
    let helper =
        crate::test_support::split_sources::item_body("src/run.rs", "fn terminal_seal_errors");
    assert!(
        helper.contains("snapshot\n        .terminal_error()")
            && helper.contains(
                "combine_terminal_errors([snapshot_error, degraded_error, pinned_error])"
            ),
        "the helper folds the degraded read error between the fallback and pinned errors"
    );
}

/// Both streamed sinks commit through the recovery-aware helper: the
/// profile and metrics closures share one mapping (a recovery-dir save
/// suppresses the stdout rescue; anything else keeps it as the last
/// resort), so neither site can drift to a bare commit.
#[test]
fn both_streamed_sinks_commit_through_the_recovery_aware_helper() {
    let terminal =
        crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    assert_eq!(
        terminal.matches("commit_streamed_report(out_file)").count(),
        2,
        "the profile and metrics closures share the recovery-aware commit helper"
    );
}

/// F1 twin, coincident double fault: a degraded terminal snapshot (never
/// acquired) and a failed pinned-identity check both survive in the
/// returned chain, and a later publication failure keeps both too.
#[test]
fn degraded_snapshot_and_pinned_failure_both_survive_the_seal() {
    let degraded = metrics::CaptureSnapshot::degraded_legacy(
        "stats_unread",
        "reading STATS map: map gone".into(),
    );
    let stored = terminal_seal_errors(
        None,
        &degraded,
        Some(
            anyhow::anyhow!("pinned provider fstat failed")
                .context("revalidating pinned provider identity"),
        ),
    )
    .expect("both failures are kept");
    let message = format!("{stored:#}");
    assert!(message.contains("reading STATS map: map gone"), "{message}");
    assert!(
        message.contains("pinned provider fstat failed"),
        "{message}"
    );
    assert!(
        message.contains("revalidating pinned provider identity"),
        "{message}"
    );
    let published = terminal_publication_error(Some(stored), anyhow::anyhow!("writing -o failed"));
    let message = format!("{published:#}");
    assert!(message.contains("reading STATS map: map gone"), "{message}");
    assert!(
        message.contains("pinned provider fstat failed"),
        "{message}"
    );
    assert!(message.contains("writing -o failed"), "{message}");
}

/// Healthy twin: a clean snapshot with no fallback and no pinned failure
/// stores nothing, and a degraded snapshot alone is kept on its own.
#[test]
fn clean_terminal_stores_no_seal_error_and_degraded_alone_is_kept() {
    let clean = metrics::CaptureSnapshot::empty();
    assert!(terminal_seal_errors(None, &clean, None).is_none());
    let degraded = metrics::CaptureSnapshot::degraded_legacy(
        "stats_unread",
        "reading STATS map: map gone".into(),
    );
    let alone = terminal_seal_errors(None, &degraded, None).expect("the read error is kept");
    assert_eq!(format!("{alone:#}"), "reading STATS map: map gone");
}

/// The terminal-seal test context: a plan the discovery closure hands
/// back, one gap flag per terminal drain, and a publication flag.
struct TerminalSealContext {
    plan: crate::plan::AttachPlan,
    drain_gap: bool,
    root_gap: bool,
    published: bool,
}

impl TerminalSealContext {
    fn new() -> Self {
        Self {
            plan: crate::plan::AttachPlan::from_slots(vec![]),
            drain_gap: false,
            root_gap: false,
            published: false,
        }
    }
}

/// Owned terminal consumers: the state keeps no borrow on the plan it
/// was built from, so the fixture owns the live consumers only.
struct TerminalSealSetup {
    state: semantics::State,
    tracker: process::Tracker,
    malformed: u64,
    scheduling: SchedulingAccumulator,
}

impl TerminalSealSetup {
    fn new() -> Self {
        let plan = crate::plan::AttachPlan::from_slots(vec![]);
        let state = semantics::State::new(&plan);
        let tracker =
            process::Tracker::for_producer(crate::events::EventsDomain::test_standin(7), 16);
        Self {
            state,
            tracker,
            malformed: 0,
            scheduling: SchedulingAccumulator::default(),
        }
    }

    fn consumers(&mut self) -> CaptureConsumers<'_> {
        CaptureConsumers {
            state: &mut self.state,
            tracker: &mut self.tracker,
            tracer: None,
            malformed_records: &mut self.malformed,
            scheduling: &mut self.scheduling,
            stop_quiescence: crate::render::StopQuiescence {
                state: crate::render::QuiescenceState::NotReached,
                post_q_events: false,
                post_q_discovery: false,
            },
        }
    }
}

/// A failed terminal events drain still seals: the named gap is filed,
/// publication runs from partial state, and the drain error returns so
/// the run exits nonzero.
#[test]
fn terminal_events_drain_failure_still_seals_with_a_named_gap() {
    let mut setup = TerminalSealSetup::new();
    let mut consumers = setup.consumers();
    let mut context = TerminalSealContext::new();
    let mut diagnostics = Vec::new();
    let result: Result<()> = drain_capture_terminal_with(
        &mut context,
        &mut consumers,
        None,
        &mut diagnostics,
        |context, _, _| {
            Ok(TerminalDiscoveryOutcome {
                plan_changed: false,
                plan: &context.plan,
                fatal: None,
            })
        },
        |_, _| (Ok(OriginalRootDrain::Absent), None),
        |context| context.root_gap = true,
        |_, _| Err(anyhow::anyhow!("ring read failed")),
        |context| context.drain_gap = true,
        |context, _| {
            context.published = true;
            Ok(())
        },
    );
    let error = result.expect_err("a failed terminal drain must fail the run");
    assert!(
        format!("{error:#}").contains("ring read failed"),
        "the drain error must survive the seal: {error:#}"
    );
    assert!(
        context.drain_gap,
        "the drain failure must file its named gap"
    );
    assert!(!context.root_gap, "no root failure happened");
    assert!(
        context.published,
        "a failed terminal drain must still publish"
    );
}

/// Healthy twin: a healthy terminal events drain seals cleanly with no
/// gap and no error.
#[test]
fn terminal_events_drain_success_seals_without_a_gap() {
    let mut setup = TerminalSealSetup::new();
    let mut consumers = setup.consumers();
    let mut context = TerminalSealContext::new();
    let mut diagnostics = Vec::new();
    let result: Result<()> = drain_capture_terminal_with(
        &mut context,
        &mut consumers,
        None,
        &mut diagnostics,
        |context, _, _| {
            Ok(TerminalDiscoveryOutcome {
                plan_changed: false,
                plan: &context.plan,
                fatal: None,
            })
        },
        |_, _| (Ok(OriginalRootDrain::Absent), None),
        |context| context.root_gap = true,
        |_, _| Ok(()),
        |context| context.drain_gap = true,
        |context, _| {
            context.published = true;
            Ok(())
        },
    );
    result.expect("a healthy terminal drain must seal cleanly");
    assert!(
        !context.drain_gap && !context.root_gap,
        "a healthy seal files no gap"
    );
    assert!(context.published, "a healthy seal publishes");
}

/// A failed terminal original-root tail drain still seals: the named
/// gap is filed, publication runs with no completed tail, and the root
/// error returns so the run exits nonzero.
#[test]
fn terminal_root_drain_failure_still_seals_with_a_named_gap() {
    let mut setup = TerminalSealSetup::new();
    let mut consumers = setup.consumers();
    let mut context = TerminalSealContext::new();
    let mut diagnostics = Vec::new();
    let result: Result<()> = drain_capture_terminal_with(
        &mut context,
        &mut consumers,
        None,
        &mut diagnostics,
        |context, _, _| {
            Ok(TerminalDiscoveryOutcome {
                plan_changed: false,
                plan: &context.plan,
                fatal: None,
            })
        },
        |_, _| (Err(anyhow::anyhow!("root ring read failed")), None),
        |context| context.root_gap = true,
        |_, _| Ok(()),
        |context| context.drain_gap = true,
        |context, _| {
            context.published = true;
            Ok(())
        },
    );
    let error = result.expect_err("a failed root drain must fail the run");
    assert!(
        format!("{error:#}").contains("root ring read failed"),
        "the root error must survive the seal: {error:#}"
    );
    assert!(context.root_gap, "the root failure must file its named gap");
    assert!(!context.drain_gap, "no events-drain failure happened");
    assert!(context.published, "a failed root drain must still publish");
}

/// Healthy twin: a healthy terminal root drain seals cleanly with no
/// gap and no error.
#[test]
fn terminal_root_drain_success_seals_without_a_gap() {
    let mut setup = TerminalSealSetup::new();
    let mut consumers = setup.consumers();
    let mut context = TerminalSealContext::new();
    let mut diagnostics = Vec::new();
    let result: Result<()> = drain_capture_terminal_with(
        &mut context,
        &mut consumers,
        None,
        &mut diagnostics,
        |context, _, _| {
            Ok(TerminalDiscoveryOutcome {
                plan_changed: false,
                plan: &context.plan,
                fatal: None,
            })
        },
        |_, _| (Ok(OriginalRootDrain::Absent), None),
        |context| context.root_gap = true,
        |_, _| Ok(()),
        |context| context.drain_gap = true,
        |context, _| {
            context.published = true;
            Ok(())
        },
    );
    result.expect("a healthy root drain must seal cleanly");
    assert!(
        !context.drain_gap && !context.root_gap,
        "a healthy seal files no gap"
    );
    assert!(context.published, "a healthy seal publishes");
}

/// An unusable capture stdout degrades to a closed sink: the named gap
/// is filed, the run starts closed, and the deferred failure fails the
/// run after publication.
#[test]
fn unavailable_capture_stdout_degrades_to_a_closed_sink_with_a_gap() {
    let gap = std::cell::Cell::new(false);
    let opened = open_capture_stdout(
        || gap.set(true),
        || {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "fd 1 closed",
            ))
        },
        SignalState::new().stop_token(),
    )
    .expect("a degraded open must still hand back a sink");
    assert!(gap.get(), "the failure must file its named gap");
    assert!(!opened.open, "a degraded run starts with stdout closed");
    let deferred = opened
        .deferred
        .expect("a degraded run must fail after publication");
    assert!(
        format!("{deferred:#}").contains("opening capture stdout"),
        "the deferred failure must name the open: {deferred:#}"
    );
    // The degraded sink is safe to hold: nothing is written through it
    // (callers start closed), but a write would reach /dev/null.
    let mut sink = opened.sink;
    use std::io::Write as _;
    sink.write_all(b"x")
        .expect("a degraded sink stays writable");
}

/// Healthy twin: a live stdout opens live with no gap and nothing
/// deferred.
#[test]
fn available_capture_stdout_opens_live_with_no_gap() {
    let gap = std::cell::Cell::new(false);
    let opened = open_capture_stdout(
        || gap.set(true),
        crate::sink::stdout_sink,
        SignalState::new().stop_token(),
    )
    .expect("a live stdout must open");
    assert!(!gap.get(), "a live open files no gap");
    assert!(opened.open, "a live open stays open");
    assert!(opened.deferred.is_none(), "a live open defers nothing");
}

/// The opener wires whatever `open` returns to the capture's stop
/// token: the sink is opened first and the stop observed after, so a
/// construct-time snapshot would fail — only live sharing sheds the
/// stalled injected sink promptly with counters instead of waiting
/// out the budget.
#[test]
fn opener_wires_the_returned_sink_to_the_stop_flag() {
    use std::io::Write as _;
    let interrupted = SignalState::new();
    // A stalled injected open: fill the pipe, then hold it.
    let (writer, reader) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut filler = writer.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    let chunk = vec![7u8; 65536];
    while filler.write(&chunk).is_ok() {}
    drop(filler);
    let opened = open_capture_stdout(
        || {},
        || {
            use std::os::unix::io::AsRawFd as _;
            crate::sink::sink_on_fd(writer.as_raw_fd())
        },
        interrupted.stop_token(),
    )
    .expect("a live open must hand back a sink");
    assert!(opened.open);
    // The stop lands after the open: the sink must share it live.
    interrupted.observe(libc::SIGINT);
    let mut sink = opened.sink;
    sink.begin_tick(std::time::Duration::from_millis(250));
    let payload = vec![8u8; 4096];
    sink.write_all(&payload).unwrap();
    sink.flush().unwrap();
    let drops = sink.take_drops();
    assert_eq!(drops.timeouts, 1);
    assert_eq!(drops.dropped_bytes, payload.len() as u64);
    assert_eq!(
        drops.cancelled_sheds, 1,
        "a wired open must take the cancel path, not the budget path"
    );
    drop(reader);
}

/// A terminal identity revalidation whose `fstat` itself failed
/// degrades to a named gap and fails after publication; the caller
/// latches fail-closed identity beside it.
#[test]
fn failed_identity_revalidation_degrades_to_a_gap_and_fails() {
    let gap = std::cell::Cell::new(false);
    let error = terminal_identity_or_gap(
        || gap.set(true),
        Err("/prov/p11.so: Bad file descriptor".to_string()),
    )
    .expect_err("a failed revalidation must fail the run");
    assert!(gap.get(), "the failure must file its named gap");
    assert!(
        format!("{error:#}").contains("revalidating pinned provider identity"),
        "the failure must name the revalidation: {error:#}"
    );
}

/// Healthy twins: a proven identity check — changed or not — passes
/// through with no gap.
#[test]
fn proven_identity_checks_pass_through_without_a_gap() {
    for changed in [false, true] {
        let gap = std::cell::Cell::new(false);
        terminal_identity_or_gap(|| gap.set(true), Ok(!changed))
            .expect("a proven check must pass through");
        assert!(!gap.get(), "a proven check files no gap");
    }
}

/// A failure deferred past publication still fails the run: a sealed
/// document keeps its error, and a failed seal keeps both errors.
#[test]
fn deferred_failure_fails_after_publication() {
    assert!(
        combine_deferred_failure::<()>(Ok(()), None).is_ok(),
        "no deferral leaves a sealed result standing"
    );
    assert!(
        combine_deferred_failure::<()>(Err(anyhow::anyhow!("seal failed")), None).is_err(),
        "no deferral leaves a failed seal failing"
    );
    let error = combine_deferred_failure::<()>(Ok(()), Some(anyhow::anyhow!("stdout failed")))
        .expect_err("a deferred failure must fail a sealed run");
    assert!(
        error.to_string().contains("stdout failed"),
        "the deferred failure must survive: {error:#}"
    );
    let error = combine_deferred_failure::<()>(
        Err(anyhow::anyhow!("seal failed")),
        Some(anyhow::anyhow!("stdout failed")),
    )
    .expect_err("a deferred failure must fail a failed seal");
    let message = format!("{error:#}");
    assert!(
        message.contains("stdout failed") && message.contains("seal failed"),
        "either error dropped: {message}"
    );
}

/// A degraded-stdout trace that then hits a quiesce failure keeps both
/// errors: the deferred stdout failure joins the quiesce error union at
/// the quiesce-error terminal exactly as at the normal terminals, so
/// the report names it and the run exits nonzero.
#[test]
fn trace_quiesce_error_with_degraded_stdout_names_both_failures() {
    let mut deferred: Option<anyhow::Error> = Some(
        anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "fd 1 closed",
        ))
        .context("opening capture stdout"),
    );
    let error = finish_quiesce_error(
        anyhow::anyhow!("quiesce failure"),
        Ok(CaptureEnd::DurationExpired),
        &mut (),
        |_| {},
        |_, _| Ok(()),
        |_| combine_deferred_failure(Ok(()), deferred.take()),
        |_| Ok(()),
    );
    let message = format!("{error:#}");
    assert!(
        message.contains("quiesce failure") && message.contains("opening capture stdout"),
        "either error dropped: {message}"
    );
}

/// Both capture paths file the terminal-drain gaps, open stdout
/// through the degrading opener, and report the deferred failure after
/// publication at both terminals (quiesce-error and normal): a
/// degraded-stdout run that then hits a quiesce failure still names
/// the deferred failure and exits nonzero.
#[test]
fn terminal_drain_and_stdout_degradations_are_wired_at_both_capture_paths() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, body, deferred) in [("capture_profile", profile, 2), ("capture_trace", trace, 2)]
    {
        for site in [
            "note_terminal_events_drain_failure()",
            "note_terminal_original_root_drain_failure()",
            "open_capture_stdout(",
        ] {
            assert!(body.contains(site), "{function} must wire {site}");
        }
        assert_eq!(
            body.matches("combine_deferred_failure(").count(),
            deferred,
            "{function} must fail the deferred stdout error after publication"
        );
    }
}

/// Every terminal identity revalidation — one in the profile seal, two
/// bracketing the trace map read — degrades through the shared helper.
#[test]
fn terminal_identity_degradation_is_wired_at_every_revalidation_site() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    assert_eq!(
        profile.matches("terminal_identity_or_gap(").count(),
        1,
        "the profile seal must degrade its revalidation"
    );
    assert_eq!(
        trace.matches("terminal_identity_or_gap(").count(),
        2,
        "the trace seal must degrade both revalidations"
    );
}

/// v070r2 RED: a pinned-object revalidation failure after the profile
/// snapshot sealed must degrade to a gap plus a combined error, never an
/// early return that discards the sealed report (data-always).
#[test]
fn terminal_pinned_check_degrades_to_a_gap_in_profile() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let terminal = profile.split_once("fn run_terminal(").unwrap().1;
    assert_eq!(
        terminal.matches("terminal_identity_or_gap(").count(),
        1,
        "run_terminal must degrade the pinned check instead of an early `?`"
    );
    assert!(
        terminal.contains("pinned_error"),
        "run_terminal must keep the pinned failure for its gap and error"
    );
    assert!(
        !terminal.contains(".check_unchanged()?")
            && !terminal.contains(".check_unchanged().map_err("),
        "run_terminal must not revalidate pins directly with an early return"
    );
}

/// v070r2 RED: trace pinned/prearm failures must degrade like the aggregate
/// reads (gap plus combined error), never discard the sealed EVIDENCE.
/// Scoped to the terminal drain region: the live tick loop keeps its own
/// pin sweep, which fails the tick (sealed with a loop gap), not the seal.
#[test]
fn terminal_pinned_and_prearm_checks_degrade_to_gaps_in_trace() {
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    let terminal = trace.split_once("drain_capture_terminal_with(").unwrap().1;
    assert_eq!(
        terminal.matches("terminal_identity_or_gap(").count(),
        2,
        "both trace pinned checks must degrade instead of an early `?`"
    );
    assert!(
        terminal.contains("watch_error"),
        "the trace watch-kernel read must seal from a default with its error kept"
    );
    assert!(
        !terminal.contains(".check_unchanged()?")
            && !terminal.contains(".check_unchanged().map_err("),
        "trace terminal must not revalidate pins directly with an early return"
    );
    assert!(
        !terminal.contains("prearm_terminal_kernel(context.1)?"),
        "the watch-kernel read must not discard the sealed reports with `?`"
    );
}

/// v070r2: the settlement-unknown terminal mapping through the real
/// evidence wiring: absent child and handoff, one gap, present run tree,
/// PARTIAL with a concrete gap. The healthy twin keeps the child with no
/// settlement gap and no `skipped` verdict cause.
#[test]
fn settlement_unknown_maps_to_absent_child_with_gap_and_partial() {
    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let build = |child: Option<bool>, handoff: Option<u32>| {
        evidence_for(
            &engine,
            engine.capture_facts(),
            0,
            false,
            false,
            Default::default(),
            crate::render::ObjectCaptureEvidence::for_build(cfg!(
                feature = "stub-object-attributes"
            )),
            &[],
            &[],
            crate::metrics::KernelEvidence::default(),
            crate::process::TrackingEvidence::default(),
            0,
            &state,
            false,
            true,
            Default::default(),
            0,
            None,
            child,
            false,
            crate::render::SchedulingEvidence::default(),
            None,
            handoff,
            None,
            0,
        )
    };
    // Healthy twin: a settled running child handed back, no settlement gap.
    let mut healthy = build(Some(true), Some(1234));
    assert_eq!(healthy.child_still_running, Some(true));
    assert_eq!(healthy.handoff_child_pid, Some(1234));
    assert_eq!(
        healthy.run_tree_handed_back,
        Some(engine.run_tree_handed_back())
    );
    healthy.apply_stop_quiescence(crate::render::StopQuiescence::default());
    healthy.settle_terminal(true);
    assert!(healthy.skipped.is_empty());
    assert_eq!(healthy.completeness, "PARTIAL");
    assert!(
        !healthy.gap_classes.observation.causes.contains(&"skipped"),
        "no settlement gap without an unsettled child: {:?}",
        healthy.gap_classes.observation.causes
    );

    // Failure twin: the terminal mapping for an unsettled child.
    let mut unknown = build(None, None);
    // `evidence_for` derives no run tree from an absent child; the terminal
    // restores the count measured before settlement.
    assert_eq!(unknown.run_tree_handed_back, None);
    unknown.skipped.push(crate::render::SkippedOut {
        name: "discovery subject".into(),
        reason: "discovery unavailable".into(),
    });
    unknown.run_tree_handed_back = Some(engine.run_tree_handed_back());
    unknown.apply_stop_quiescence(crate::render::StopQuiescence::default());
    unknown.settle_terminal(true);
    assert_eq!(unknown.child_still_running, None);
    assert_eq!(unknown.handoff_child_pid, None);
    assert_eq!(
        unknown.run_tree_handed_back,
        Some(engine.run_tree_handed_back())
    );
    assert_eq!(unknown.skipped.len(), 1);
    assert_eq!(unknown.completeness, "PARTIAL");
    assert_eq!(unknown.verdict_detail, crate::render::VERDICT_CONCRETE_GAP);
    assert!(
        unknown.gap_classes.observation.causes.contains(&"skipped"),
        "the settlement gap must land as a verdict cause: {:?}",
        unknown.gap_classes.observation.causes
    );
    let json = serde_json::to_value(&unknown).expect("evidence serializes");
    assert!(json.get("child_still_running").is_none());
    assert_eq!(
        json["run_tree_handed_back"],
        serde_json::json!(engine.run_tree_handed_back())
    );
    assert_eq!(json["completeness"], "PARTIAL");
}

/// v070r2: the snapshot fallbacks through the real seal-plus-gap wiring:
/// profile seals stale from the last good snapshot, trace seals unknown
/// from empty reports and default kernel evidence, each with a gap and a
/// concrete PARTIAL.
#[test]
fn snapshot_fallback_seals_with_gap_and_partial() {
    use p11scope_ebpf_common::CounterMode;
    // Profile: a failed terminal read seals from the last good snapshot.
    let mut fixture = crate::metrics::ConsumerFixture::new();
    let last_good = fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let diagnosed = std::cell::Cell::new(false);
    let (snapshot, error) = seal_terminal_or_last_good(
        Some(&last_good),
        Err(anyhow::anyhow!("STATS map gone")),
        |_| diagnosed.set(true),
    )
    .expect("a last good value always seals");
    assert_eq!(snapshot.reports()[0].calls, 5);
    assert!(error.is_some());
    assert!(diagnosed.get());
    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let mut ev = evidence_for(
        &engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        crate::render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &[],
        crate::metrics::KernelEvidence::default(),
        crate::process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        false,
        crate::render::SchedulingEvidence::default(),
        None,
        None,
        None,
        0,
    );
    ev.skipped.push(crate::render::SkippedOut {
        name: "discovery subject".into(),
        reason: "discovery unavailable".into(),
    });
    ev.apply_stop_quiescence(crate::render::StopQuiescence::default());
    ev.settle_terminal(true);
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.verdict_detail, crate::render::VERDICT_CONCRETE_GAP);

    // Trace: failed aggregate reads seal unknown with a gap.
    let empty_reports: Vec<crate::metrics::SlotReport> = Vec::new();
    let (reports, reports_error) = seal_terminal_or_last_good(
        Some(&empty_reports),
        Err(anyhow::anyhow!("STATS map gone")),
        |_| {},
    )
    .expect("a synthetic empty fallback always seals");
    assert!(reports.is_empty());
    assert!(reports_error.is_some());
    let default_kernel = crate::metrics::KernelEvidence::default();
    let (kernel, kernel_error) = seal_terminal_or_last_good(
        Some(&default_kernel),
        Err(anyhow::anyhow!("kernel evidence gone")),
        |_| {},
    )
    .expect("a synthetic default fallback always seals");
    assert_eq!(kernel.ring_loss, 0);
    assert!(kernel_error.is_some());
}

/// v070r2: terminal errors combine keeping every layer: nothing when all
/// succeeded, the single failure otherwise, an `also failed` chain when
/// several failed (with `None` entries skipped).
#[test]
fn terminal_errors_combine_keeping_every_layer() {
    assert!(combine_terminal_errors([None, None]).is_none());
    let single = combine_terminal_errors([None, Some(anyhow::anyhow!("pinned failed"))])
        .expect("a single failure is kept");
    assert_eq!(format!("{single:#}"), "pinned failed");
    let both = combine_terminal_errors([
        Some(anyhow::anyhow!("snapshot failed")),
        None,
        Some(anyhow::anyhow!("pinned failed")),
    ])
    .expect("failures combine");
    let message = format!("{both:#}");
    assert!(message.contains("snapshot failed"), "{message}");
    assert!(message.contains("pinned failed"), "{message}");
    assert!(message.contains("also failed"), "{message}");
}

/// v070r3 RED: run_terminal must seal events-only when no snapshot was
/// ever acquired, never return early without a report (data-always).
#[test]
fn terminal_without_last_good_seals_events_only_in_profile() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let terminal = profile.split_once("fn run_terminal(").unwrap().1;
    assert!(
        terminal.contains("seal_terminal_snapshot(last_good, acquired)"),
        "run_terminal must seal through the events-only fallback instead of an early `?`"
    );
    assert!(
        !terminal.contains("seal_terminal_or_last_good"),
        "run_terminal must not return the unsealable error early without a report"
    );
}

/// v070r3 RED: a failed terminal trace-loss report must degrade like the
/// reads (named gap plus combined error), never return early without
/// EVIDENCE (data-always). Scoped to the terminal drain region like the
/// pinned/prearm pins.
#[test]
fn terminal_trace_loss_degrades_to_a_gap_in_trace() {
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    let terminal = trace.split_once("drain_capture_terminal_with(").unwrap().1;
    assert!(
        terminal.contains("loss_error"),
        "the trace terminal must keep the loss failure for its gap and error"
    );
    assert!(
        !terminal
            .contains("report_trace_loss(context.1, context.4, context.5, context.6, context.7)?"),
        "the loss report must not discard the seal with an early `?`"
    );
}
