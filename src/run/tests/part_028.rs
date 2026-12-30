
/// A stdout that fails for good (a full disk under `> file`) does not take
/// the `-o` trace report with it: the file still gets its EVIDENCE record,
/// and the run fails afterwards naming stdout.
#[test]
fn a_dead_stdout_still_leaves_the_trace_file_sealed() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let mut sink = crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(full)).unwrap();
    let mut stdout_open = true;
    let mut out_file = Some(Vec::new());
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    let mut evidence =
        terminal_evidence_for(scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64));
    let (_, _, tracer) = trace_fixture();
    let error = emit_trace_terminal_accounted(
        &mut evidence,
        CapturePolicy::AggregateOnly,
        DEFAULT_TRACE_MAX_EVENTS,
        false,
        &[],
        &tracer,
        &mut scheduling,
        &mut sink,
        &mut stdout_open,
        &mut out_file,
        false,
        crate::cli::TextVerbosity::Concise,
    )
    .expect_err("a dead stdout still fails the run");
    assert!(format!("{error:#}").contains("stdout"), "{error:#}");
    let file = String::from_utf8(out_file.unwrap()).unwrap();
    assert!(
        file.lines().any(|line| line.starts_with("EVIDENCE ")),
        "the file is sealed: {file}"
    );
}

/// A terminal drain that fails files its named gap on the capture's engine,
/// and the report is still published before the run fails.
#[test]
fn failed_terminal_drains_name_their_gaps_on_the_engine() {
    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let plan = crate::plan::AttachPlan::from_slots(vec![]);
    let mut state = semantics::State::new(&plan);
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut tracker = process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
    let mut malformed_records = 0;
    let mut scheduling = SchedulingAccumulator::default();
    let mut consumers = CaptureConsumers {
        state: &mut state,
        tracker: &mut tracker,
        tracer: None,
        malformed_records: &mut malformed_records,
        scheduling: &mut scheduling,
        stop_quiescence: Default::default(),
    };
    let mut context = (&mut engine, plan, false);
    let result: Result<()> = drain_capture_terminal(
        &mut context,
        &mut consumers,
        None,
        &mut Vec::new(),
        |context, _, _| {
            Ok(TerminalDiscoveryOutcome {
                plan_changed: false,
                plan: &context.1,
                fatal: None,
            })
        },
        |_, _| (Err(anyhow::anyhow!("tail")), None),
        |_, _| Err(anyhow::anyhow!("events")),
        |context| &mut *context.0,
        |context, _| {
            context.2 = true;
            Ok(())
        },
    );
    assert!(result.is_err());
    assert!(context.2, "the report is published");
    let gaps = engine.object_skips_for_test();
    for gap in ["terminal original-root drain", "terminal events drain"] {
        assert!(gaps.iter().any(|skip| skip.subject == gap), "{gap}: {gaps:?}");
    }
}

/// The handoff report names a root tail that did not finish draining.
#[test]
fn an_unfinished_handoff_root_tail_is_a_named_gap() {
    assert!(root_tail_gap(&Ok(OriginalRootDrain::Absent)).is_none());
    for (outcome, reason) in [
        (
            Ok(OriginalRootDrain::Cancelled {
                malformed: 0,
                remaining: 3,
            }),
            crate::report_reasons::HANDOFF_REASON_TAIL_CANCELLED,
        ),
        (
            Ok(OriginalRootDrain::DeadlineAbandoned {
                malformed: 0,
                remaining: 3,
            }),
            crate::report_reasons::HANDOFF_REASON_TAIL_DEADLINE,
        ),
        (Err(anyhow::anyhow!("tail")), crate::report_reasons::HANDOFF_REASON_TAIL_DRAIN),
    ] {
        let gap = root_tail_gap(&outcome).expect(reason);
        assert_eq!(gap.name, HANDOFF_GAP_ORIGINAL_ROOT_TAIL);
        assert_eq!(gap.reason, reason);
    }
}

/// A tick whose control read fails keeps the sample of the last good one, so
/// a spent identity budget stays in the long-run verdict.
#[test]
fn a_failed_identity_tick_keeps_the_last_good_sample() {
    let mut scheduling = SchedulingAccumulator::default();
    scheduling.keep_identity_sample::<()>(Ok(crate::metrics::KernelControl {
        identity_budget_exhausted: true,
        identity_unavailable: 1,
        ..Default::default()
    }));
    let sampled = format!("{:?}", scheduling.longrun);
    scheduling.keep_identity_sample(Err("control cell unreadable"));
    assert_eq!(format!("{:?}", scheduling.longrun), sampled);
}

/// A handoff the settlement committed is named when the run's state ends,
/// unless a path named it already.
#[test]
fn a_committed_handoff_note_is_never_lost() {
    let mut owned = Owned {
        coordinator: PauseCoordinator::degraded_auto(4242, 1),
        child: None,
        pending_handoff: None,
        policy: cli::PausePolicy::Auto,
        kill_on_timeout: false,
        pid: 4242,
        exit_code: None,
        requested_kill: false,
        still_running: true,
        settlement_unknown: false,
        handoff_note: Some(format_handoff_note(4242)),
        error_handoff: false,
        prearm_scope_start_ns: None,
        prearm_release_ns: None,
        run_cgroup: None,
        run_cgroup_retired: None,
        member_stops: None,
    };
    assert_eq!(owned.notes_left(), [format_handoff_note(4242)]);
    assert!(owned.notes_left().is_empty(), "told once");
}

/// A child whose settlement failed leaves the report PARTIAL.
#[test]
fn an_unsettled_child_marks_the_report_partial() {
    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let mut owned = Owned {
        coordinator: PauseCoordinator::degraded_auto(4242, 1),
        child: None,
        pending_handoff: None,
        policy: cli::PausePolicy::Auto,
        kill_on_timeout: false,
        pid: 4242,
        exit_code: None,
        requested_kill: false,
        still_running: false,
        settlement_unknown: false,
        handoff_note: None,
        error_handoff: false,
        prearm_scope_start_ns: None,
        prearm_release_ns: None,
        run_cgroup: None,
        run_cgroup_retired: None,
        member_stops: None,
    };
    let mut evidence = crate::render::tests::evidence();
    let before = evidence.skipped.len();
    note_unsettled_child(&mut evidence, &mut engine, Some(&owned));
    assert_eq!(evidence.skipped.len(), before, "a settled child adds nothing");
    owned.settlement_unknown = true;
    note_unsettled_child(&mut evidence, &mut engine, Some(&owned));
    assert_eq!(evidence.skipped.len(), before + 1);
    assert!(evidence.run_tree_handed_back.is_some());
}
