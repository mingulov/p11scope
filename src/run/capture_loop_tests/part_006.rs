
/// v070r3: a failed terminal snapshot with no last good value seals
/// events-only (empty reports, default kernel evidence) with the failure
/// kept for the nonzero exit, landing PARTIAL through the terminal gap;
/// a clean read seals fresh with no error; the last-good fallback is
/// unchanged.
#[test]
fn terminal_snapshot_without_last_good_seals_events_only() {
    use p11scope_ebpf_common::CounterMode;
    // Failure twin: no last good value, failed read.
    let (snapshot, error) = seal_terminal_snapshot(None, Err(anyhow::anyhow!("STATS map gone")));
    assert!(snapshot.reports().is_empty());
    assert_eq!(
        snapshot.kernel_evidence(),
        crate::metrics::KernelEvidence::default()
    );
    let message = format!("{:#}", error.expect("the failure stays an error"));
    assert!(message.contains("STATS map gone"), "{message}");
    // The events-only seal still lands PARTIAL through the terminal gap.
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
        &Default::default(),
        snapshot.reports(),
        snapshot.kernel_evidence(),
        crate::process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        crate::render::SchedulingEvidence::default(),
        None,
        None,
        0,
        None,
    );
    ev.skipped.push(crate::render::SkippedOut {
        name: "discovery subject".into(),
        reason: "discovery unavailable".into(),
    });
    ev.apply_stop_quiescence(crate::render::StopQuiescence::default());
    ev.settle_terminal();
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.verdict_detail, crate::render::VERDICT_CONCRETE_GAP);
    // Healthy twin: a clean read seals fresh with no error.
    let (snapshot, error) = seal_terminal_snapshot(None, Ok(metrics::CaptureSnapshot::empty()));
    assert!(snapshot.reports().is_empty());
    assert!(error.is_none());
    // Stale twin: the last-good fallback is unchanged.
    let mut fixture = crate::metrics::ConsumerFixture::new();
    let last_good = fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let (snapshot, error) =
        seal_terminal_snapshot(Some(&last_good), Err(anyhow::anyhow!("STATS map gone")));
    assert_eq!(snapshot.reports()[0].calls, 5);
    assert!(error.is_some());
}

/// v070r2: a publication failure after the seal keeps the stored seal
/// errors instead of dropping them: alone it passes through, beside a
/// stored failure both layers survive.
#[test]
fn terminal_publication_failure_keeps_the_stored_seal_errors() {
    let alone = terminal_publication_error(None, anyhow::anyhow!("writing stdout"));
    assert_eq!(format!("{alone:#}"), "writing stdout");
    let both = terminal_publication_error(
        Some(anyhow::anyhow!("snapshot failed")),
        anyhow::anyhow!("writing stdout"),
    );
    let message = format!("{both:#}");
    assert!(message.contains("snapshot failed"), "{message}");
    assert!(message.contains("writing stdout"), "{message}");
    assert!(
        message.contains("terminal publication also failed"),
        "{message}"
    );
}

/// The last reading comes to a record that was begun and not finished. Nobody
/// reads the ring again, so the calls behind it are lost: the reading says that
/// calls may remain. A live reading does not, or it would spin on that record.
#[test]
fn the_last_reading_says_that_calls_stand_behind_an_unfinished_record() {
    use crate::events::TERMINAL_DRAIN_BOUND;

    for trace in [false, true] {
        for (quantum, says) in [(LIVE_POLL_QUANTUM, false), (TERMINAL_DRAIN_BOUND, true)] {
            let plan = open_plan();
            let mut state = semantics::State::new(&plan);
            let mut tracker = tracker();
            let scope = Scope::Pid(std::process::id());
            let mut tracer = canary_tracer(&plan);
            let mut script = ScriptedRecords::events([open_event(1), open_event(2)], usize::MAX);
            script.block_front();
            let mut drain = EventDrain::over_test_domain(script, 1);
            let mut read = |drain: &mut EventDrain<ScriptedRecords>| {
                if trace {
                    drain_trace_events_from(
                        drain,
                        &mut None,
                        &mut state,
                        &mut tracker,
                        &scope,
                        &mut tracer,
                        &mut Vec::new(),
                        &mut true,
                        &mut None::<Vec<u8>>,
                        Some(quantum),
                    )
                } else {
                    drain_profile_events(drain, &mut state, &mut tracker, &scope, Some(quantum))
                }
                .unwrap()
            };
            let case = format!("trace={trace} quantum={quantum}");
            assert_eq!(read(&mut drain), (0, says), "{case}");
            assert_eq!(drain.source().remaining(), 2, "{case}");
            drain.source_mut().release_front();
            assert_eq!(read(&mut drain), (0, false), "{case}: read to the end");
            assert_eq!(drain.source().remaining(), 0, "{case}");
        }
    }
}

/// A stopped child and a learned file attach their hooks before the discovery
/// pass of the tick, which then reports no change. The first calls through
/// those hooks are read by the new plan all the same.
#[test]
fn capture_tick_reads_calls_by_a_plan_that_an_earlier_step_changed() {
    for trace_mode in [false, true] {
        let empty = crate::plan::AttachPlan::from_slots(vec![]);
        let mut state = semantics::State::new(&empty);
        let mut tracker = tracker();
        let mut tracer = trace::Tracer::new(&empty);
        let mut malformed_records = 0;
        let mut context = context(open_plan(), [open_event(11)]);
        let mut scheduling = SchedulingAccumulator::default();
        let mut consumers = CaptureConsumers {
            state: &mut state,
            tracker: &mut tracker,
            tracer: trace_mode.then_some(&mut tracer),
            malformed_records: &mut malformed_records,
            scheduling: &mut scheduling,
            stop_quiescence: Default::default(),
        };
        capture_tick_with(
            &mut context,
            &mut consumers,
            |context: &mut TickContext, _| Ok((false, false, &context.plan)),
            |_| Ok(None),
            |context, consumers| {
                drain_tick(context, consumers).map_err(ObserverFatal::lift_test)?;
                Ok(None)
            },
            |_, _| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(state.sessions().opened, 1);
        assert_eq!(state.semantic_evidence().semantic_capture_failures, 0);
        if trace_mode {
            let stdout = String::from_utf8_lossy(&context.stdout);
            assert!(stdout.contains(" C_OpenSession "), "{stdout}");
            assert!(stdout.contains("sess#"), "{stdout}");
        }
    }
}

/// A call through a hook that the followed plan does not have: what it used
/// is not known, and the report counts it as lost.
#[test]
fn a_call_through_an_unknown_hook_counts_as_a_lost_detail() {
    let mut state = semantics::State::new(&crate::plan::AttachPlan::from_slots(vec![]));
    state.observe_process(semantics::ProcessKey::from_pid(100), &open_event(11));
    assert_eq!(state.sessions().opened, 0);
    assert_eq!(state.semantic_evidence().semantic_capture_failures, 1);
}
