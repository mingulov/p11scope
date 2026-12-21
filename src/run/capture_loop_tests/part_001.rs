
#[test]
fn profile_counter_consumers_share_collection_at_both_terminal_paths() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    assert_eq!(
        profile
            .matches("metrics::CaptureCollection::new(counter_inputs)")
            .count(),
        1
    );
    assert_eq!(profile.matches("collection.fresh(").count(), 1);
    let compact: String = profile.chars().filter(|ch| !ch.is_whitespace()).collect();
    assert_eq!(compact.matches("context.6.terminal(").count(), 1);
    assert_eq!(
        profile.matches("&mut collection,").count(),
        2,
        "both normal and quiesce-error finalizers retain the actual live collector"
    );
    let terminal = profile.split_once("fn run_terminal(").unwrap().1;
    assert!(!terminal.contains("last_snapshot"));
    assert!(!terminal.contains("profile_tick_snapshot("));
}

#[test]
fn profile_counter_modes_share_the_live_and_terminal_collection() {
    use p11scope_ebpf_common::CounterMode;
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let mut fixture = metrics::ConsumerFixture::new();
        let mut cache = None;
        let live = profile_tick_snapshot(
            ProfileFrame {
                since_frame: Duration::ZERO,
                fresh_snapshot: true,
                render: true,
            },
            &mut cache,
            || fixture.fresh(mode, 1, 5, None),
        )
        .unwrap();
        assert_eq!(live.reports()[0].calls, 5);
        assert_eq!(live.reports()[0].mode, mode);
        assert_eq!(live.reports()[0].rv_counts[&0x1_0000_0001], 2);
        let terminal = fixture.terminal(mode, 1, 8, None).unwrap();
        assert_eq!(terminal.reports()[0].calls, 8);
        assert_eq!(metrics::ConsumerFixture::delta(&terminal), Some(3));
        assert!(metrics::ConsumerFixture::terminal_eligible(&terminal));
        assert_eq!(fixture.reads(), (2, 0));
    }
}

#[test]
fn profile_counter_cached_ticks_make_zero_native_calls() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = metrics::ConsumerFixture::new();
    let mut cache = None;
    let first = profile_tick_snapshot(
        ProfileFrame {
            since_frame: Duration::ZERO,
            fresh_snapshot: true,
            render: true,
        },
        &mut cache,
        || fixture.fresh(CounterMode::Counts, 1, 5, None),
    )
    .unwrap();
    for _ in 0..4 {
        let cached = profile_tick_snapshot(
            ProfileFrame {
                since_frame: Duration::ZERO,
                fresh_snapshot: false,
                render: false,
            },
            &mut cache,
            || panic!("a cached tick cannot acquire another native read"),
        )
        .unwrap();
        assert_eq!(cached.counter_collection(), first.counter_collection());
        assert_eq!(cached.reports(), first.reports());
        assert!(!metrics::ConsumerFixture::terminal_eligible(&cached));
    }
    assert_eq!(fixture.reads(), (1, 0));
    let next = fixture.terminal(CounterMode::Counts, 1, 9, None).unwrap();
    assert_eq!(metrics::ConsumerFixture::delta(&next), Some(4));
    assert_eq!(fixture.reads(), (2, 0));
}

#[test]
fn profile_counter_terminal_publishes_last_good_on_failure() {
    use metrics::ConsumerFault;
    use p11scope_ebpf_common::CounterMode;
    for (fault, cause) in [
        (ConsumerFault::ReadRvs, "read_rvs"),
        (ConsumerFault::RowTopology, "topology"),
        (ConsumerFault::Saturated, "saturated"),
        (ConsumerFault::Contended, "contended"),
    ] {
        let mut fixture = metrics::ConsumerFixture::new();
        let live = fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
        assert!(!metrics::ConsumerFixture::terminal_eligible(&live.clone()));
        let stale = profile_tick_snapshot(
            ProfileFrame {
                since_frame: Duration::ZERO,
                fresh_snapshot: true,
                render: true,
            },
            &mut None,
            || fixture.fresh(CounterMode::Counts, 1, 8, Some(fault)),
        )
        .unwrap();
        assert_eq!(stale.reports()[0].calls, 5);
        let metadata = stale.counter_collection().unwrap();
        assert_eq!(metadata["status"], "stale");
        assert_eq!(metadata["failure"], cause);
        assert!(metadata["health"].is_null());
        assert!(!metrics::ConsumerFixture::terminal_eligible(&stale));
        let terminal = fixture
            .terminal(CounterMode::Counts, 1, 9, Some(fault))
            .expect("terminal publishes the last good snapshot as stale");
        assert_eq!(terminal.reports()[0].calls, 5);
        assert!(terminal.has_counter_gap());
        let metadata = terminal.counter_collection().unwrap();
        assert_eq!(metadata["status"], "stale");
        assert_eq!(metadata["failure"], cause);
        assert!(!metrics::ConsumerFixture::terminal_eligible(&terminal));
        assert_eq!(fixture.reads(), (3, 0));
    }
}

#[test]
fn profile_counter_initial_unavailability_cannot_fabricate_zero_measurements() {
    use metrics::ConsumerFault;
    use p11scope_ebpf_common::CounterMode;
    for fault in [
        ConsumerFault::ReadRvs,
        ConsumerFault::RowTopology,
        ConsumerFault::Saturated,
        ConsumerFault::Contended,
    ] {
        let mut fixture = metrics::ConsumerFixture::new();
        let mut cache = None;
        let result = profile_tick_snapshot(
            ProfileFrame {
                since_frame: Duration::ZERO,
                fresh_snapshot: true,
                render: true,
            },
            &mut cache,
            || fixture.fresh(CounterMode::Counts, 1, 5, Some(fault)),
        );
        assert!(result.is_err());
        assert!(
            cache.is_none(),
            "no initial unavailable result may become a report"
        );
        assert_eq!(fixture.reads(), (1, 0));
    }
}

#[test]
fn profile_counter_captures_keep_independent_collection_baselines() {
    use p11scope_ebpf_common::CounterMode;
    let mut a = metrics::ConsumerFixture::new();
    let mut b = metrics::ConsumerFixture::new();
    a.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    b.fresh(CounterMode::Counts, 1, 9, None).unwrap();
    let a = a.terminal(CounterMode::Counts, 1, 8, None).unwrap();
    let b = b.terminal(CounterMode::Counts, 1, 14, None).unwrap();
    assert_eq!(a.reports()[0].calls, 8);
    assert_eq!(b.reports()[0].calls, 14);
    assert_eq!(metrics::ConsumerFixture::delta(&a), Some(3));
    assert_eq!(metrics::ConsumerFixture::delta(&b), Some(5));
}

#[test]
fn profile_counter_generation_and_stale_status_keep_accepted_identity() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = metrics::ConsumerFixture::new();
    fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let changed = fixture.fresh(CounterMode::Timestamps, 2, 7, None).unwrap();
    let metadata = changed.counter_collection().unwrap();
    assert_eq!(metadata["mode"], "timestamps");
    assert_eq!(metadata["generation"], 2);
    assert_eq!(metadata["status"], "fresh");
    assert_eq!(metadata["discontinuity"], true);
    let stale = fixture
        .fresh(
            CounterMode::Latency,
            3,
            10,
            Some(metrics::ConsumerFault::ReadRvs),
        )
        .unwrap();
    let metadata = stale.counter_collection().unwrap();
    assert_eq!(metadata["mode"], "timestamps");
    assert_eq!(metadata["generation"], 2);
    assert_eq!(
        metadata["read_window"],
        changed.counter_collection().unwrap()["read_window"]
    );
    assert_eq!(metadata["status"], "stale");
    assert_eq!(stale.reports()[0].mode, CounterMode::Timestamps);
    assert_eq!(stale.reports()[0].calls, 7);
}

fn open_plan() -> crate::plan::AttachPlan {
    crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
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
    }])
}

fn open_event(session: u64) -> Event {
    Event {
        ts_ns: session * 100,
        duration_ns: 10,
        event_type: event_type::CALL,
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 77,
            exec_id: 0,
        },
        pid_tgid: u64::from(std::process::id()) << 32,
        session,
        slot_id: 3,
        slot: 0,
        capture: capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
        rv: pkcs11_types::CkRv::OK.0,
        ..Event::default()
    }
}

fn tracker() -> process::Tracker {
    process::Tracker::for_producer(crate::events::EventsDomain::test_standin(1), 16)
}

fn terminal_plan() -> crate::plan::AttachPlan {
    let mut plan = open_plan();
    plan.slots.push(crate::plan::Slot {
        index: 1,
        descriptor_index: crate::kinds::function_id("C_Sign").unwrap() + 1,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x20,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_Sign").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    });
    plan
}

fn root_event(slot: u32, rv: u64) -> Event {
    Event {
        slot,
        rv,
        root_affiliation: 1,
        ..open_event(11)
    }
}

struct TerminalWriter {
    fail: bool,
    bytes: Vec<u8>,
}

impl Write for TerminalWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.fail {
            Err(std::io::Error::other("deferred trace writer failure"))
        } else {
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct TerminalContext {
    plan: crate::plan::AttachPlan,
    root: Option<(
        EventDrain<crate::events::root_fence_tests::Source>,
        crate::events::OwnedRootTail,
    )>,
    ordinary: EventDrain<ScriptedRecords>,
    remaining: Option<u64>,
    writer: TerminalWriter,
    stdout_open: bool,
    phases: Vec<&'static str>,
}

fn terminal_context(
    plan: crate::plan::AttachPlan,
    domain: crate::events::EventsDomain,
    root_events: impl IntoIterator<Item = Event>,
) -> TerminalContext {
    let tail = crate::events::OwnedRootTail::new(
        OriginalRootExit::test_reaped(domain.clone()),
        Instant::now() + Duration::from_secs(1),
    );
    TerminalContext {
        plan,
        root: Some((
            EventDrain::over_domain(crate::events::root_fence_tests::source(root_events), domain),
            tail,
        )),
        ordinary: EventDrain::over_test_domain(ScriptedRecords::events([], usize::MAX), 1),
        remaining: None,
        writer: TerminalWriter {
            fail: false,
            bytes: Vec::new(),
        },
        stdout_open: true,
        phases: Vec::new(),
    }
}

#[test]
fn finish_capture_preserves_settlement_detach_and_terminal_attempt_boundaries() {
    #[derive(Clone, Copy)]
    enum Case {
        LoopError,
        LoopErrorSettleFails,
        FinishError,
        ErrorEnd,
        Success,
        SignalEnd,
        DetachError,
    }

    for case in [
        Case::LoopError,
        Case::LoopErrorSettleFails,
        Case::FinishError,
        Case::ErrorEnd,
        Case::Success,
        Case::SignalEnd,
        Case::DetachError,
    ] {
        let mut phases = Vec::new();
        let mut observed = None;
        let loop_result = match case {
            Case::LoopError | Case::LoopErrorSettleFails => {
                Err(ObserverFatal::for_test("loop failure".to_string()))
            }
            Case::ErrorEnd => Ok(CaptureEnd::Error),
            Case::SignalEnd => Ok(CaptureEnd::Signal),
            _ => Ok(CaptureEnd::DurationExpired),
        };
        let result = finish_capture_with(
            &mut phases,
            loop_result,
            |phases| phases.push("gap"),
            |phases, result| {
                phases.push("finish");
                let end = result?;
                if matches!(case, Case::FinishError | Case::LoopErrorSettleFails) {
                    anyhow::bail!("finish failure");
                }
                Ok(end)
            },
            |phases| {
                phases.push("detach");
                if matches!(case, Case::DetachError) {
                    anyhow::bail!("detach failure");
                }
                Ok(())
            },
            |phases, end, detached| {
                phases.push("terminal");
                observed = Some((end, detached));
                Ok(17)
            },
        );

        match case {
            Case::LoopError => {
                // A failed capture loop still seals the report from
                // what was captured: settle as an error end, publish,
                // then detach. The loop error stays the outer error.
                let message = format!("{:#}", result.unwrap_err());
                assert!(message.contains("loop failure"), "{message}");
                assert_eq!(observed, Some((CaptureEnd::Error, false)));
                assert_eq!(phases, ["gap", "finish", "terminal", "detach"]);
            }
            Case::LoopErrorSettleFails => {
                // A failed settlement seals with child status unknown
                // instead of suppressing the report, and both errors are
                // kept.
                let message = format!("{:#}", result.unwrap_err());
                assert!(
                    message.contains("loop failure") && message.contains("finish failure"),
                    "{message}"
                );
                assert_eq!(observed, Some((CaptureEnd::Error, false)));
                assert_eq!(phases, ["gap", "finish", "terminal", "detach"]);
            }
            Case::FinishError => {
                // The terminal still seals (with unknown child status) and
                // detach still runs; the finish error stays the error,
                // exactly (a succeeding terminal and detach add no layer).
                assert_eq!(result.unwrap_err().to_string(), "finish failure");
                assert_eq!(observed, Some((CaptureEnd::DurationExpired, false)));
                assert_eq!(phases, ["finish", "terminal", "detach"]);
            }
            Case::ErrorEnd => {
                assert_eq!(result.unwrap(), 17);
                assert_eq!(observed, Some((CaptureEnd::Error, false)));
                assert_eq!(phases, ["finish", "terminal", "detach"]);
            }
            Case::Success => {
                assert_eq!(result.unwrap(), 17);
                assert_eq!(observed, Some((CaptureEnd::DurationExpired, false)));
                assert_eq!(phases, ["finish", "terminal", "detach"]);
            }
            Case::SignalEnd => {
                // A signal end publishes exactly like a duration end:
                // the terminal seals the report before detach runs, so
                // a stop during the run still yields a report.
                assert_eq!(result.unwrap(), 17);
                assert_eq!(observed, Some((CaptureEnd::Signal, false)));
                assert_eq!(phases, ["finish", "terminal", "detach"]);
            }
            Case::DetachError => {
                assert!(result.unwrap_err().to_string().contains("detach failure"));
                assert_eq!(observed, Some((CaptureEnd::DurationExpired, false)));
                assert_eq!(phases, ["finish", "terminal", "detach"]);
            }
        }
    }
}

/// I1: a quiesce-block failure settles like a capture-loop failure.
/// Settlement (pause cleanup plus policy settlement in production) runs
/// with the loop's real end, then publication seals the report from
/// partial state, then detach runs. Every error — quiesce, settlement,
/// publication, detach — is retained in the returned error. A settlement
/// failure seals with child status unknown instead of skipping
/// publication.
#[test]
fn quiesce_error_runs_settlement_with_the_loop_end_then_detaches() {
    #[derive(Clone, Copy)]
    enum Case {
        Clean,
        SettleError,
        DetachError,
        BothError,
    }

    for case in [
        Case::Clean,
        Case::SettleError,
        Case::DetachError,
        Case::BothError,
    ] {
        let mut phases = Vec::new();
        let mut settled_end = None;
        let error = finish_quiesce_error(
            anyhow::anyhow!("quiesce failure"),
            Ok(CaptureEnd::DurationExpired),
            &mut phases,
            |phases| phases.push("gap"),
            |phases, end| {
                phases.push("settle");
                settled_end = Some(end);
                if matches!(case, Case::SettleError | Case::BothError) {
                    anyhow::bail!("settle failure");
                }
                Ok(())
            },
            |phases| {
                phases.push("publish");
                Ok(())
            },
            |phases| {
                phases.push("detach");
                if matches!(case, Case::DetachError | Case::BothError) {
                    anyhow::bail!("detach failure");
                }
                Ok(())
            },
        );
        // Settlement runs (not skipped) with the loop's real end, before
        // detach — the `--duration` handoff end survives a quiesce failure.
        // Publication runs between them even when settlement failed (with
        // unknown child status).
        assert_eq!(settled_end, Some(CaptureEnd::DurationExpired));
        assert_eq!(phases, ["settle", "publish", "detach"]);
        let message = format!("{error:#}");
        assert!(
            message.contains("quiesce failure"),
            "quiesce error dropped: {message}"
        );
        match case {
            Case::Clean => assert_eq!(message, "quiesce failure"),
            Case::SettleError => {
                assert!(
                    message.contains("settle failure")
                        && message.contains("owned cleanup/settlement"),
                    "settlement error lost or mislabeled: {message}"
                );
            }
            Case::DetachError => {
                assert!(
                    message.contains("detach failure")
                        && message.contains("detaching capture producers"),
                    "detach error lost or mislabeled: {message}"
                );
            }
            Case::BothError => {
                assert!(
                    message.contains("settle failure") && message.contains("detach failure"),
                    "cleanup errors lost: {message}"
                );
            }
        }
    }
}

/// I1: a publication failure behind a quiesce failure keeps its own
/// layer, and detach still runs behind both.
#[test]
fn quiesce_error_with_publish_failure_labels_publication_and_still_detaches() {
    let mut phases = Vec::new();
    let error = finish_quiesce_error(
        anyhow::anyhow!("quiesce failure"),
        Ok(CaptureEnd::Signal),
        &mut phases,
        |phases| phases.push("gap"),
        |phases, _| {
            phases.push("settle");
            Ok(())
        },
        |phases| {
            phases.push("publish");
            anyhow::bail!("seal failure");
        },
        |phases| {
            phases.push("detach");
            Ok(())
        },
    );
    assert_eq!(phases, ["settle", "publish", "detach"]);
    let message = format!("{error:#}");
    assert!(
        message.contains("quiesce failure")
            && message.contains("seal failure")
            && message.contains("terminal publication"),
        "publication error lost or mislabeled: {message}"
    );
}

/// I1: a loop failure plus a quiesce failure keeps both errors (the loop
/// error is the capture failure, the quiesce error attaches to it), and
/// settlement runs with `Error` — a failed loop never hands a child back.
#[test]
fn quiesce_error_after_loop_failure_keeps_both_errors_and_settles_as_error() {
    let mut phases = Vec::new();
    let mut settled_end = None;
    let error = finish_quiesce_error(
        anyhow::anyhow!("quiesce failure"),
        Err(ObserverFatal::for_test("loop failure".to_string())),
        &mut phases,
        |phases| phases.push("gap"),
        |phases, end| {
            phases.push("settle");
            settled_end = Some(end);
            Ok(())
        },
        |phases| {
            phases.push("publish");
            Ok(())
        },
        |phases| {
            phases.push("detach");
            Ok(())
        },
    );
    assert_eq!(settled_end, Some(CaptureEnd::Error));
    // A failed loop still seals what was captured, unsignalled too,
    // and files its named gap before the seal.
    assert_eq!(phases, ["gap", "settle", "publish", "detach"]);
    let message = format!("{error:#}");
    assert!(
        message.contains("loop failure"),
        "loop error dropped: {message}"
    );
    assert!(
        message.contains("quiesce failure"),
        "quiesce error dropped: {message}"
    );
    assert!(
        message.contains("terminal quiescence"),
        "quiesce phase unlabeled: {message}"
    );
}

#[test]
fn terminal_completed_root_reduces_and_retires_before_ordinary_drain_in_both_modes() {
    for trace_mode in [false, true] {
        let domain = crate::events::EventsDomain::test_standin(41 + u64::from(trace_mode));
        let plan = terminal_plan();
        let mut state = semantics::State::for_capture(
            &plan,
            crate::attach::CapturePolicy::Allowlisted,
            domain.clone(),
        );
        let mut tracker = process::Tracker::for_producer(domain.clone(), 16);
        let mut tracer = trace::Tracer::new(&plan);
        let mut malformed_records = 0;
        let mut context = terminal_context(
            plan,
            domain.clone(),
            [
                root_event(0, pkcs11_types::CkRv::OK.0),
                root_event(1, pkcs11_types::CkRv::PENDING.0),
            ],
        );
        context.ordinary = EventDrain::over_domain(
            ScriptedRecords::events([open_event(12)], usize::MAX),
            domain,
        );
        let mut diagnostics = Vec::new();

        let snapshot = {
            let mut scheduling = SchedulingAccumulator::default();
            let mut consumers = CaptureConsumers {
                state: &mut state,
                tracker: &mut tracker,
                tracer: trace_mode.then_some(&mut tracer),
                malformed_records: &mut malformed_records,
                scheduling: &mut scheduling,
                stop_quiescence: Default::default(),
            };
            drain_capture_terminal_with(
                &mut context,
                &mut consumers,
                None,
                &mut diagnostics,
                |context: &mut TerminalContext, _, quiesced| {
                    assert_eq!(quiesced, None);
                    context.phases.push("discovery");
                    Ok(TerminalDiscoveryOutcome {
                        plan_changed: false,
                        plan: &context.plan,
                        fatal: None,
                    })
                },
                |context, consumers| {
                    context.phases.push("root");
                    let (mut drain, tail) = context.root.take().unwrap();
                    if let Some(tracer) = consumers.tracer.as_deref_mut() {
                        let mut write_error = None;
                        let mut out_file: Option<Vec<u8>> = None;
                        let result = drain_original_root_events_from(
                            &mut drain,
                            tail,
                            &SignalState::new(),
                            |domain, event| {
                                reduce_trace_event(
                                    domain,
                                    &mut context.remaining,
                                    consumers.state,
                                    consumers.tracker,
                                    &Scope::Pid(std::process::id()),
                                    tracer,
                                    &mut context.writer,
                                    &mut context.stdout_open,
                                    &mut out_file,
                                    &mut write_error,
                                    event,
                                )
                            },
                        );
                        (result, write_error)
                    } else {
                        (
                            drain_original_root_events_from(
                                &mut drain,
                                tail,
                                &SignalState::new(),
                                |domain, event| {
                                    reduce_profile_event(
                                        domain,
                                        consumers.tracker,
                                        consumers.state,
                                        &Scope::Pid(std::process::id()),
                                        event,
                                    )
                                },
                            ),
                            None,
                        )
                    }
                },
                |_| {},
                |context, consumers| {
                    context.phases.push("drain");
                    let sessions = consumers.state.sessions();
                    assert_eq!(sessions.closed, 1);
                    assert_eq!(consumers.state.pending_at_end(), 0);
                    if let Some(tracer) = consumers.tracer.as_deref_mut() {
                        let mut out_file: Option<Vec<u8>> = None;
                        let (malformed, _) = drain_trace_events_from(
                            &mut context.ordinary,
                            &mut context.remaining,
                            consumers.state,
                            consumers.tracker,
                            &Scope::Pid(std::process::id()),
                            tracer,
                            &mut context.writer,
                            &mut context.stdout_open,
                            &mut out_file,
                            None,
                        )?;
                        *consumers.malformed_records += malformed;
                    } else {
                        let (malformed, _) = drain_profile_events(
                            &mut context.ordinary,
                            consumers.state,
                            consumers.tracker,
                            &Scope::Pid(std::process::id()),
                            None,
                        )?;
                        *consumers.malformed_records += malformed;
                    }
                    Ok(())
                },
                |_| {},
                |context, consumers| {
                    context.phases.push("snapshot");
                    let sessions = consumers.state.sessions();
                    Ok((
                        sessions.opened,
                        sessions.closed,
                        consumers.state.pending_at_end(),
                    ))
                },
            )
            .unwrap()
        };

        assert_eq!(snapshot, (1, 1, 0));
        assert_eq!(context.ordinary.source().remaining(), 0);
        assert_eq!(malformed_records, 0);
        assert_eq!(context.phases, ["discovery", "root", "drain", "snapshot"]);
        assert!(diagnostics.is_empty());
        if trace_mode {
            assert_eq!(tracer.raw_calls(), 3);
            assert!(!context.writer.bytes.is_empty());
        }
    }
}

fn pending_state(
    plan: &crate::plan::AttachPlan,
    domain: crate::events::EventsDomain,
) -> (semantics::State, process::Tracker) {
    let mut state = semantics::State::for_capture(
        plan,
        crate::attach::CapturePolicy::Allowlisted,
        domain.clone(),
    );
    let mut tracker = process::Tracker::for_producer(domain.clone(), 16);
    let mut drain = EventDrain::over_domain(
        ScriptedRecords::events(
            [
                root_event(0, pkcs11_types::CkRv::OK.0),
                root_event(1, pkcs11_types::CkRv::PENDING.0),
            ],
            usize::MAX,
        ),
        domain,
    );
    drain_profile_events(
        &mut drain,
        &mut state,
        &mut tracker,
        &Scope::Pid(std::process::id()),
        None,
    )
    .unwrap();
    (state, tracker)
}

#[test]
fn terminal_absent_and_cancelled_roots_retain_pending_state() {
    for cancelled in [false, true] {
        let domain = crate::events::EventsDomain::test_standin(51 + u64::from(cancelled));
        let plan = terminal_plan();
        let (mut state, mut tracker) = pending_state(&plan, domain);
        let mut malformed_records = 0;
        let mut context = context(plan, []);
        let mut diagnostics = Vec::new();
        let snapshot = {
            let mut scheduling = SchedulingAccumulator::default();
            let mut consumers = CaptureConsumers {
                state: &mut state,
                tracker: &mut tracker,
                tracer: None,
                malformed_records: &mut malformed_records,
                scheduling: &mut scheduling,
                stop_quiescence: Default::default(),
            };
            drain_capture_terminal_with(
                &mut context,
                &mut consumers,
                None,
                &mut diagnostics,
                |context: &mut TickContext, _, _| {
                    Ok(TerminalDiscoveryOutcome {
                        plan_changed: false,
                        plan: &context.plan,
                        fatal: None,
                    })
                },
                |_, _| {
                    (
                        Ok(if cancelled {
                            OriginalRootDrain::Cancelled {
                                malformed: 3,
                                remaining: 2,
                            }
                        } else {
                            OriginalRootDrain::Absent
                        }),
                        None,
                    )
                },
                |_| {},
                |_, _| Ok(()),
                |_| {},
                |_, consumers| {
                    let sessions = consumers.state.sessions();
                    Ok((
                        sessions.opened,
                        sessions.closed,
                        consumers.state.pending_at_end(),
                    ))
                },
            )
            .unwrap()
        };
        assert_eq!(snapshot, (1, 0, 1));
        assert_eq!(malformed_records, if cancelled { 3 } else { 0 });
        assert_eq!(
            String::from_utf8_lossy(&diagnostics).contains("cancelled; remaining=2"),
            cancelled
        );
    }
}
