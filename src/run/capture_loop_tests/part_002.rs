
#[test]
fn terminal_deferred_trace_writer_error_retires_then_skips_later_phases() {
    let domain = crate::events::EventsDomain::test_standin(61);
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
        domain,
        [
            root_event(0, pkcs11_types::CkRv::OK.0),
            root_event(1, pkcs11_types::CkRv::PENDING.0),
        ],
    );
    context.writer.fail = true;
    let mut diagnostics = Vec::new();
    let result = {
        let mut scheduling = SchedulingAccumulator::default();
        let mut consumers = CaptureConsumers {
            state: &mut state,
            tracker: &mut tracker,
            tracer: Some(&mut tracer),
            malformed_records: &mut malformed_records,
            scheduling: &mut scheduling,
            stop_quiescence: Default::default(),
        };
        drain_capture_terminal_with(
            &mut context,
            &mut consumers,
            None,
            &mut diagnostics,
            |context: &mut TerminalContext, _, _| {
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
                            consumers.tracer.as_deref_mut().unwrap(),
                            &mut context.writer,
                            &mut context.stdout_open,
                            &mut out_file,
                            &mut write_error,
                            event,
                        )
                    },
                );
                (result, write_error)
            },
            |_| {},
            |context, _| {
                context.phases.push("drain");
                Ok(())
            },
            |_| {},
            |context, _| {
                context.phases.push("snapshot");
                Ok(())
            },
        )
    };
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("deferred trace writer failure"), "{error}");
    assert_eq!(context.phases, ["discovery", "root"]);
    assert_eq!(state.sessions().opened, 1);
    assert_eq!(state.sessions().closed, 1);
    assert_eq!(state.pending_at_end(), 0);
}

#[test]
fn terminal_discovery_error_stops_but_root_and_drain_errors_still_seal() {
    for failure in ["discovery", "root", "drain"] {
        let plan = terminal_plan();
        let mut state = semantics::State::new(&plan);
        let mut tracker = tracker();
        let mut malformed_records = 0;
        let mut context = context(plan, []);
        let phases = std::cell::RefCell::new(Vec::new());
        let mut diagnostics = Vec::new();
        let result = {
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
                |context: &mut TickContext, _, quiesced| {
                    phases.borrow_mut().push("discovery");
                    assert_eq!(quiesced, None);
                    if failure == "discovery" {
                        anyhow::bail!("discovery failure");
                    }
                    Ok(TerminalDiscoveryOutcome {
                        plan_changed: false,
                        plan: &context.plan,
                        fatal: None,
                    })
                },
                |_, _| {
                    phases.borrow_mut().push("root");
                    if failure == "root" {
                        (
                            Err(anyhow::anyhow!("root failure")),
                            Some(anyhow::anyhow!("root writer failure")),
                        )
                    } else {
                        (Ok(OriginalRootDrain::Absent), None)
                    }
                },
                |_| {},
                |_, _| {
                    phases.borrow_mut().push("drain");
                    if failure == "drain" {
                        anyhow::bail!("drain failure");
                    }
                    Ok(())
                },
                |_| {},
                |_, _| {
                    phases.borrow_mut().push("snapshot");
                    Ok(())
                },
            )
        };
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains(failure), "{error}");
        if failure == "root" {
            assert!(error.contains("root writer failure"), "{error}");
        }
        // Data-always (owner, binding, 2026-11-09): a run that collected
        // data seals its report even when a terminal drain fails. Root
        // and drain failures file a named gap, run the remaining phases,
        // and fail after publication; only a discovery failure still
        // stops the terminal.
        let expected = match failure {
            "discovery" => vec!["discovery"],
            "root" => vec!["discovery", "root", "drain", "snapshot"],
            _ => vec!["discovery", "root", "drain", "snapshot"],
        };
        assert_eq!(*phases.borrow(), expected);
    }

    let plan = terminal_plan();
    let mut state = semantics::State::new(&plan);
    let mut tracker = tracker();
    let mut malformed_records = 0;
    let mut context = context(plan, []);
    let mut diagnostics = TerminalWriter {
        fail: true,
        bytes: Vec::new(),
    };
    let error = {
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
                    Ok(OriginalRootDrain::Cancelled {
                        malformed: 0,
                        remaining: 4,
                    }),
                    None,
                )
            },
            |_| {},
            |_, _| Ok(()),
            |_| {},
            |_, _| Err::<(), _>(anyhow::anyhow!("publication failure")),
        )
        .unwrap_err()
    };
    let error = format!("{error:#}");
    assert!(error.contains("publication failure"), "{error}");
    assert!(
        error.contains("root-tail diagnostic also failed"),
        "{error}"
    );
    assert!(error.contains("deferred trace writer failure"), "{error}");
}

#[test]
fn terminal_discovery_syncs_new_and_downgraded_slots_for_both_consumers() {
    let empty = crate::plan::AttachPlan::from_slots(vec![]);
    let mut state = semantics::State::new(&empty);
    let mut tracker = tracker();
    let mut tracer = trace::Tracer::new(&empty);
    let mut malformed_records = 0;
    let mut context = context(open_plan(), [open_event(11)]);
    let mut diagnostics = Vec::new();
    {
        let mut scheduling = SchedulingAccumulator::default();
        let mut consumers = CaptureConsumers {
            state: &mut state,
            tracker: &mut tracker,
            tracer: Some(&mut tracer),
            malformed_records: &mut malformed_records,
            scheduling: &mut scheduling,
            stop_quiescence: Default::default(),
        };
        let snapshot = drain_capture_terminal_with(
            &mut context,
            &mut consumers,
            None,
            &mut diagnostics,
            |context: &mut TickContext, _, _| {
                Ok(TerminalDiscoveryOutcome {
                    plan_changed: true,
                    plan: &context.plan,
                    fatal: None,
                })
            },
            |_, _| (Ok(OriginalRootDrain::Absent), None),
            |_| {},
            |context, consumers| drain_tick(context, consumers),
            |_| {},
            |_, consumers| Ok(consumers.state.sessions().opened),
        )
        .unwrap();
        assert_eq!(snapshot, 1);
    }
    assert!(String::from_utf8_lossy(&context.stdout).contains(" C_OpenSession "));

    context.plan.slots[0].descriptor_index = 0;
    context.plan.slots[0].semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
    context.plan.slots[0].semantic_authorized = false;
    context.drain =
        EventDrain::over_test_domain(ScriptedRecords::events([open_event(12)], usize::MAX), 1);
    context.stdout.clear();
    {
        let mut scheduling = SchedulingAccumulator::default();
        let mut consumers = CaptureConsumers {
            state: &mut state,
            tracker: &mut tracker,
            tracer: Some(&mut tracer),
            malformed_records: &mut malformed_records,
            scheduling: &mut scheduling,
            stop_quiescence: Default::default(),
        };
        let snapshot = drain_capture_terminal_with(
            &mut context,
            &mut consumers,
            None,
            &mut diagnostics,
            |context: &mut TickContext, _, _| {
                Ok(TerminalDiscoveryOutcome {
                    plan_changed: true,
                    plan: &context.plan,
                    fatal: None,
                })
            },
            |_, _| (Ok(OriginalRootDrain::Absent), None),
            |_| {},
            |context, consumers| drain_tick(context, consumers),
            |_| {},
            |_, consumers| Ok(consumers.state.sessions().opened),
        )
        .unwrap();
        assert_eq!(snapshot, 0);
    }
    // The downgraded slot's line names the function with no per-line
    // marker; the header note covers unverified slots once.
    let stdout = String::from_utf8_lossy(&context.stdout);
    assert!(stdout.contains(" C_OpenSession "), "{stdout}");
    assert!(!stdout.contains("[semantics unverified]"), "{stdout}");
}

struct TickContext {
    plan: crate::plan::AttachPlan,
    drain: EventDrain<ScriptedRecords>,
    remaining: Option<u64>,
    stdout: Vec<u8>,
    stdout_open: bool,
    out_file: Option<Vec<u8>>,
}

fn context(plan: crate::plan::AttachPlan, events: impl IntoIterator<Item = Event>) -> TickContext {
    TickContext {
        plan,
        drain: EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1),
        remaining: None,
        stdout: Vec::new(),
        stdout_open: true,
        out_file: None,
    }
}

fn drain_tick(context: &mut TickContext, consumers: &mut CaptureConsumers<'_>) -> Result<()> {
    let (malformed, _) = if let Some(tracer) = consumers.tracer.as_deref_mut() {
        drain_trace_events_from(
            &mut context.drain,
            &mut context.remaining,
            consumers.state,
            consumers.tracker,
            &Scope::Pid(std::process::id()),
            tracer,
            &mut context.stdout,
            &mut context.stdout_open,
            &mut context.out_file,
            Some(LIVE_POLL_QUANTUM),
        )?
    } else {
        drain_profile_events(
            &mut context.drain,
            consumers.state,
            consumers.tracker,
            &Scope::Pid(std::process::id()),
            Some(LIVE_POLL_QUANTUM),
        )?
    };
    *consumers.malformed_records += malformed;
    Ok(())
}

#[test]
fn capture_tick_syncs_new_and_downgraded_slots_before_reduction() {
    for trace_mode in [false, true] {
        let empty = crate::plan::AttachPlan::from_slots(vec![]);
        let mut state = semantics::State::new(&empty);
        let mut tracker = tracker();
        let mut tracer = trace::Tracer::new(&empty);
        let mut malformed_records = 0;
        let mut context = context(open_plan(), [open_event(11)]);

        {
            let mut scheduling = SchedulingAccumulator::default();
            let mut consumers = CaptureConsumers {
                state: &mut state,
                tracker: &mut tracker,
                tracer: trace_mode.then_some(&mut tracer),
                malformed_records: &mut malformed_records,
                scheduling: &mut scheduling,
                stop_quiescence: Default::default(),
            };
            let tick = capture_tick_with(
                &mut context,
                &mut consumers,
                |context: &mut TickContext, _| Ok((true, true, &context.plan)),
                |_| Ok(None),
                |context, consumers| {
                    drain_tick(context, consumers).map_err(ObserverFatal::lift_test)?;
                    Ok(None)
                },
                |_, consumers| Ok(consumers.state.sessions().opened),
                |_| Ok(()),
            )
            .unwrap();
            assert!(matches!(tick, CaptureTick::Continue { snapshot: 1, .. }));
        }
        assert_eq!(state.sessions().opened, 1);
        if trace_mode {
            let stdout = String::from_utf8_lossy(&context.stdout);
            assert!(stdout.contains(" C_OpenSession "), "{stdout}");
            assert!(stdout.contains("sess#"), "{stdout}");
        }

        context.plan.slots[0].descriptor_index = 0;
        context.plan.slots[0].semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
        context.plan.slots[0].semantic_authorized = false;
        context.drain =
            EventDrain::over_test_domain(ScriptedRecords::events([open_event(12)], usize::MAX), 1);
        context.stdout.clear();
        {
            let mut scheduling = SchedulingAccumulator::default();
            let mut consumers = CaptureConsumers {
                state: &mut state,
                tracker: &mut tracker,
                tracer: trace_mode.then_some(&mut tracer),
                malformed_records: &mut malformed_records,
                scheduling: &mut scheduling,
                stop_quiescence: Default::default(),
            };
            let tick = capture_tick_with(
                &mut context,
                &mut consumers,
                |context: &mut TickContext, _| Ok((true, true, &context.plan)),
                |_| Ok(None),
                |context, consumers| {
                    drain_tick(context, consumers).map_err(ObserverFatal::lift_test)?;
                    Ok(None)
                },
                |_, consumers| Ok(consumers.state.sessions().opened),
                |_| Ok(()),
            )
            .unwrap();
            assert!(matches!(
                tick,
                CaptureTick::Continue {
                    paused: true,
                    snapshot: 0
                }
            ));
        }

        assert_eq!(
            state.sessions().opened,
            0,
            "COUNT_ONLY must not add a semantic open"
        );
        if trace_mode {
            // No per-line marker anymore: a downgraded (COUNT_ONLY) slot
            // renders the bare name with no session pseudonym, so the
            // missing `sess#` proves the tracer synced the downgrade.
            let stdout = String::from_utf8_lossy(&context.stdout);
            assert!(stdout.contains(" C_OpenSession "), "{stdout}");
            assert!(
                !stdout.contains("sess#"),
                "trace metadata must be synchronized with the downgrade: {stdout}"
            );
        }
    }
}

#[test]
fn capture_tick_limit_skips_live_snapshot_and_check_but_terminal_reduces_remainder() {
    let plan = open_plan();
    let mut state = semantics::State::new(&plan);
    let mut tracker = tracker();
    let mut tracer = trace::Tracer::new(&plan);
    let mut malformed_records = 0;
    let mut context = context(plan, [open_event(11), open_event(12)]);
    context.remaining = Some(1);
    let snapshot_called = std::cell::Cell::new(false);
    let check_called = std::cell::Cell::new(false);

    let tick = {
        let mut scheduling = SchedulingAccumulator::default();
        let mut consumers = CaptureConsumers {
            state: &mut state,
            tracker: &mut tracker,
            tracer: Some(&mut tracer),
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
                Ok((context.remaining == Some(0)).then_some(CaptureEnd::LimitReached))
            },
            |_, _| {
                snapshot_called.set(true);
                Ok(())
            },
            |_| {
                check_called.set(true);
                Ok(())
            },
        )
        .unwrap()
    };

    assert!(matches!(tick, CaptureTick::End(CaptureEnd::LimitReached)));
    assert!(!snapshot_called.get());
    assert!(!check_called.get());
    assert_eq!(state.sessions().opened, 1);
    assert_eq!(context.drain.source().remaining(), 1);
    let emitted = context.stdout.len();

    let mut diagnostics = Vec::new();
    let terminal_opened = {
        let mut scheduling = SchedulingAccumulator::default();
        let mut consumers = CaptureConsumers {
            state: &mut state,
            tracker: &mut tracker,
            tracer: Some(&mut tracer),
            malformed_records: &mut malformed_records,
            scheduling: &mut scheduling,
            stop_quiescence: Default::default(),
        };
        drain_capture_terminal_with(
            &mut context,
            &mut consumers,
            None,
            &mut diagnostics,
            |context: &mut TickContext, _, quiesced| {
                assert_eq!(quiesced, None);
                Ok(TerminalDiscoveryOutcome {
                    plan_changed: false,
                    plan: &context.plan,
                    fatal: None,
                })
            },
            |_, _| (Ok(OriginalRootDrain::Absent), None),
            |_| {},
            |context, consumers| {
                let (malformed, _) = drain_trace_events_from(
                    &mut context.drain,
                    &mut context.remaining,
                    consumers.state,
                    consumers.tracker,
                    &Scope::Pid(std::process::id()),
                    consumers.tracer.as_deref_mut().expect("trace consumer"),
                    &mut context.stdout,
                    &mut context.stdout_open,
                    &mut context.out_file,
                    None,
                )?;
                *consumers.malformed_records += malformed;
                Ok(())
            },
            |_| {},
            |_, consumers| Ok(consumers.state.sessions().opened),
        )
        .unwrap()
    };
    assert_eq!(terminal_opened, 2);
    assert_eq!(state.sessions().opened, 2);
    assert_eq!(context.drain.source().remaining(), 0);
    assert!(diagnostics.is_empty());
    assert_eq!(
        context.stdout.len(),
        emitted,
        "terminal remainder is not output past the limit"
    );
}

#[test]
fn capture_tick_snapshots_reduced_state_before_retained_check_failure() {
    let plan = open_plan();
    let mut state = semantics::State::new(&plan);
    let mut tracker = tracker();
    let mut malformed_records = 0;
    let mut context = context(plan, [open_event(11)]);
    let observed_opened = std::cell::Cell::new(0);
    let error = {
        let mut scheduling = SchedulingAccumulator::default();
        let mut consumers = CaptureConsumers {
            state: &mut state,
            tracker: &mut tracker,
            tracer: None,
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
            |_, consumers| {
                observed_opened.set(consumers.state.sessions().opened);
                Ok(())
            },
            |_| {
                Err(ObserverFatal::for_test(
                    "distinct retained check failure".to_string(),
                ))
            },
        )
        .unwrap_err()
    };

    assert_eq!(observed_opened.get(), 1);
    assert_eq!(
        error.to_string(),
        "observer-fatal[test]: internal invariant breach: distinct retained check failure"
    );
}

#[test]
fn capture_tick_short_circuits_end_and_errors_after_required_sync() {
    let empty = crate::plan::AttachPlan::from_slots(vec![]);
    let plan = open_plan();
    let event = open_event(11);

    for (failure, expected) in [
        ("discovery", vec!["discovery"]),
        ("end", vec!["discovery", "end"]),
        ("drain", vec!["discovery", "end", "drain"]),
    ] {
        let mut state = semantics::State::new(&empty);
        let mut tracker = tracker();
        let mut tracer = trace::Tracer::new(&empty);
        let mut malformed_records = 0;
        let mut context = context(plan.clone(), [event]);
        let phases = std::cell::RefCell::new(Vec::new());
        let result = {
            let mut scheduling = SchedulingAccumulator::default();
            let mut consumers = CaptureConsumers {
                state: &mut state,
                tracker: &mut tracker,
                tracer: Some(&mut tracer),
                malformed_records: &mut malformed_records,
                scheduling: &mut scheduling,
                stop_quiescence: Default::default(),
            };
            capture_tick_with(
                &mut context,
                &mut consumers,
                |context: &mut TickContext, _| {
                    phases.borrow_mut().push("discovery");
                    if failure == "discovery" {
                        Err(ObserverFatal::for_test("discovery failure".to_string()))
                    } else {
                        Ok((true, false, &context.plan))
                    }
                },
                |_| {
                    phases.borrow_mut().push("end");
                    if failure == "end" {
                        Err(ObserverFatal::for_test("end failure".to_string()))
                    } else {
                        Ok(None)
                    }
                },
                |_, _| {
                    phases.borrow_mut().push("drain");
                    Err(ObserverFatal::for_test("drain failure".to_string()))
                },
                |_, _| {
                    phases.borrow_mut().push("snapshot");
                    Ok(())
                },
                |_| {
                    phases.borrow_mut().push("check");
                    Ok(())
                },
            )
        };
        assert!(result.is_err());
        assert_eq!(*phases.borrow(), expected);
        if failure != "discovery" {
            let line = tracer.on_event(&event, &mut state);
            assert!(
                line.contains(" C_OpenSession "),
                "consumer sync must precede {failure}"
            );
            assert_eq!(state.sessions().opened, 1);
        }
    }

    let mut state = semantics::State::new(&empty);
    let mut tracker = tracker();
    let mut tracer = trace::Tracer::new(&empty);
    let mut malformed_records = 0;
    let mut context = context(plan, []);
    let later_phase = std::cell::Cell::new(false);
    let result = {
        let mut scheduling = SchedulingAccumulator::default();
        let mut consumers = CaptureConsumers {
            state: &mut state,
            tracker: &mut tracker,
            tracer: Some(&mut tracer),
            malformed_records: &mut malformed_records,
            scheduling: &mut scheduling,
            stop_quiescence: Default::default(),
        };
        capture_tick_with(
            &mut context,
            &mut consumers,
            |context: &mut TickContext, _| Ok((true, true, &context.plan)),
            |_| Ok(Some(CaptureEnd::Signal)),
            |_, _| {
                later_phase.set(true);
                Ok(None)
            },
            |_, _| {
                later_phase.set(true);
                Ok(())
            },
            |_| {
                later_phase.set(true);
                Ok(())
            },
        )
        .unwrap()
    };
    assert!(matches!(result, CaptureTick::End(CaptureEnd::Signal)));
    assert!(!later_phase.get());
    let line = tracer.on_event(&event, &mut state);
    assert!(line.contains(" C_OpenSession "));
    assert_eq!(state.sessions().opened, 1);
}

/// E04 correctness gate: a cancelled root tail abandons only the optional
/// retirement, carrying the exact unconsumed backlog and the per-poll
/// malformed delta — no retirement token, no silent loss.
#[test]
fn root_tail_cancellation_abandons_backlog_with_exact_malformed_delta() {
    let domain = crate::events::EventsDomain::test_standin(71);
    let tail = crate::events::OwnedRootTail::new(
        OriginalRootExit::test_reaped(domain.clone()),
        Instant::now() + Duration::from_secs(1),
    );
    let mut drain = EventDrain::over_domain(
        crate::events::root_fence_tests::source([root_event(0, pkcs11_types::CkRv::OK.0)]),
        domain,
    );
    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    let reduced = std::cell::Cell::new(0);
    let outcome = drain_original_root_events_from(&mut drain, tail, &signals, |_, _| {
        reduced.set(reduced.get() + 1);
        Ok(())
    })
    .unwrap();
    match outcome {
        OriginalRootDrain::Cancelled {
            malformed,
            remaining,
        } => {
            assert_eq!(reduced.get(), 0);
            assert_eq!(malformed, 0);
            assert_eq!(remaining, 8, "the one snapshot record stays backlog");
            assert_eq!(drain.take_malformed_delta(), 0);
        }
        _ => panic!("a pre-cancelled tail must abandon, not complete or vanish"),
    }
}

#[test]
fn stop_requests_the_gate_before_any_detach() {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    struct FakeGate {
        phases: Rc<RefCell<Vec<&'static str>>>,
        polls: Cell<u32>,
    }

    impl StopGateLike for FakeGate {
        fn request_stop(&self) {
            self.phases.borrow_mut().push("request_stop");
        }
        fn quiescent(&self) -> bool {
            self.phases.borrow_mut().push("quiesce_poll");
            self.polls.set(self.polls.get() + 1);
            true
        }
    }

    let shared = Rc::new(RefCell::new(Vec::new()));
    let gate = FakeGate {
        phases: Rc::clone(&shared),
        polls: Cell::new(0),
    };
    // The production terminal wiring: request the stop and poll for
    // quiescence first, servicing drains between polls ...
    let at = Instant::now();
    let state = quiesce_with(
        &gate,
        Duration::from_secs(5),
        || shared.borrow_mut().push("service"),
        || at,
    );
    // ... then settle, drain, snapshot, publish, and only then detach.
    let mut phases = shared.take();
    let result = finish_capture_with(
        &mut phases,
        Ok(CaptureEnd::DurationExpired),
        |phases| phases.push("gap"),
        |phases, result| {
            phases.push("settle");
            result.map_err(anyhow::Error::from)
        },
        |phases| {
            phases.push("detach");
            Ok(())
        },
        |phases, _end, _detached| {
            phases.push("drain");
            phases.push("snapshot");
            phases.push("publish");
            Ok(7)
        },
    );
    assert_eq!(result.unwrap(), 7);
    assert_eq!(
        phases,
        [
            "request_stop",
            "quiesce_poll",
            "settle",
            "drain",
            "snapshot",
            "publish",
            "detach"
        ]
    );
    assert!(matches!(state, StopState::Quiesced { at: q } if q == at));
    assert_eq!(gate.polls.get(), 1);
}

#[test]
fn quiesce_reports_unproven_when_in_flight_never_drains() {
    use std::cell::Cell;

    struct NeverQuiescent {
        polls: Cell<u32>,
    }

    impl StopGateLike for NeverQuiescent {
        fn request_stop(&self) {}
        fn quiescent(&self) -> bool {
            self.polls.set(self.polls.get() + 1);
            false
        }
    }

    let gate = NeverQuiescent {
        polls: Cell::new(0),
    };
    let t0 = Instant::now();
    let mut tick = 0u32;
    let mut services = 0u32;
    let state = quiesce_with(
        &gate,
        Duration::from_secs(5),
        || services += 1,
        || {
            let now = t0 + Duration::from_secs(u64::from(tick));
            tick += 1;
            now
        },
    );
    match state {
        StopState::QuiescenceUnproven { waited } => {
            assert!(waited >= Duration::from_secs(5), "waited {waited:?}")
        }
        other => panic!("expected QuiescenceUnproven, got {other:?}"),
    }
    assert!(
        services >= 1,
        "the budget window must service drains, got {services}"
    );
    assert!(gate.polls.get() >= 1);
    // The unproven report keeps today's unproven marker, split by story.
    let mut clean = crate::render::tests::evidence();
    clean.verdict();
    assert_eq!(clean.completeness, "COMPLETE");
    clean.settle_terminal();
    assert_eq!(clean.completeness, "PARTIAL");
    assert_eq!(
        clean.verdict_detail,
        crate::render::VERDICT_CLEAN_BUT_UNPROVEN
    );
    let mut gap = crate::render::tests::evidence();
    gap.event_loss = 1;
    gap.settle_terminal();
    assert_eq!(gap.completeness, "PARTIAL");
    assert_eq!(gap.verdict_detail, crate::render::VERDICT_CONCRETE_GAP);
}
