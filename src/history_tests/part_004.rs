
#[test]
fn domain_boundary_malformed_affiliation_has_no_reducer_effects() {
    let (mut s, mut t, _) = setup(16);
    let mut records = vec![vec![0; 320]];
    for affiliation in [2, u64::MAX] {
        let mut event = ev(100, 90, 0, 0);
        event.root_affiliation = affiliation;
        records.push(crate::events::event_bytes(&event));
    }
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::records(records, 3), 1);
    assert_eq!(
        drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap(),
        (3, false)
    );
    assert_eq!(s.sessions().opened, 0);
    assert_eq!(s.semantic_evidence().semantic_history_drops, 0);
    assert!(s.mechanisms().is_empty());
}

#[test]
fn domain_boundary_state_refuses_foreign_history_and_fork_custody() {
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut s = semantics::State::for_capture(&plan(), CapturePolicy::Allowlisted, domain);
    let foreign = semantics::ProcessKey::history(2, 90, 0, 100);
    s.observe_process(foreign, &ev(100, 90, 0, 0));
    assert_eq!(s.sessions().opened, 0);
    s.observe_process(key(90, 0), &ev(100, 90, 0, 0));
    s.fork_process(key(90, 0), foreign);
    assert_eq!(s.sessions().inherited, 0);
    assert!(!s.has_process_state(foreign));
    assert_eq!(s.sessions().opened, 1);
}

#[test]
fn domain_boundary_valid_affiliations_preserve_history_without_root_retirement() {
    for tag in [0, 1] {
        let (mut s, mut t, _) = setup(16);
        let mut parent = ev(100, 90, 0, 0);
        parent.root_affiliation = tag;
        feed(&mut s, &mut t, [parent]);
        let mut birth = parent;
        birth.event_type = event_type::FORK;
        birth.session = 200;
        birth.child_image = ImageIdentity {
            task_cookie: 20,
            exec_id: 0,
        };
        feed(&mut s, &mut t, [birth]);
        // The FORK tag describes only the parent; neither history gains a
        // retirement witness. An Unknown child still has ordinary authority.
        feed(&mut s, &mut t, [ev(200, 20, 0, 7)]);
        assert_eq!(vector(&s), (1, 1, 0, 2, 2, 0));
        assert_eq!(s.semantic_evidence().semantic_history_drops, 0);
        assert!(t.poll_exited().is_empty());
    }
}

#[test]
fn domain_boundary_malformed_trace_never_counts_or_emits_or_reduces() {
    let (mut s, mut t, _) = setup(16);
    let records = [2, u64::MAX].map(|tag| {
        let mut event = ev(100, 90, 0, 0);
        event.root_affiliation = tag;
        crate::events::event_bytes(&event)
    });
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::records(records, 2), 1);
    let mut tracer = trace::Tracer::new(&plan());
    let mut output = Vec::new();
    assert_eq!(
        drain_trace_events_from(
            &mut drain,
            &mut None,
            &mut s,
            &mut t,
            &scope(),
            &mut tracer,
            &mut output,
            &mut true,
            &mut None::<Vec<u8>>,
            None
        )
        .unwrap(),
        (2, false)
    );
    assert_eq!(tracer.raw_calls(), 0);
    assert!(output.is_empty());
    assert_eq!(vector(&s), (0, 0, 0, 0, 0, 0));
    assert_eq!(s.semantic_evidence().semantic_history_drops, 0);
}

#[test]
fn root_fence_retires_delayed_positive_and_exec_but_preserves_unknown() {
    let plan = plan();
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut state =
        semantics::State::for_capture(&plan, CapturePolicy::Allowlisted, domain.clone());
    let mut tracker = process::Tracker::for_producer(domain.clone(), 64);
    let mut first = ev(100, 10, 0, 0);
    first.root_affiliation = 1;
    let unknown = ev(100, 20, 0, 0);
    let mut delayed = ev(200, 30, 0, 0);
    delayed.root_affiliation = 1;
    feed(&mut state, &mut tracker, [first, unknown]);
    let mut exec = first;
    exec.image.exec_id = 1;
    let mut drain = EventDrain::over_domain(
        crate::events::root_fence_tests::source([exec, delayed]),
        domain.clone(),
    );
    let mut tail = crate::events::OwnedRootTail::new(
        OriginalRootExit::test_reaped(domain),
        Instant::now() + Duration::from_secs(1),
    );
    drain.begin_root_tail(&mut tail).unwrap();
    let domain = drain.domain_id();
    assert_eq!(
        drain
            .poll_root_tail(&mut tail, 8, |event| reduce_profile_event(
                domain,
                &mut tracker,
                &mut state,
                &scope(),
                event
            ))
            .unwrap(),
        crate::events::RootTailProgress::Reached
    );
    apply_original_root_retirement(&mut tracker, &mut state, tail.complete().unwrap()).unwrap();
    assert!(
        tracker
            .admit_history(1, 100, first.image, first.ts_ns)
            .0
            .is_none()
    );
    assert!(
        tracker
            .admit_history(1, 100, exec.image, exec.ts_ns)
            .0
            .is_none()
    );
    assert!(
        tracker
            .admit_history(1, 200, delayed.image, delayed.ts_ns)
            .0
            .is_none()
    );
    assert!(
        tracker
            .admit_history(1, 100, unknown.image, unknown.ts_ns)
            .0
            .is_some()
    );
    assert!(reduce_profile_event(1, &mut tracker, &mut state, &scope(), delayed).is_err());
}

#[test]
fn root_fence_trace_reduces_parent_only_and_preserves_unknown_pending_and_write_error() {
    for fail in [false, true] {
        let domain = crate::events::EventsDomain::test_standin(1);
        let mut state =
            semantics::State::for_capture(&plan(), CapturePolicy::Allowlisted, domain.clone());
        let mut tracker = process::Tracker::for_producer(domain.clone(), 64);
        let mut tracer = trace::Tracer::new(&plan());
        let mut positive = ev(100, 10, 0, 0);
        positive.root_affiliation = 1;
        let unknown = ev(200, 20, 0, 0);
        let mut pending = ev(200, 20, 0, 2);
        pending.rv = pkcs11_types::CkRv::PENDING.0;
        let mut fork = ev(100, 10, 0, 0);
        fork.root_affiliation = 1;
        fork.event_type = event_type::FORK;
        fork.session = 300;
        fork.child_image = ImageIdentity {
            task_cookie: 30,
            exec_id: 0,
        };
        let mut source =
            crate::events::root_fence_tests::source([positive, unknown, pending, fork]);
        source.records.push_front(Some(vec![0]));
        source.producer += 8;
        let mut drain = EventDrain::over_domain(source, domain.clone());
        let mut tail = crate::events::OwnedRootTail::new(
            OriginalRootExit::test_reaped(domain),
            Instant::now() + Duration::from_secs(1),
        );
        drain.begin_root_tail(&mut tail).unwrap();
        let mut out = Vec::new();
        let mut file = fail.then_some(Fails);
        let mut write_error = None;
        let mut remaining = Some(1);
        loop {
            let progress = drain
                .poll_root_tail(&mut tail, 1, |event| {
                    reduce_trace_event(
                        1,
                        &mut remaining,
                        &mut state,
                        &mut tracker,
                        &scope(),
                        &mut tracer,
                        &mut out,
                        &mut true,
                        &mut file,
                        &mut write_error,
                        event,
                    )
                })
                .unwrap();
            if progress == crate::events::RootTailProgress::Reached {
                break;
            }
        }
        assert_eq!(drain.malformed(), 1);
        assert_eq!(write_error.is_some(), fail);
        assert_eq!(tracer.raw_calls(), 3);
        apply_original_root_retirement(&mut tracker, &mut state, tail.complete().unwrap()).unwrap();
        assert_eq!(state.pending_at_end(), 1);
        assert!(
            tracker
                .admit_history(1, 100, positive.image, positive.ts_ns)
                .0
                .is_none()
        );
        assert!(
            tracker
                .admit_history(1, 200, unknown.image, unknown.ts_ns)
                .0
                .is_some()
        );
        assert!(
            tracker
                .admit_history(1, 300, fork.child_image, fork.ts_ns)
                .0
                .is_some()
        );
        assert!(out.iter().filter(|&&b| b == b'\n').count() <= 1);
        if let Some(error) = write_error {
            assert!(format!("{error:#}").contains("history output failure"));
        }
    }
}

#[test]
fn root_fence_unknown_after_positive_stays_bound_and_incomplete_keeps_state() {
    for cancelled in [false, true] {
        let domain = crate::events::EventsDomain::test_standin(1);
        let mut state =
            semantics::State::for_capture(&plan(), CapturePolicy::Allowlisted, domain.clone());
        let mut tracker = process::Tracker::for_producer(domain.clone(), 64);
        let mut positive = ev(100, 10, 0, 0);
        positive.root_affiliation = 1;
        let unknown = ev(100, 10, 0, 7);
        feed(&mut state, &mut tracker, [positive, unknown]);
        let mut drain = EventDrain::over_domain(
            crate::events::root_fence_tests::source([unknown]),
            domain.clone(),
        );
        let mut tail = crate::events::OwnedRootTail::new(
            OriginalRootExit::test_reaped(domain),
            Instant::now() + Duration::from_secs(1),
        );
        drain.begin_root_tail(&mut tail).unwrap();
        if cancelled {
            assert!(tail.check(true, Instant::now()).is_err());
            assert!(tail.complete().is_err());
            assert_eq!(state.sessions().closed, 0);
            assert!(
                tracker
                    .admit_history(1, 100, positive.image, positive.ts_ns)
                    .0
                    .is_some()
            );
        } else {
            drain
                .poll_root_tail(&mut tail, 8, |event| {
                    reduce_profile_event(1, &mut tracker, &mut state, &scope(), event)
                })
                .unwrap();
            apply_original_root_retirement(&mut tracker, &mut state, tail.complete().unwrap())
                .unwrap();
            assert_eq!(state.sessions().closed, 1);
        }
    }
}

#[test]
fn root_fence_trace_preserves_both_errors_without_claiming_settlement_failure() {
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut state =
        semantics::State::for_capture(&plan(), CapturePolicy::Allowlisted, domain.clone());
    let mut tracker = process::Tracker::for_producer(domain.clone(), 64);
    let mut drain =
        EventDrain::over_domain(crate::events::root_fence_tests::source([]), domain.clone());
    let mut tail = crate::events::OwnedRootTail::new(
        OriginalRootExit::test_reaped(domain),
        Instant::now() + Duration::from_secs(1),
    );
    drain.begin_root_tail(&mut tail).unwrap();
    drain.poll_root_tail(&mut tail, 1, |_| Ok(())).unwrap();
    apply_original_root_retirement(&mut tracker, &mut state, tail.complete().unwrap()).unwrap();
    let unknown = ev(100, 10, 0, 0);
    let mut positive = ev(200, 20, 0, 0);
    positive.root_affiliation = 1;
    let mut drain =
        EventDrain::over_test_domain(ScriptedRecords::events([unknown, positive], 2), 1);
    let error = drain_trace_events_from(
        &mut drain,
        &mut None,
        &mut state,
        &mut tracker,
        &scope(),
        &mut trace::Tracer::new(&plan()),
        &mut Vec::new(),
        &mut true,
        &mut Some(Fails),
        None,
    )
    .unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("positive root event after completed fixed EVENTS tail"));
    assert!(message.contains("history output failure"));
    assert!(!message.contains("owned child settlement"), "{message}");
}

fn root_cancel_output_case(is_trace: bool, partial: bool) {
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let domain = crate::events::EventsDomain::test_standin(1);
        let mut state =
            semantics::State::for_capture(&plan(), CapturePolicy::Allowlisted, domain.clone());
        let mut tracker = process::Tracker::for_producer(domain.clone(), 64);
        let mut positive = ev(100, 10, 0, 0);
        positive.root_affiliation = 1;
        let unknown = ev(200, 20, 0, 0);
        let mut pending_positive = ev(100, 10, 0, 2);
        pending_positive.rv = pkcs11_types::CkRv::PENDING.0;
        let mut pending_unknown = ev(200, 20, 0, 2);
        pending_unknown.rv = pkcs11_types::CkRv::PENDING.0;
        feed(
            &mut state,
            &mut tracker,
            [positive, unknown, pending_positive, pending_unknown],
        );
        let before = vector(&state);
        assert_eq!(before, (2, 0, 0, 2, 2, 2));
        let signals = SignalState::new();
        let exit = OriginalRootExit::test_reaped(domain.clone());
        let mut source = crate::events::root_fence_tests::source([]);
        if partial {
            let mut event = ev(100, 10, 0, 7);
            event.root_affiliation = 1;
            source = crate::events::root_fence_tests::source(std::iter::repeat_n(
                event,
                crate::events::LIVE_POLL_QUANTUM,
            ));
            source.records.push_front(Some(vec![0]));
            source.producer += 8;
            source.capacity = 65536;
        } else {
            signals.observe(signal);
        }
        let mut drain = EventDrain::over_domain(source, domain);
        let mut tracer = trace::Tracer::new(&plan());
        let mut root_write_error = None;
        let scope = scope();
        let tail =
            crate::events::OwnedRootTail::new(exit, Instant::now() + Duration::from_secs(30));
        let root = drain_original_root_events_from(&mut drain, tail, &signals, |domain, event| {
            if is_trace {
                reduce_trace_event(
                    domain,
                    &mut Some(0),
                    &mut state,
                    &mut tracker,
                    &scope,
                    &mut tracer,
                    &mut Vec::new(),
                    &mut true,
                    &mut None::<Vec<u8>>,
                    &mut root_write_error,
                    event,
                )?;
            } else {
                reduce_profile_event(domain, &mut tracker, &mut state, &scope, event)?;
            }
            if !signals.interrupted() {
                signals.observe(signal);
            }
            Ok(())
        });
        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            temp.path(),
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let path = temp.path().join("profile.json");
        let mut stdout = Vec::new();
        let mut file = None::<Vec<u8>>;
        let mut diagnostic = Vec::new();
        let mut malformed = 0;
        let result = terminal_after_root(root, &mut diagnostic, |(count, completed)| {
            malformed += count;
            if let Some(completed) = completed {
                apply_original_root_retirement(&mut tracker, &mut state, completed)?;
            }
            combine_trace_errors(Ok(()), root_write_error)?;
            if is_trace {
                emit_trace_terminal(
                    &[],
                    &tracer,
                    "EVIDENCE {}",
                    &mut stdout,
                    &mut true,
                    &mut file,
                )?;
            } else {
                let mut output = AtomicFile::create(&path).map_err(anyhow::Error::msg)?;
                write_json_report(
                    output.file(),
                    &serde_json::json!({"malformed":malformed,"signal":signals.first_signal(),"pending":state.pending_at_end()}),
                )?;
                output.commit().map_err(anyhow::Error::msg)?;
            }
            Ok(())
        });
        assert!(
            if is_trace {
                stdout.windows(9).any(|b| b == b"EVIDENCE ")
            } else {
                path.exists()
            },
            "normal terminal output was suppressed: {result:?}"
        );
        result.unwrap();
        assert_eq!(malformed, u64::from(partial));
        assert_eq!(drain.source().records.len(), usize::from(partial));
        if is_trace {
            assert_eq!(tracer.raw_calls(), if partial { 4095 } else { 0 });
        }
        let diagnostic = String::from_utf8(diagnostic).unwrap();
        assert!(
            diagnostic.contains("root_tail_incomplete: cancelled"),
            "{diagnostic}"
        );
        assert!(
            diagnostic.contains(if partial {
                "remaining=8"
            } else {
                "remaining=0"
            }),
            "{diagnostic}"
        );
        assert_eq!(signals.first_signal(), Some(signal));
        assert!(signals.interrupted());
        assert_eq!(vector(&state), before);
        assert!(
            tracker
                .admit_history(1, 100, positive.image, positive.ts_ns)
                .0
                .is_some()
        );
        assert!(
            tracker
                .admit_history(1, 200, unknown.image, unknown.ts_ns)
                .0
                .is_some()
        );
        if !is_trace {
            let json: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(json["malformed"], u64::from(partial));
            assert_eq!(json["signal"], signal);
        }
    }
}
#[test]
fn root_cancel_profile_preset_keeps_atomic_final_output() {
    root_cancel_output_case(false, false);
}
#[test]
fn root_cancel_profile_partial_keeps_atomic_final_output() {
    root_cancel_output_case(false, true);
}
#[test]
fn root_cancel_trace_preset_keeps_terminal_evidence() {
    root_cancel_output_case(true, false);
}
#[test]
fn root_cancel_trace_partial_keeps_terminal_evidence() {
    root_cancel_output_case(true, true);
}

#[test]
fn root_cancel_keeps_real_write_and_settlement_failures() {
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut state =
        semantics::State::for_capture(&plan(), CapturePolicy::Allowlisted, domain.clone());
    let mut tracker = process::Tracker::for_producer(domain.clone(), 64);
    let mut positive = ev(100, 10, 0, 0);
    positive.root_affiliation = 1;
    let mut drain = EventDrain::over_domain(
        crate::events::root_fence_tests::source([positive]),
        domain.clone(),
    );
    let tail = crate::events::OwnedRootTail::new(
        OriginalRootExit::test_reaped(domain.clone()),
        Instant::now() + Duration::from_secs(1),
    );
    let signals = SignalState::new();
    let mut write_error = None;
    let mut tracer = trace::Tracer::new(&plan());
    let root = drain_original_root_events_from(&mut drain, tail, &signals, |domain, event| {
        reduce_trace_event(
            domain,
            &mut None,
            &mut state,
            &mut tracker,
            &scope(),
            &mut tracer,
            &mut Vec::new(),
            &mut true,
            &mut Some(Fails),
            &mut write_error,
            event,
        )?;
        signals.observe(libc::SIGTERM);
        Ok(())
    });
    let root =
        root.map_err(|error| combine_trace_errors(Err(error), write_error.take()).unwrap_err());
    let mut diagnostic = Vec::new();
    let mut output = Vec::new();
    let error = terminal_after_root(root, &mut diagnostic, |(_, completed)| {
        assert!(completed.is_none());
        combine_trace_errors(Ok(()), write_error)?;
        emit_trace_terminal(
            &[],
            &tracer,
            "EVIDENCE {}",
            &mut output,
            &mut true,
            &mut None::<Vec<u8>>,
        )
    })
    .unwrap_err();
    assert!(format!("{error:#}").contains("history output failure"));
    assert!(output.is_empty());
    assert!(
        String::from_utf8(diagnostic)
            .unwrap()
            .contains("root_tail_incomplete: cancelled")
    );
    assert_eq!(state.sessions().closed, 0);
    assert_eq!(signals.first_signal(), Some(libc::SIGTERM));
    let exit = OriginalRootExit::test_reaped(domain);
    let mut code = None;
    let mut running = true;
    let settlement = record_settlement_result(
        &exit._child,
        Err(anyhow!("settlement cleanup failed")),
        &mut code,
        &mut running,
    )
    .unwrap_err();
    let error = terminal_after_root::<()>(Err(settlement), &mut Vec::new(), |_| {
        panic!("settlement failure became successful output")
    })
    .unwrap_err();
    assert!(error.to_string().contains("settlement cleanup failed"));
    assert!(code.is_some());
    assert!(!running);
    assert_eq!(signals.first_signal(), Some(libc::SIGTERM));
}

/// I1: a passed root-tail deadline (here with a signal pending as well)
/// still finalizes and publishes the report. It abandons only the optional
/// retirement, names the deadline (never "cancelled"), and leaves the
/// snapshot record to the ordinary terminal drain. Before I1 this was a
/// hard error and the report was dropped.
#[test]
fn root_tail_deadline_publishes_the_report_with_a_named_diagnostic() {
    // Without a signal is the real full-ring-at-exit case; with one, the
    // deadline still wins and is never relabeled as a cancellation.
    for signal_pending in [false, true] {
        root_tail_deadline_case(signal_pending);
    }
}

fn root_tail_deadline_case(signal_pending: bool) {
    let domain = crate::events::EventsDomain::test_standin(1);
    let tail = crate::events::OwnedRootTail::new(
        OriginalRootExit::test_reaped(domain.clone()),
        Instant::now() - Duration::from_secs(1),
    );
    let mut drain = EventDrain::over_domain(
        crate::events::root_fence_tests::source([ev(100, 10, 0, 7)]),
        domain,
    );
    let signals = SignalState::new();
    if signal_pending {
        signals.observe(libc::SIGINT);
    }
    let root = drain_original_root_events_from(&mut drain, tail, &signals, |_, _| {
        panic!("an expired tail reduced a record")
    });
    let mut diagnostic = Vec::new();
    let mut finalized = None;
    terminal_after_root(root, &mut diagnostic, |(malformed, completed)| {
        finalized = Some((malformed, completed.is_some()));
        Ok(())
    })
    .unwrap();
    assert_eq!(finalized, Some((0, false)), "published without retirement");
    let diagnostic = String::from_utf8(diagnostic).unwrap();
    assert!(
        diagnostic.contains("root_tail_incomplete: deadline; remaining=8"),
        "{diagnostic}"
    );
    assert!(!diagnostic.contains("cancelled"), "{diagnostic}");
    assert_eq!(
        drain.source().records.len(),
        1,
        "left to the terminal drain"
    );
}

/// I1 healthy twin: with the deadline met and no signal, the same tail
/// completes, retirement is handed to the finalizer and no root-tail
/// diagnostic is written, so the report is unchanged.
#[test]
fn root_tail_met_deadline_publishes_the_report_unchanged() {
    let domain = crate::events::EventsDomain::test_standin(1);
    let tail = crate::events::OwnedRootTail::new(
        OriginalRootExit::test_reaped(domain.clone()),
        Instant::now() + Duration::from_secs(60 * 60),
    );
    let mut drain = EventDrain::over_domain(
        crate::events::root_fence_tests::source([ev(100, 10, 0, 7)]),
        domain,
    );
    let signals = SignalState::new();
    let mut reduced = 0;
    let root = drain_original_root_events_from(&mut drain, tail, &signals, |_, _| {
        reduced += 1;
        Ok(())
    });
    let mut diagnostic = Vec::new();
    let mut finalized = None;
    terminal_after_root(root, &mut diagnostic, |(malformed, completed)| {
        finalized = Some((malformed, completed.is_some()));
        Ok(())
    })
    .unwrap();
    assert_eq!(reduced, 1);
    assert_eq!(finalized, Some((0, true)), "published with retirement");
    assert!(
        diagnostic.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&diagnostic)
    );
    assert!(drain.source().records.is_empty());
}

#[test]
fn root_cancel_never_relabels_domain_reducer_or_crossing_failures() {
    for failure in 1..4 {
        let domain = crate::events::EventsDomain::test_standin(1);
        // These cases assert domain, reducer, and cursor-crossing
        // failures. Keep the wall clock from becoming a competing
        // failure source when the full suite deschedules this test.
        let deadline = Instant::now() + Duration::from_secs(60 * 60);
        let tail = crate::events::OwnedRootTail::new(
            OriginalRootExit::test_reaped(domain.clone()),
            deadline,
        );
        let source = crate::events::root_fence_tests::source([ev(100, 10, 0, 7)]);
        let cursor = source.cursor.clone();
        let mut drain = EventDrain::over_domain(
            source,
            if failure == 1 {
                crate::events::EventsDomain::test_standin(2)
            } else {
                domain
            },
        );
        let signals = SignalState::new();
        if failure < 2 {
            signals.observe(libc::SIGINT);
        }
        let root = drain_original_root_events_from(&mut drain, tail, &signals, |_, _| {
            signals.observe(libc::SIGINT);
            if failure == 2 {
                anyhow::bail!("genuine reducer failure");
            }
            cursor.set(8);
            Ok(())
        });
        let mut diagnostic = Vec::new();
        let error = terminal_after_root::<()>(root, &mut diagnostic, |_| {
            panic!("genuine failure became cancellation success")
        })
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains(
                [
                    "deadline",
                    "foreign EVENTS domain",
                    "genuine reducer failure",
                    "crossed root tail boundary"
                ][failure]
            ),
            "{message}"
        );
        assert!(!message.contains("cancelled"));
        assert!(diagnostic.is_empty());
        assert!(signals.interrupted());
    }
}

/// E20 / F-75 first regression. Same EVENTS domain (1), distinct task
/// cookies (90 vs 20), equal module/slot/target-function/async ID, different
/// pending mechanisms (0x101 vs 0x250). The second `C_AsyncGetID` is a proven
/// independent-owner collision: the key is tombstoned, the first owner's join
/// and every completion on it are refused, and no mechanism is published under
/// either process — while PARTIAL-implying evidence (`async_duplicates`,
/// `async_orphans`) stays explicit. The other owner's finalize retires only
/// its own scope; a late completion after retirement is a history drop, never
/// a binding.
#[test]
fn e20_f75_same_domain_collision_refuses_join_and_completion_without_wrong_binding() {
    let target = crate::kinds::function_id("C_SignInit").unwrap();
    let pending_init = |pid: u32, cookie: u64, mechanism: u64| {
        let mut init = ev(pid, cookie, 0, 1);
        init.rv = pkcs11_types::CkRv::PENDING.0;
        init.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
        init.mechanism = mechanism;
        init
    };
    let get_id = |pid: u32, cookie: u64| {
        let mut get = ev(pid, cookie, 0, 4);
        get.target_function = target;
        get.async_value = 42;
        get
    };
    let join = |pid: u32, cookie: u64, session: u64| {
        let mut join = ev(pid, cookie, 0, 5);
        join.session = session;
        join.target_function = target;
        join.async_value = 42;
        join
    };
    let complete = |pid: u32, cookie: u64, session: u64| {
        let mut complete = ev(pid, cookie, 0, 6);
        complete.session = session;
        complete.target_function = target;
        complete
    };

    let (mut s, mut t, _) = setup(16);
    let a = key(90, 0);
    let b = semantics::ProcessKey::history(1, 20, 0, 200);
    let mut open_a8 = ev(100, 90, 0, 0);
    open_a8.session = 8;
    feed(
        &mut s,
        &mut t,
        [ev(100, 90, 0, 0), open_a8, ev(200, 20, 0, 0)],
    );
    assert_eq!(vector(&s), (3, 0, 0, 3, 3, 0));

    // Opposite pending mechanisms, one shared (module, slot, function, id).
    feed(
        &mut s,
        &mut t,
        [pending_init(100, 90, 0x101), pending_init(200, 20, 0x250)],
    );
    assert_eq!(s.pending_at_end(), 2);
    feed(&mut s, &mut t, [get_id(100, 90)]);
    assert_eq!(s.pending_at_end(), 2);
    assert_eq!(s.semantic_evidence().async_duplicates, 0);

    // The second GetID proves the collision: one tombstoned key, no new key,
    // explicit duplicate evidence (PARTIAL-implying downstream).
    feed(&mut s, &mut t, [get_id(200, 20)]);
    assert_eq!(s.pending_at_end(), 1);
    assert_eq!(s.semantic_evidence().async_duplicates, 1);

    // The first owner's join is refused: custody cannot move off an
    // ambiguous key.
    feed(&mut s, &mut t, [join(100, 90, 8)]);
    assert_eq!(s.semantic_evidence().async_orphans, 1);
    assert_eq!(s.pending_at_end(), 1);

    // Opposite completion order (B first) plus both of A's sessions: every
    // completion on the collided key is refused and publishes nothing.
    feed(&mut s, &mut t, [complete(200, 20, 7)]);
    assert_eq!(s.semantic_evidence().async_orphans, 2);
    feed(&mut s, &mut t, [complete(100, 90, 8)]);
    assert_eq!(s.semantic_evidence().async_orphans, 3);
    feed(&mut s, &mut t, [complete(100, 90, 7)]);
    assert_eq!(s.semantic_evidence().async_orphans, 4);
    assert!(
        s.mechanisms().get(&0x101).is_none(),
        "loser's mechanism must not publish"
    );
    assert!(
        s.mechanisms().get(&0x250).is_none(),
        "winner's mechanism must not publish under the other owner"
    );
    assert_eq!(s.pending_at_end(), 1);
    assert!(s.has_process_state(a));
    assert!(s.has_process_state(b));

    // A later ordinary call on either session finds no smuggled binding.
    let mut sign_a = ev(100, 90, 0, 2);
    sign_a.session = 8;
    feed(&mut s, &mut t, [sign_a, ev(200, 20, 0, 2)]);
    assert!(s.mechanisms().get(&0x101).is_none());
    assert!(s.mechanisms().get(&0x250).is_none());

    // The other owner's finalize retires only its own scope: the tombstone
    // (first inserter's Cryptoki) survives, B's session is settled.
    feed(&mut s, &mut t, [ev(200, 20, 0, 3)]);
    assert_eq!(vector(&s), (3, 0, 1, 2, 3, 1));
    assert!(!s.has_process_state(b));
    assert!(s.has_process_state(a));

    // The first owner's finalize drops the tombstone with its Cryptoki.
    feed(&mut s, &mut t, [ev(100, 90, 0, 3)]);
    assert_eq!(vector(&s), (3, 0, 3, 0, 3, 0));
    assert!(!s.has_process_state(a));

    // Late completion after the collision settled: refused, still nothing
    // published even though PARTIAL-implying evidence is set.
    feed(&mut s, &mut t, [complete(100, 90, 7)]);
    assert_eq!(s.semantic_evidence().async_orphans, 5);
    assert!(s.mechanisms().is_empty());
    assert_eq!(s.semantic_evidence().async_duplicates, 1);

    // Exits retire both histories; anything later is a history drop.
    apply_confirmed_retirement(&mut t, &mut s, a);
    apply_confirmed_retirement(&mut t, &mut s, b);
    assert_eq!(vector(&s), (3, 0, 3, 0, 3, 0));
    feed(&mut s, &mut t, [complete(200, 20, 7)]);
    assert_eq!(s.semantic_evidence().semantic_history_drops, 1);
    assert_eq!(s.semantic_evidence().async_orphans, 5);
    assert!(s.mechanisms().is_empty());
}

/// E20 countercontrol: one `C_AsyncGetID` followed by a genuine cross-process
/// join still transfers custody and completes with the originator's own
/// mechanism. The collision tombstone must never fire without a proven second
/// owner; this test pins that valid transfers survive the gate.
#[test]
fn e20_valid_cross_process_transfer_still_completes_with_own_mechanism() {
    let target = crate::kinds::function_id("C_SignInit").unwrap();
    let (mut s, mut t, _) = setup(16);
    feed(&mut s, &mut t, [ev(100, 90, 0, 0), ev(200, 20, 0, 0)]);
    let mut init = ev(100, 90, 0, 1);
    init.rv = pkcs11_types::CkRv::PENDING.0;
    init.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
    init.mechanism = 0x101;
    let mut get = ev(100, 90, 0, 4);
    get.target_function = target;
    get.async_value = 42;
    feed(&mut s, &mut t, [init, get]);
    assert_eq!(s.pending_at_end(), 1);

    let mut join = ev(200, 20, 0, 5);
    join.target_function = target;
    join.async_value = 42;
    feed(&mut s, &mut t, [join]);
    assert_eq!(s.semantic_evidence().async_orphans, 0);
    assert_eq!(s.pending_at_end(), 1);

    let mut complete = ev(200, 20, 0, 6);
    complete.target_function = target;
    feed(&mut s, &mut t, [complete]);
    assert_eq!(s.semantic_evidence().async_orphans, 0);
    assert_eq!(s.semantic_evidence().async_duplicates, 0);
    assert_eq!(s.mechanisms()[&0x101].calls, 1);
    assert_eq!(s.pending_at_end(), 0);
    assert_eq!(vector(&s), (2, 0, 0, 2, 2, 0));
}
