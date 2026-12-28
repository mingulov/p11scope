
/// Control twin: a healthy final read with one missing record
/// reports unexplained=1 as a named gap. Passes before and after
/// the acquisition-validity fix, proving the seam is live.
#[test]
fn healthy_final_read_detects_missing_record() {
    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    engine.note_ring_reading(
        crate::attach::ProducedSnapshot {
            discovery: 100,
            events: 100,
        },
        crate::ring_accounting::RingConsumed {
            discovery: Some(100),
            events: Some(100),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((92800, 92800)),
            events: Some((500, 500)),
        },
    );
    let outcome = terminal_ring_outcome_from(
        Ok(crate::attach::ProducedSnapshot {
            discovery: 110,
            events: 110,
        }),
        &mut engine,
        crate::ring_accounting::RingConsumed {
            discovery: Some(109),
            events: Some(110),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((102080, 102080)),
            events: Some((600, 600)),
        },
    );
    assert_eq!(
        outcome,
        TerminalRingOutcome::Fresh,
        "a healthy terminal read stays fresh"
    );
    let facts = engine.capture_facts();
    assert_eq!(
        facts.ring_readings().discovery.produced,
        110,
        "a healthy read installs the new triple"
    );
    let accounts = facts.ring_readings().accounts();
    assert_eq!(
        accounts.discovery.and_then(|account| account.unexplained),
        Some(1),
        "one missing record is unexplained=1"
    );
    let evidence = ring_twin_evidence_for(&engine, facts);
    assert_eq!(
        evidence
            .ring_accounting
            .discovery
            .as_ref()
            .and_then(|account| account.unexplained),
        Some(1),
        "the missing record reaches the published account"
    );
    assert!(
        evidence
            .gap_classes
            .observation
            .causes
            .contains(&"discovery_ring_unexplained"),
        "the missing record is a named observation gap"
    );
}

/// A terminal triple with userspace consumed above kernel produced
/// is counter skew, filed apart from a positive unexplained count:
/// the remainder stays saturated at zero (never a false gap) while
/// the seal files the skewed cross-check.
#[test]
fn terminal_skew_is_filed_apart_from_unexplained() {
    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let outcome = terminal_ring_outcome_from(
        Ok(crate::attach::ProducedSnapshot {
            discovery: 100,
            events: 100,
        }),
        &mut engine,
        crate::ring_accounting::RingConsumed {
            discovery: Some(109),
            events: Some(100),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((92800, 92800)),
            events: Some((500, 500)),
        },
    );
    assert_eq!(
        outcome,
        TerminalRingOutcome::Skewed,
        "consumed above produced is skew, never fresh"
    );
    let facts = engine.capture_facts();
    let accounts = facts.ring_readings().accounts();
    assert_eq!(
        accounts.discovery.and_then(|account| account.unexplained),
        Some(0),
        "skew saturates the remainder instead of faking a gap"
    );
    let mut evidence = ring_twin_evidence_for(&engine, facts);
    assert!(
        !evidence
            .gap_classes
            .observation
            .causes
            .contains(&"discovery_ring_unexplained"),
        "skew is never filed as an unexplained remainder"
    );
    let skipped_before = evidence.skipped.len();
    apply_terminal_ring_outcome(&mut evidence, outcome);
    assert_eq!(
        evidence.skipped.len(),
        skipped_before + 1,
        "the skewed cross-check is filed, never silent"
    );
    evidence.verdict();
    assert_eq!(
        evidence.completeness, "PARTIAL",
        "a skewed terminal cross-check never certifies COMPLETE"
    );
}

#[test]
fn a_process_tracking_failure_is_reported_and_forces_partial() {
    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let evidence = evidence_for(
        &engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &Default::default(),
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence {
            failures: 1,
            ..Default::default()
        },
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        render::SchedulingEvidence::default(),
        None,
        None,
        0,
        None,
    );

    assert_eq!(evidence.pid_descendant_gaps(), 0);
    assert_eq!(evidence.multi_rebuild_gaps, 0);
    assert_eq!(evidence.process_tracking_failures, 1);
    assert_eq!(evidence.completeness, "PARTIAL");
    let profile = render::versioned_evidence(&evidence);
    assert_eq!(profile["pid_descendant_gaps"], 0);
    assert_eq!(profile["multi_rebuild_gaps"], 0);
    assert_eq!(profile["process_tracking_failures"], 1);
    let terminal = trace::evidence_line(&evidence, CapturePolicy::Allowlisted);
    assert!(terminal.contains("\"pid_descendant_gaps\":0"), "{terminal}");
    assert!(terminal.contains("\"multi_rebuild_gaps\":0"), "{terminal}");
    assert!(
        terminal.contains("\"completeness\":\"PARTIAL\""),
        "{terminal}"
    );
    assert!(
        !terminal.contains("tracefs"),
        "raw lifecycle diagnostics leaked"
    );
}

#[test]
fn cgroup_creator_events_are_hints_and_never_count_descendant_gaps() {
    let scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    let plan = crate::plan::build_from_reconciled_modules(&[]);
    let mut state = semantics::State::new(&plan);
    let mut tracker = process::Tracker::for_producer(crate::events::EventsDomain::test_standin(1), 16);
    for event_type in [
        p11scope_ebpf_common::event_type::FORK,
        p11scope_ebpf_common::event_type::FORK_INTO_CGROUP,
    ] {
        let mut event: p11scope_ebpf_common::Event = unsafe { std::mem::zeroed() };
        event.event_type = event_type;
        event.pid_tgid = u64::from(std::process::id()) << 32;
        event.session = u64::from(std::process::id());
        assert!(observe_fork(
            1,
            &mut tracker,
            &mut state,
            &scope,
            &event,
        ));
    }
}

#[test]
fn system_scope_admits_fork_children_without_a_destination_check() {
    // One fork-safe C_OpenSession slot so the parent can hold an open
    // session the child must inherit.
    let names = vec!["C_OpenSession".to_string()];
    let (descriptor_index, semantic_ambiguous) = crate::kinds::descriptor_index(&names);
    let plan = crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0,
        names,
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: true,
        semantic_ambiguous,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    }]);
    let mut state = semantics::State::new(&plan);
    let mut tracker =
        process::Tracker::for_producer(crate::events::EventsDomain::test_standin(1), 16);
    let domain = 1;
    let parent_image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 90,
        exec_id: 0,
    };
    let (parent, _, _) = tracker.admit_history(domain, 100, parent_image, 0);
    let parent = parent.expect("parent generation admits");
    // Parent opens one session before forking.
    let mut call: p11scope_ebpf_common::Event = unsafe { std::mem::zeroed() };
    call.event_type = p11scope_ebpf_common::event_type::CALL;
    call.pid_tgid = 100u64 << 32;
    call.session = 7;
    call.slot = 0;
    call.rv = 0;
    call.image = parent_image;
    state.observe_process(parent, &call);
    assert_eq!(state.sessions().opened, 1);
    // Genuine birth: distinct child pid and distinct nonzero cookies.
    let mut fork: p11scope_ebpf_common::Event = unsafe { std::mem::zeroed() };
    fork.event_type = p11scope_ebpf_common::event_type::FORK;
    fork.pid_tgid = 100u64 << 32;
    fork.session = 200;
    fork.image = parent_image;
    fork.child_image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 20,
        exec_id: 0,
    };
    assert!(observe_fork(
        domain,
        &mut tracker,
        &mut state,
        &Scope::System,
        &fork
    ));
    assert_eq!(
        state.semantic_evidence().semantic_history_drops,
        0,
        "genuine fork must admit without history rejection"
    );
    assert_eq!(
        state.sessions().inherited,
        1,
        "child must inherit the parent open session"
    );
    // Birth is one-shot: replaying it must not duplicate the inheritance.
    assert!(observe_fork(
        domain,
        &mut tracker,
        &mut state,
        &Scope::System,
        &fork
    ));
    assert_eq!(state.sessions().inherited, 1);
    // Negative control: the old malformed shape (same pid, zero cookies)
    // is handled but records a rejection.
    let drops_before = state.semantic_evidence().semantic_history_drops;
    let mut malformed: p11scope_ebpf_common::Event = unsafe { std::mem::zeroed() };
    malformed.event_type = p11scope_ebpf_common::event_type::FORK;
    malformed.pid_tgid = 100u64 << 32;
    malformed.session = 100;
    assert!(observe_fork(
        domain,
        &mut tracker,
        &mut state,
        &Scope::System,
        &malformed
    ));
    assert_eq!(
        state.semantic_evidence().semantic_history_drops,
        drops_before + 1,
        "malformed fork must record a rejection"
    );
}

/// P2 (container lanes): GNU `timeout -s INT` without `--foreground`
/// sends SIGINT to its child and then to the child's process group, so
/// the observer receives the same stop twice within microseconds. That
/// is one stop request, not the operator's second Ctrl-C — which would
/// abandon cleanup ("cleanup incomplete", exit 130). A genuinely later
/// second SIGINT still escalates.
#[test]
fn an_immediate_duplicate_sigint_is_one_stop_request() {
    const T0: u64 = 5_000_000_000;
    let state = SignalState::new();
    state.observe_delivery(libc::SIGINT, Some(T0));
    state.observe_delivery(libc::SIGINT, Some(T0 + 20_000));
    assert_eq!(state.first_signal(), Some(libc::SIGINT));
    assert_eq!(state.stop_requests(), 1, "a 20 us duplicate escalated");
    // Two handlers on two threads can stamp out of order.
    state.observe_delivery(libc::SIGINT, Some(T0 - 5_000));
    assert_eq!(
        state.stop_requests(),
        1,
        "an out-of-order duplicate escalated"
    );
    state.observe_delivery(
        libc::SIGINT,
        Some(T0 + DUPLICATE_STOP_WINDOW.as_nanos() as u64 + 1),
    );
    assert_eq!(
        state.stop_requests(),
        2,
        "a later Ctrl-C must still escalate"
    );

    // The window holds for every kind of stop signal: a service manager may
    // send SIGHUP right behind SIGTERM.
    let state = SignalState::new();
    state.observe_delivery(libc::SIGTERM, Some(T0));
    state.observe_delivery(libc::SIGINT, Some(T0 + 1_000));
    assert_eq!(state.first_signal(), Some(libc::SIGTERM));
    assert_eq!(state.stop_requests(), 1);
}

/// Which stop request ends the process at once: none before the outputs,
/// whatever their number; after them the first one is only counted and any
/// further one ends it. A signal that repeats the last one ends nothing.
#[test]
fn only_a_further_stop_after_the_outputs_ends_the_process() {
    for (outputs, before, ends, count) in [
        (false, 0, false, 1),
        (false, 1, false, 2),
        (false, 2, false, 2),
        (true, 0, false, 1),
        (true, 1, true, 2),
        (true, 2, true, 2),
    ] {
        let state = SignalState::new();
        for _ in 0..before {
            assert!(!state.observe(libc::SIGTERM));
        }
        if outputs {
            state.note_outputs_attempted();
        }
        assert_eq!(state.observe(libc::SIGTERM), ends, "{outputs} {before}");
        assert_eq!(state.stop_requests(), count, "{outputs} {before}");
    }
    const T0: u64 = 5_000_000_000;
    let state = SignalState::new();
    state.note_outputs_attempted();
    assert!(!state.observe_delivery(libc::SIGTERM, Some(T0)));
    assert!(!state.observe_delivery(libc::SIGTERM, Some(T0 + 20_000)));
    assert!(!state.observe_delivery(libc::SIGHUP, Some(T0 + 40_000)));
    assert!(state.observe_delivery(libc::SIGTERM, Some(T0 + 200_000_000)));
}

/// Two stop signals racing after the outputs — the interleaving a
/// split load-then-increment gets wrong: both handlers must not see
/// slot 0. Barrier-aligned (no sleeps, no timing): every round one
/// reserves slot 0 and the other exits on slot 1, whatever the
/// schedule, because the RMW linearizes the pair.
#[test]
fn detach_concurrent_stops_after_outputs_exit_exactly_once() {
    use std::sync::Barrier;
    for _ in 0..1000 {
        let state = SignalState::new();
        state.note_outputs_attempted();
        let gate = Barrier::new(2);
        let pair: Vec<bool> = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                gate.wait();
                state.observe(libc::SIGTERM)
            });
            let second = scope.spawn(|| {
                gate.wait();
                state.observe(libc::SIGTERM)
            });
            vec![first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(
            pair.iter().filter(|exited| **exited).count(),
            1,
            "exactly one of the pair exits: {pair:?}"
        );
        assert_eq!(state.stop_requests(), 2, "both reserved a slot");
    }
}

/// Control: the same racing pair before the outputs counts twice
/// and never exits.
#[test]
fn detach_concurrent_stops_before_outputs_count_twice_without_exiting() {
    use std::sync::Barrier;
    for _ in 0..200 {
        let state = SignalState::new();
        let gate = Barrier::new(2);
        let pair: Vec<bool> = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                gate.wait();
                state.observe(libc::SIGTERM)
            });
            let second = scope.spawn(|| {
                gate.wait();
                state.observe(libc::SIGTERM)
            });
            vec![first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(pair, [false, false]);
        assert_eq!(state.stop_requests(), 2, "both reserved a slot");
    }
}

#[test]
fn signal_state_retains_first_identity_and_saturates_stop_requests() {
    let state = SignalState::new();
    state.observe(libc::SIGTERM);
    state.observe(libc::SIGINT);
    state.observe(libc::SIGINT);
    state.observe(libc::SIGINT);

    assert_eq!(state.first_signal(), Some(libc::SIGTERM));
    assert_eq!(state.stop_requests(), 2);
}

/// The rest is cut short at exactly two stop requests, of whatever kind:
/// one never abandons a wait, and an immediate duplicate is one request.
#[test]
fn a_second_stop_of_any_kind_cuts_the_rest_short() {
    assert!(!SignalState::new().second_stop_seen());
    for first in [libc::SIGINT, libc::SIGTERM] {
        for second in [libc::SIGINT, libc::SIGTERM] {
            let state = SignalState::new();
            state.observe(first);
            assert!(!state.second_stop_seen());
            state.observe(second);
            assert!(state.second_stop_seen(), "{first} then {second}");
            state.observe(first);
            assert!(state.second_stop_seen());
        }
    }
    const T0: u64 = 5_000_000_000;
    let duplicate = SignalState::new();
    duplicate.observe_delivery(libc::SIGTERM, Some(T0));
    duplicate.observe_delivery(libc::SIGTERM, Some(T0 + 20_000));
    assert!(!duplicate.second_stop_seen());
}

/// DR-K8S-1: outside the initial PID namespace `--pid` is refused by
/// name before discovery; cgroup and system proceed with the warning.
/// In the initial namespace every scope proceeds silently.
#[test]
fn a_pid_scope_outside_the_initial_pid_namespace_is_refused_by_name() {
    use crate::pidns::{ObserverPidNs, PidNumbering, ProcView};
    let scopes = [
        ScopeArg::Pid(42),
        ScopeArg::Cgroup("/sys/fs/cgroup/x".into()),
        ScopeArg::System,
    ];
    for scope in &scopes {
        assert_eq!(
            pid_namespace_preflight(scope, &PidNumbering::agreeing()).unwrap(),
            None,
            "{scope:?}"
        );
    }
    let mismatches = [
        PidNumbering {
            observer: ObserverPidNs::Nested,
            proc_view: ProcView::Own,
        },
        PidNumbering {
            observer: ObserverPidNs::Unknown("gone".into()),
            proc_view: ProcView::Own,
        },
        // M1: initial observer, foreign /proc (`nsenter -m` without -p).
        PidNumbering {
            observer: ObserverPidNs::Initial,
            proc_view: ProcView::Foreign("/proc/self: gone".into()),
        },
    ];
    for observer in mismatches {
        let error = pid_namespace_preflight(&scopes[0], &observer).unwrap_err();
        assert!(
            format!("{error:#}").starts_with("pid-namespace-mismatch: refusing --pid 42: "),
            "{error:#}"
        );
        for scope in &scopes[1..] {
            let warning = pid_namespace_preflight(scope, &observer)
                .unwrap()
                .expect("a non-PID scope proceeds with a warning");
            assert!(warning.contains("pid_namespace"), "{warning}");
        }
    }
}

/// Finding nothing is not an error, so the only thing that keeps the operator
/// from a silent empty report is this line naming the two commands that explain.
#[test]
fn zero_modules_points_at_inspect_and_doctor() {
    let hint = no_modules_hint(&ScopeArg::Pid(42));
    assert!(
        hint.contains("no PKCS#11 modules discovered in pid 42"),
        "{hint}"
    );
    assert!(hint.contains("p11scope inspect --pid 42"), "{hint}");
    assert!(hint.contains("p11scope doctor --pid 42"), "{hint}");
    let hint = no_modules_hint(&ScopeArg::Cgroup("/sys/fs/cgroup/x".into()));
    assert!(hint.contains("cgroup /sys/fs/cgroup/x"), "{hint}");
    assert!(hint.contains("p11scope inspect --pid"), "{hint}");
    assert!(
        hint.contains("p11scope doctor --cgroup /sys/fs/cgroup/x"),
        "{hint}"
    );
    let hint = no_modules_hint(&ScopeArg::System);
    assert!(hint.contains("system-wide"), "{hint}");
    assert!(hint.contains("p11scope inspect --system"), "{hint}");
    assert!(hint.contains("p11scope inspect --pid"), "{hint}");
    assert!(hint.contains("p11scope doctor"), "{hint}");
}

fn empty_profile_plan_for_test() -> crate::plan::AttachPlan {
    crate::plan::AttachPlan::from_slots_with_policy(
        Vec::new(),
        crate::plan::AdmissionPolicy::detailed(),
    )
    .expect("an empty profile plan builds")
}

/// P1-3: a plan with zero modules and one `original_file_unproven`
/// skip (a provider the scan found and the witness refused) names
/// the found-but-refused provider instead of claiming none found.
#[test]
fn an_empty_plan_with_a_refused_provider_names_it_instead_of_claiming_none_found() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    assert!(plan.modules.is_empty());
    plan.skipped.push(Skipped {
        subject: "/opt/provider/libx.so".into(),
        reason: "original_file_unproven: kernel witness unavailable: no BTF".into(),
    });
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(hint.contains("found 1 PKCS#11 provider"), "{hint}");
    assert!(hint.contains("could not count calls"), "{hint}");
    assert!(hint.contains("original_file_unproven"), "{hint}");
    assert!(!hint.contains("no PKCS#11 modules discovered"), "{hint}");
    assert!(hint.contains("p11scope doctor"), "{hint}");
}

/// P1-3 twin: a deleted mapping was never opened, so provider-ness
/// is exactly what cannot be determined — the line names the
/// unexamined file and its reason instead of a bare nothing-found.
#[test]
fn an_empty_plan_with_an_unexaminable_mapping_names_it_as_unexamined() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.skipped.push(Skipped {
        subject: "/opt/provider/libx.so (deleted)".into(),
        reason: "deleted mapping".into(),
    });
    let hint = empty_plan_hint(&ScopeArg::Pid(42), &plan);
    assert!(hint.contains("could not be examined"), "{hint}");
    assert!(hint.contains("deleted mapping"), "{hint}");
    assert!(hint.contains("p11scope inspect --pid 42"), "{hint}");
}

/// A discovery stop (ceiling, deadline, unavailable maps) is not a
/// mapped file: the empty-plan line names the stop, never a file
/// count for it.
#[test]
fn an_empty_plan_with_a_discovery_stop_names_the_stop_not_files() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.skipped.push(Skipped {
        subject: "capture discovery".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.to_string(),
    });
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(!hint.contains("mapped file"), "{hint}");
    assert!(hint.contains("capture discovery"), "{hint}");
}

/// A discovery stop lists its reasons without repeating the
/// "capture discovery" subject: the segment lead already names it.
#[test]
fn an_empty_plan_with_a_discovery_stop_lists_reasons_without_subjects() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.skipped.push(Skipped {
        subject: "capture discovery".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.to_string(),
    });
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(
        hint.contains(&format!(
            "examine every mapping: {}",
            crate::discovery::scan::WORK_CEILING_REASON
        )),
        "{hint}"
    );
    assert!(!hint.contains("capture discovery - "), "{hint}");
}

/// A stop beside an unexamined file takes the "stopped early"
/// branch and lists its reason bare, next to the file segment.
#[test]
fn an_empty_plan_with_a_stop_and_an_unexamined_file_names_both() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.skipped.push(Skipped {
        subject: "/opt/provider/libx.so (deleted)".into(),
        reason: "deleted mapping".into(),
    });
    plan.skipped.push(Skipped {
        subject: "capture discovery".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.to_string(),
    });
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(hint.contains("could not be examined"), "{hint}");
    assert!(
        hint.contains(&format!(
            "capture discovery stopped early: {}",
            crate::discovery::scan::WORK_CEILING_REASON
        )),
        "{hint}"
    );
}

/// The counted `table decode` summary is an aggregate, not a mapped
/// file: with one refused file beside its summary the line counts
/// one unexamined file and never pairs the summary as a file.
#[test]
fn an_empty_plan_with_a_refused_file_and_its_counted_gap_counts_one_file() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.skipped.push(Skipped {
        subject: "/opt/provider/lib1.so".into(),
        reason: "provider file was not decoded: table decode ceiling reached".into(),
    });
    plan.skipped.push(Skipped {
        subject: "table decode".into(),
        reason: "1 provider file was not decoded: table decode ceiling reached".into(),
    });
    let hint = empty_plan_hint(&ScopeArg::Pid(42), &plan);
    assert!(
        hint.contains("but 1 mapped file could not be examined"),
        "{hint}"
    );
    assert!(!hint.contains("table decode - "), "{hint}");
}

/// P1-3 twin: a refused whole module is a confirmed provider by
/// construction (it was admitted, then refused), so it counts as
/// found-but-refused too.
#[test]
fn an_empty_plan_with_a_refused_whole_module_counts_it_as_found() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.modules_skipped.push(Skipped {
        subject: "/opt/provider/libx.so".into(),
        reason: "whole refusal: needs 12 slots, 4 free".into(),
    });
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(hint.contains("found 1 PKCS#11 provider"), "{hint}");
    assert!(hint.contains("could not count calls"), "{hint}");
    assert!(!hint.contains("no PKCS#11 modules discovered"), "{hint}");
}

/// P1-3 guard: verified absence (an examined file with no table)
/// keeps the nothing-found hint — only real refusals change it.
#[test]
fn an_empty_plan_with_only_verified_absence_keeps_the_nothing_found_hint() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.skipped.push(Skipped {
        subject: "/lib/libc.so.6".into(),
        reason: crate::discovery::scan::NO_TABLE_FOUND_MARKER.to_string(),
    });
    plan.skipped.push(Skipped {
        subject: "--module /opt/missing.so".into(),
        reason: crate::discovery::scan::HINT_NOT_MAPPED_REASON.to_string(),
    });
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(hint.contains("no PKCS#11 modules discovered"), "{hint}");
    assert!(hint.contains("p11scope inspect --system"), "{hint}");
}

/// P1-3 guard: a proxy closure still awaiting publication reads
/// like nothing mapped yet (the start gate's own rule), not like
/// a refused provider.
#[test]
fn an_empty_plan_with_only_an_awaiting_closure_keeps_the_nothing_found_hint() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.modules_skipped.push(Skipped {
        subject: "/opt/proxy/libproxy.so".into(),
        reason: "(a proxy closure array is admitted whole, but no table is published yet)".into(),
    });
    assert!(
        crate::plan::is_closure_awaiting_publication(&plan.modules_skipped[0].reason),
        "the fixture must carry the awaiting-publication marker"
    );
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(hint.contains("no PKCS#11 modules discovered"), "{hint}");
}

/// P1-3 JSON half: a refused-provider skip lands in the document
/// as a named gap (flattened per the closed vocabulary, which
/// never names paths), PARTIAL, with the `skipped` cause — the
/// same refusal the stderr line names in full.
#[test]
fn refused_provider_skips_land_in_json_as_named_gaps() {
    use crate::discovery::scan::Skipped;
    let internal = Skipped {
        subject: "/opt/provider/libx.so".into(),
        reason: "original_file_unproven: kernel witness unavailable: no BTF".into(),
    };
    let projected = crate::render::capture_skipped_out(&internal);
    assert_eq!(projected.name, "discovery subject", "{projected:?}");
    let mut ev = crate::render::tests::evidence();
    ev.table_entries = 0;
    ev.slots = 0;
    ev.active_slots = 0;
    ev.attached_probes = 0;
    ev.discovery.modules = Vec::new();
    ev.skipped = vec![projected];
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    for cause in ["discovery", "slots", "skipped"] {
        assert!(
            ev.gap_classes.observation.causes.contains(&cause),
            "{:?}",
            ev.gap_classes.observation.causes
        );
    }
    let json = serde_json::to_value(&ev).expect("evidence serializes");
    assert_eq!(json["skipped"][0]["name"], "discovery subject");
    assert_eq!(json["completeness"], "PARTIAL");
}

/// An empty capture over a replaced provider names the file on
/// stderr: one escaped line per distinct file, bounded with a
/// counted tail; other skips stay silent.
#[test]
fn replaced_files_are_named_on_stderr_lines_bounded_and_escaped() {
    use crate::discovery::scan::{REPLACED_PROVIDER_REASON, Skipped};
    let skip = |subject: &str, reason: &str| Skipped {
        subject: subject.into(),
        reason: reason.into(),
    };
    let lines = replaced_file_hint_lines(&[
        skip("/opt/b.so (deleted)", REPLACED_PROVIDER_REASON),
        skip("/opt/a.so (deleted)", REPLACED_PROVIDER_REASON),
        skip("/opt/a.so (deleted)", REPLACED_PROVIDER_REASON),
        skip("capture discovery", "some other reason"),
    ]);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].contains("/opt/a.so (deleted)") && lines[1].contains("/opt/b.so (deleted)"),
        "distinct files in sorted order, duplicates folded: {lines:?}"
    );
    assert!(
        lines.iter().all(|line| line.contains("calls not counted")),
        "each line carries the reason: {lines:?}"
    );
    let evil =
        replaced_file_hint_lines(&[skip("/opt/\x07evil.so (deleted)", REPLACED_PROVIDER_REASON)]);
    assert_eq!(evil.len(), 1);
    assert!(
        !evil[0].contains('\x07') && evil[0].contains("\\u{7}"),
        "control bytes are escaped: {:?}",
        evil[0]
    );
    let many: Vec<Skipped> = (0..10)
        .map(|n| {
            skip(
                &format!("/opt/f{n:02}.so (deleted)"),
                REPLACED_PROVIDER_REASON,
            )
        })
        .collect();
    let bounded = replaced_file_hint_lines(&many);
    assert_eq!(bounded.len(), 9, "{bounded:?}");
    assert!(
        bounded[8].contains("and 2 more replaced files"),
        "the tail counts the rest: {bounded:?}"
    );
    assert!(
        replaced_file_hint_lines(&[skip("capture discovery", "some other reason")]).is_empty(),
        "no replaced reason means no lines"
    );
}

/// Capture startup names each distinct replaced file whenever the plan's
/// skips carry the replaced-file reason — even when other modules did
/// attach — while the no-modules pointer stays empty-only and a dead
/// named pid stays silent (its missing-process line speaks instead).
#[test]
fn capture_start_lines_name_replaced_files_whenever_skipped() {
    use crate::discovery::scan::{REPLACED_PROVIDER_REASON, Skipped};
    let skip = |subject: &str, reason: &str| Skipped {
        subject: subject.into(),
        reason: reason.into(),
    };
    let replaced = skip("/opt/r.so (deleted)", REPLACED_PROVIDER_REASON);
    let other = skip("capture discovery", "some other reason");
    let scope = ScopeArg::Pid(42);
    let empty = capture_start_hint_lines(
        Some(no_modules_hint(&scope)),
        false,
        std::slice::from_ref(&replaced),
    );
    assert_eq!(empty.len(), 2, "{empty:?}");
    assert!(
        empty[0].contains("no PKCS#11 modules discovered in pid 42"),
        "the empty capture keeps its pointer first: {empty:?}"
    );
    assert!(
        empty[1].contains("/opt/r.so (deleted)"),
        "the empty capture names the file: {empty:?}"
    );
    let attached = capture_start_hint_lines(None, false, std::slice::from_ref(&replaced));
    assert_eq!(attached.len(), 1, "{attached:?}");
    assert!(
        attached[0].contains("/opt/r.so (deleted)"),
        "an attached capture still names the replaced file: {attached:?}"
    );
    assert!(
        !attached[0].contains("no PKCS#11 modules"),
        "an attached capture never prints the no-modules pointer: {attached:?}"
    );
    assert!(
        capture_start_hint_lines(None, false, &[other]).is_empty(),
        "other skips stay silent when modules attached"
    );
    assert!(
        capture_start_hint_lines(
            Some(no_modules_hint(&scope)),
            true,
            std::slice::from_ref(&replaced)
        )
        .is_empty(),
        "a dead named pid stays silent on the empty path"
    );
    assert!(
        capture_start_hint_lines(None, true, &[replaced]).is_empty(),
        "a dead named pid stays silent on the attached path"
    );
}

/// `inspect` propagates a hard error for a pid that names nothing; it must reach
/// the operator as one line and exit 1, never as a panic or a backtrace dump.
#[test]
fn inspect_on_a_nonexistent_pid_is_one_line_and_not_a_panic() {
    // Above /proc/sys/kernel/pid_max on every supported kernel.
    let error = crate::inspect::run(
        crate::cli::InspectScope::Pid(0x7fff_fff0),
        &[],
        &[],
        &crate::discovery::hooks::HookRegistry::builtin(),
        false,
        None,
    )
    .expect_err("a pid that names nothing cannot be inspected");
    let rendered = format!("{error:#}");
    assert_eq!(rendered.lines().count(), 1, "{rendered}");
    assert!(rendered.contains("2147483632"), "{rendered}");
}

/// The finalization a stopped loop runs into: `-o` publication produces
/// valid JSON and replaces stale content atomically (adapted from the
/// previous shutdown-path test).
#[test]
fn shutdown_path_publishes_valid_json_over_a_stale_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut permissions = std::fs::metadata(dir.path()).unwrap().permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(dir.path(), permissions).unwrap();
    let path = dir.path().join("observed.json");
    std::fs::write(&path, b"stale trailing bytes that must disappear").unwrap();
    let j = serde_json::json!({"schema": "p11scope/observed-profile/v3", "evidence": {}});
    let mut out = AtomicFile::create(&path).unwrap();
    write_json_report(out.file(), &j).expect("shutdown finalization must write the report");
    out.commit().unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["schema"], "p11scope/observed-profile/v3");
}

/// A table that is not known is not a file without one: an empty run says that
/// it could not examine the file.
#[test]
fn an_unknown_table_is_no_verified_absence() {
    use crate::discovery::scan;
    for (reason, absent) in [
        (scan::no_table_found_reason("/opt/p.so", false), true),
        (scan::unfinished_tables_reason(), false),
        (scan::unread_tables_reason(), false),
        (scan::refused_tables_reason(), false),
    ] {
        let skip = scan::Skipped {
            subject: "/opt/p.so".into(),
            reason,
        };
        assert_eq!(
            empty_plan_skip_is_verified_absence(&skip),
            absent,
            "{skip:?}"
        );
    }
}

/// A stop without a time of its own is an old one: nothing may go on after it.
#[test]
fn a_stop_without_a_time_was_asked_long_ago() {
    let stop = mint_test_stop_token(true);
    assert_eq!(stop.asked_ago(), Duration::MAX);
}

/// While one program loads, a stop waits instead of breaking the kernel's
/// check off, and it is counted as soon as the hold ends, on errors too.
#[test]
fn a_held_stop_signal_is_counted_when_the_hold_ends() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let stop = install_stop_flag().unwrap();
    let load = |fails: bool| -> Result<()> {
        load_held(|| {
            // SAFETY: the signal goes to this thread, which holds it back.
            unsafe { libc::pthread_kill(libc::pthread_self(), libc::SIGTERM) };
            assert_eq!(stop.stop_requests(), u8::from(fails), "counted while held");
            anyhow::ensure!(!fails, "refused");
            Ok(())
        })
    };
    load(false).unwrap();
    assert_eq!(stop.stop_requests(), 1);
    std::thread::sleep(DUPLICATE_STOP_WINDOW * 2);
    load(true).unwrap_err();
    assert_eq!(stop.stop_requests(), 2, "the hold outlived an error");
}
