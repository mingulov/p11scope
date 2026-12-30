
#[test]
fn evidence_for_appends_table_gap_backstop_row() {
    let (_dir, engine) = crate::discovery::engine::tests::table_gap_backstop_engine(
        true,
        false,
        true,
        false,
        vec![],
    );
    let state = semantics::State::new(engine.plan());
    let ev = evidence_for(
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
        process::TrackingEvidence::default(),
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
    assert_eq!(
        ev.skipped,
        vec![render::SkippedOut {
            name: "discovery subject".into(),
            reason: "function table unavailable in file-backed data".into(),
        }],
        "the silent empty decode renders its named gap"
    );
}

#[test]
fn evidence_for_metrics_excludes_hidden_selection_at_the_call_boundary() {
    let (clean, truncated) = crate::discovery::engine::tests::selection_output_engines();
    let clean_state = semantics::State::new(clean.plan());
    let truncated_state = semantics::State::new(truncated.plan());
    let build = |engine: &Engine, state: &semantics::State, include_selection| {
        evidence_for(
            engine,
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
            process::TrackingEvidence::default(),
            0,
            state,
            false,
            include_selection,
            Default::default(),
            0,
            None,
            None,
            render::SchedulingEvidence::default(),
            None,
            None,
            0, None,
)
    };

    let clean_metrics = build(&clean, &clean_state, false);
    let truncated_metrics = build(&truncated, &truncated_state, false);
    assert_eq!(truncated_metrics.completeness, clean_metrics.completeness);
    assert_eq!(
        truncated_metrics.interface_selection,
        render::InterfaceSelection::default()
    );
    let capture = render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "test",
        policy: CapturePolicy::AggregateOnly,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let document = render::json(&[], &truncated_metrics, &capture, false);
    // v0.7.2 metrics disclosure (controller ruling, option B):
    // only selection state stays profile-only; the gap and
    // learned counts ride the metrics evidence too.
    for field in ["interface_selection", "attach_mechanisms"] {
        assert!(document["evidence"].get(field).is_none(), "{field}");
    }
    for field in [
        "pid_descendant_gaps",
        "pid_descendant_gaps_admitted",
        "member_stop_attached",
        "member_stop_unattached",
        "multi_rebuild_gaps",
        "learned_staged_files",
        "learned_event_loss",
        "learned_cap_skipped",
    ] {
        assert_eq!(document["evidence"][field], 0, "{field}");
    }

    let profile = build(&truncated, &truncated_state, true);
    assert!(profile.interface_selection.selection_truncated);
    assert_eq!(profile.completeness, "PARTIAL");

    assert_eq!(
        clean.interface_selection(&Default::default()).providers[0].coverage,
        "absent_covered"
    );
    let gap_profile = build(&clean, &clean_state, true);
    assert_eq!(
        gap_profile.interface_selection.providers[0].coverage,
        "absent_covered"
    );
    assert_eq!(gap_profile.pid_descendant_gaps(), 0);
    assert_eq!(gap_profile.multi_rebuild_gaps, 0);
}

/// v0.7.2 metrics disclosure: `evidence_for` files one typed
/// metrics short-lived scope row for a metrics-lane capture
/// that lost short-lived processes — and only then. Profile
/// captures learn (with their own rows), owned runs learn from
/// their own tree, and a metrics capture that scanned every
/// short-lived mapper attached its providers through the scan,
/// so none of those owe the row. The gap count gates the
/// metrics verdict in every lane, owned runs included.
#[test]
fn evidence_for_files_metrics_short_lived_scope_row() {
    let (gapped, owned, quiet) = crate::discovery::engine::tests::metrics_scope_gap_engines();
    let build = |engine: &Engine, include_selection| {
        let state = semantics::State::new(engine.plan());
        evidence_for(
            engine,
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
            process::TrackingEvidence::default(),
            0,
            &state,
            false,
            include_selection,
            Default::default(),
            0,
            None,
            None,
            render::SchedulingEvidence::default(),
            None,
            None,
            0, None,
)
    };
    let subject = render::METRICS_SHORT_LIVED_SUBJECT;
    let reason = render::METRICS_SHORT_LIVED_REASON;
    fn rows<'a>(ev: &'a render::Evidence, subject: &str) -> Vec<&'a render::SkippedOut> {
        ev.skipped
            .iter()
            .filter(|skip| skip.name == subject)
            .collect()
    }

    let metrics = build(&gapped, false);
    assert_eq!(metrics.pid_descendant_gaps(), 3);
    assert_eq!(metrics.read_late, 1);
    let found = rows(&metrics, subject);
    assert_eq!(found.len(), 1, "{:?}", metrics.skipped);
    assert_eq!(found[0].reason, reason);
    assert_eq!(metrics.completeness, "PARTIAL");
    for cause in ["skipped", "pid_descendant_gaps"] {
        assert!(
            metrics.gap_classes.observation.causes.contains(&cause),
            "{:?}",
            metrics.gap_classes.observation.causes
        );
    }
    let capture = render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "test",
        policy: CapturePolicy::AggregateOnly,
        scope: "system",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let document = render::json(&[], &metrics, &capture, false);
    assert_eq!(document["evidence"]["pid_descendant_gaps"], 3);
    assert_eq!(document["evidence"]["pid_descendant_gaps_admitted"], 1);
    assert_eq!(document["evidence"]["learned_staged_files"], 0);
    let json_rows = document["evidence"]["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|skip| skip["name"] == subject)
        .collect::<Vec<_>>();
    assert_eq!(json_rows.len(), 1);
    assert_eq!(json_rows[0]["reason"], reason);

    let owned_metrics = build(&owned, false);
    assert_eq!(owned_metrics.pid_descendant_gaps(), 3);
    assert!(
        rows(&owned_metrics, subject).is_empty(),
        "{:?}",
        owned_metrics.skipped
    );
    assert!(
        owned_metrics
            .gap_classes
            .observation
            .causes
            .contains(&"pid_descendant_gaps"),
        "{:?}",
        owned_metrics.gap_classes.observation.causes
    );
    assert_eq!(owned_metrics.completeness, "PARTIAL");

    let quiet_metrics = build(&quiet, false);
    assert_eq!(quiet_metrics.pid_descendant_gaps(), 0);
    assert!(
        rows(&quiet_metrics, subject).is_empty(),
        "{:?}",
        quiet_metrics.skipped
    );
    assert!(
        !quiet_metrics
            .gap_classes
            .observation
            .causes
            .contains(&"pid_descendant_gaps"),
        "{:?}",
        quiet_metrics.gap_classes.observation.causes
    );

    let profile = build(&gapped, true);
    assert_eq!(profile.pid_descendant_gaps(), 3);
    assert!(rows(&profile, subject).is_empty(), "{:?}", profile.skipped);

    // Twin: every gap admitted (and scanned) mid-run files no
    // scope row — no short-lived mapper went unobserved — while
    // the verdict still reads PARTIAL through the gap cause
    // (pre-admission life is unobserved).
    let all_admitted = crate::discovery::engine::tests::metrics_scope_all_admitted_engine();
    let admitted_metrics = build(&all_admitted, false);
    assert_eq!(admitted_metrics.pid_descendant_gaps(), 2);
    assert_eq!(admitted_metrics.read_late, 2);
    assert!(
        rows(&admitted_metrics, subject).is_empty(),
        "{:?}",
        admitted_metrics.skipped
    );
    assert_eq!(admitted_metrics.completeness, "PARTIAL");
    assert!(
        admitted_metrics
            .gap_classes
            .observation
            .causes
            .contains(&"pid_descendant_gaps"),
        "{:?}",
        admitted_metrics.gap_classes.observation.causes
    );
}

#[test]
fn evidence_for_projects_finite_pause_and_child_disposition_across_renderers() {
    use crate::discovery::pause::PauseCounters;

    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let mut facts = engine.capture_facts();
    facts.loader_discovery.hits = 17;
    for (pause, status, unprotected, retirements) in [
        (PauseCounters::default(), "none", 1, 0),
        (
            PauseCounters {
                attempts: 5,
                confirmed: 5,
                partial: 0,
                unavailable: 0,
            },
            "sigstop",
            0,
            0,
        ),
        (
            PauseCounters {
                attempts: 5,
                confirmed: 2,
                partial: 3,
                unavailable: 0,
            },
            "partial",
            1,
            1,
        ),
    ] {
        for child_still_running in [None, Some(false), Some(true)] {
            let evidence = evidence_for(
                &engine,
                facts.clone(),
                0,
                false,
                false,
                Default::default(),
                render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
                &[],
                &Default::default(),
                &[],
                metrics::KernelEvidence::default(),
                process::TrackingEvidence::default(),
                0,
                &state,
                false,
                true,
                pause,
                retirements,
                None,
                child_still_running,
                render::SchedulingEvidence::default(),
                None,
                None,
                0,
                None,
            );
            assert_eq!(evidence.pause, status);
            assert_eq!(evidence.unprotected_live_windows, unprotected);
            assert_eq!(evidence.child_still_running, child_still_running);
            let profile = render::versioned_evidence(&evidence);
            let metrics = render::json(
                &[],
                &evidence,
                &render::CaptureMeta {
                    started: "t0",
                    ended: "t1",
                    kernel: "test",
                    policy: CapturePolicy::AggregateOnly,
                    scope: "pid",
                    caller: None,
                    ring_bytes: p11scope_ebpf_common::RING_BYTES,
                    drain_interval_ms: 1000,
                },
                false,
            )["evidence"]
                .clone();
            let terminal: serde_json::Value = serde_json::from_str(
                trace::evidence_line(&evidence, CapturePolicy::Allowlisted)
                    .strip_prefix("EVIDENCE ")
                    .unwrap(),
            )
            .unwrap();
            for document in [&profile, &metrics, &terminal] {
                assert_eq!(document["pause"], status);
                assert_eq!(document["pause_attempts"], pause.attempts);
                assert_eq!(document["pause_confirmed"], pause.confirmed);
                assert_eq!(document["pause_partial"], pause.partial);
                assert_eq!(document["pause_engine_incomplete_retirements"], retirements);
                match child_still_running {
                    Some(running) => {
                        assert_eq!(document["child_still_running"], running);
                    }
                    None => assert!(document.get("child_still_running").is_none()),
                }
            }
        }
    }
}

#[test]
fn evidence_for_exonerates_benign_loader_hits_from_unprotected_windows() {
    use crate::discovery::pause::PauseCounters;

    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    for (hits, benign_hits, unprotected) in [(1, 1, 0), (2, 1, 1), (2, 0, 1)] {
        let mut facts = engine.capture_facts();
        facts.loader_discovery.hits = hits;
        facts.loader_discovery.benign_hits = benign_hits;
        let evidence = evidence_for(
            &engine,
            facts,
            0,
            false,
            false,
            Default::default(),
            render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
            &[],
            &Default::default(),
            &[],
            metrics::KernelEvidence::default(),
            process::TrackingEvidence::default(),
            0,
            &state,
            false,
            true,
            PauseCounters::default(),
            0,
            None,
            None,
            render::SchedulingEvidence::default(),
            None,
            None,
            0,
            None,
        );
        assert_eq!(
            evidence.unprotected_live_windows, unprotected,
            "hits={hits} benign={benign_hits}"
        );
    }
}

/// An accepted manifest that names a getter always names the attach
/// window, with no loader hit at all (twin: the same engine without
/// it names none).
#[test]
fn evidence_for_names_the_window_of_every_accepted_manifest_getter() {
    use crate::discovery::pause::PauseCounters;

    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let mut windows = Vec::new();
    for accepted in [false, true] {
        if accepted {
            crate::discovery::engine::tests::accept_a_manifest_getter(&mut engine);
        }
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
            process::TrackingEvidence::default(),
            0,
            &state,
            false,
            true,
            PauseCounters::default(),
            0,
            None,
            None,
            render::SchedulingEvidence::default(),
            None,
            None,
            0,
            None,
        );
        windows.push(evidence.unprotected_live_windows);
    }
    assert_eq!(windows, [0, 1]);
}

#[test]
fn evidence_for_keeps_distinct_discovery_losses_across_all_renderers() {
    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let mut facts = engine.capture_facts();
    facts.discovery_ring_loss = 1;
    facts.discovery_state_failures = 2;
    facts.discovery_read_failures = 3;
    facts.discovery_truncated = 4;
    facts.task_uprobe_link_losses = 5;
    let evidence = evidence_for(
        &engine,
        facts,
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &Default::default(),
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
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
    let capture = render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "test",
        policy: CapturePolicy::Allowlisted,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let profile = render::versioned_evidence(&evidence);
    let metrics = render::json(&[], &evidence, &capture, false)["evidence"].clone();
    let terminal: serde_json::Value = serde_json::from_str(
        trace::evidence_line(&evidence, CapturePolicy::Allowlisted)
            .strip_prefix("EVIDENCE ")
            .unwrap(),
    )
    .unwrap();
    for document in [&profile, &metrics, &terminal] {
        assert_eq!(document["discovery_ring_loss"], 1);
        assert_eq!(document["discovery_state_failures"], 2);
        assert_eq!(document["discovery_read_failures"], 3);
        assert_eq!(document["discovery_truncated"], 4);
        assert_eq!(document["task_uprobe_link_losses"], 5);
        assert_eq!(document["completeness"], "PARTIAL");
    }
}

/// RED twin: stashed ring readings reach the facts, and the facts'
/// readings reach every renderer's `ring_accounting` with produced,
/// consumed, dropped, still-queued and unexplained per ring.
#[test]
fn evidence_for_reports_each_rings_cross_check_across_all_renderers() {
    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    engine.note_ring_reading(
        crate::attach::ProducedSnapshot {
            discovery: 100,
            events: 200,
        },
        crate::ring_accounting::RingConsumed {
            discovery: Some(90),
            events: Some(180),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((9280, 0)),
            events: Some((500, 500)),
        },
    );
    let mut facts = engine.capture_facts();
    assert_eq!(
        facts.ring_readings().discovery.produced,
        100,
        "stashed discovery produced reaches the facts"
    );
    assert_eq!(
        facts.ring_readings().discovery.consumed,
        Some(90),
        "stashed discovery consumed reaches the facts"
    );
    assert_eq!(
        facts.ring_readings().discovery.queued,
        Some(10),
        "stashed discovery positions divide into queued records"
    );
    assert_eq!(
        facts.ring_readings().events.queued,
        Some(0),
        "an empty events ring queues nothing"
    );
    // The kernel dropped totals ride the facts beside them.
    facts.ring_readings.discovery.dropped = 7;
    facts.ring_readings.events.dropped = 0;
    let state = semantics::State::new(engine.plan());
    let evidence = evidence_for(
        &engine,
        facts,
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &Default::default(),
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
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
    let capture = render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "test",
        policy: CapturePolicy::Allowlisted,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let profile = render::versioned_evidence(&evidence);
    let metrics = render::json(&[], &evidence, &capture, false)["evidence"].clone();
    let terminal: serde_json::Value = serde_json::from_str(
        trace::evidence_line(&evidence, CapturePolicy::Allowlisted)
            .strip_prefix("EVIDENCE ")
            .unwrap(),
    )
    .unwrap();
    for document in [&profile, &metrics, &terminal] {
        let discovery = &document["ring_accounting"]["discovery"];
        assert_eq!(discovery["produced"], 100);
        assert_eq!(discovery["consumed"], 90);
        assert_eq!(discovery["dropped"], 7);
        assert_eq!(discovery["still_queued"], 10);
        assert_eq!(discovery["unexplained"], 0);
        let events = &document["ring_accounting"]["events"];
        assert_eq!(events["produced"], 200);
        assert_eq!(events["consumed"], 180);
        assert_eq!(events["dropped"], 0);
        assert_eq!(events["still_queued"], 0);
        assert_eq!(events["unexplained"], 20);
        assert_eq!(document["completeness"], "PARTIAL");
    }
}

/// Builds evidence for the ring cross-check twins: the engine/report
/// seam under test is the ring note plus `capture_facts` plus
/// [`evidence_for`].
fn ring_twin_evidence_for(engine: &Engine, facts: render::CaptureFacts) -> render::Evidence {
    let state = semantics::State::new(engine.plan());
    evidence_for(
        engine,
        facts,
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &Default::default(),
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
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
        0, None,
)
}

/// A failed terminal produced read after an earlier balanced read
/// files the stale cross-check instead of certifying the old
/// balanced account as measured terminal evidence.
#[test]
fn failed_terminal_read_names_the_stale_ring_cross_check() {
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
        Err(anyhow::anyhow!("injected terminal produced-read failure")),
        &mut engine,
        crate::ring_accounting::RingConsumed {
            discovery: Some(110),
            events: Some(109),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((102080, 102080)),
            events: Some((600, 600)),
        },
    );
    assert_eq!(
        outcome,
        TerminalRingOutcome::StaleRead,
        "a failed terminal read is stale, never fresh"
    );
    let facts = engine.capture_facts();
    assert_eq!(
        facts.ring_readings().discovery.produced,
        100,
        "the failed read retains the prior produced total"
    );
    assert_eq!(
        facts.ring_readings().discovery.consumed,
        Some(100),
        "the failed read retains the prior consumed total"
    );
    let mut evidence = ring_twin_evidence_for(&engine, facts);
    let skipped_before = evidence.skipped.len();
    apply_terminal_ring_outcome(&mut evidence, outcome);
    assert_eq!(
        evidence.skipped.len(),
        skipped_before + 1,
        "the stale cross-check is filed, never silent"
    );
    evidence.verdict();
    assert_eq!(
        evidence.completeness, "PARTIAL",
        "a stale terminal cross-check never certifies COMPLETE"
    );
}

/// A regressing produced snapshot retains the entire prior triple:
/// rejected produced is never mixed with new consumed or positions.
/// The rejected reading hides one discovery loss (110 submitted,
/// 109 drained) behind the events regression (99 after 100), while
/// the prior triple already misses one events record; the seal
/// files the stale cross-check and keeps the prior missing record
/// instead of certifying zero unexplained.
#[test]
fn rejected_regression_retains_the_prior_triple_and_names_the_cross_check() {
    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    engine.note_ring_reading(
        crate::attach::ProducedSnapshot {
            discovery: 100,
            events: 200,
        },
        crate::ring_accounting::RingConsumed {
            discovery: Some(100),
            events: Some(199),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((92800, 92800)),
            events: Some((700, 700)),
        },
    );
    let outcome = terminal_ring_outcome_from(
        Ok(crate::attach::ProducedSnapshot {
            discovery: 110,
            events: 99,
        }),
        &mut engine,
        crate::ring_accounting::RingConsumed {
            discovery: Some(109),
            events: Some(200),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((102080, 102080)),
            events: Some((800, 800)),
        },
    );
    let facts = engine.capture_facts();
    assert_eq!(
        facts.ring_readings().discovery.produced,
        100,
        "a regressing snapshot retains the prior produced total"
    );
    assert_eq!(
        facts.ring_readings().discovery.consumed,
        Some(100),
        "rejected produced never mixes with new consumed"
    );
    assert_eq!(
        facts.ring_readings().events.consumed,
        Some(199),
        "the prior missing record survives the rejection"
    );
    assert_eq!(
        outcome,
        TerminalRingOutcome::StaleRegression,
        "a regressing terminal read is stale, never fresh"
    );
    let accounts = facts.ring_readings().accounts();
    assert_eq!(
        accounts.events.and_then(|account| account.unexplained),
        Some(1),
        "the prior missing record stays unexplained, never masked to zero"
    );
    let mut evidence = ring_twin_evidence_for(&engine, facts);
    let skipped_before = evidence.skipped.len();
    apply_terminal_ring_outcome(&mut evidence, outcome);
    assert_eq!(
        evidence.skipped.len(),
        skipped_before + 1,
        "the stale cross-check is filed, never silent"
    );
    evidence.verdict();
    assert_eq!(
        evidence.completeness, "PARTIAL",
        "a stale terminal cross-check never certifies COMPLETE"
    );
}

/// A child asked a getter that no hook watched: no command says that nothing is
/// missing, whatever else confirms the functions.
#[test]
fn a_getter_call_without_a_seen_answer_leaves_no_report_exact() {
    use crate::discovery::engine::tests::unseen_answers::{covered_library, row};
    let (engine, library, place) = covered_library();
    let state = semantics::State::new(engine.plan());
    for profile in [true, false] {
        for (calls, missing) in [(0, false), (1, true)] {
            let rows = [row("C_GetInterface", Some(library), place, calls)];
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
                &rows,
                metrics::KernelEvidence::default(),
                process::TrackingEvidence::default(),
                0,
                &state,
                false,
                profile,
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
            let cause = if profile { "interface_selection" } else { "skipped" };
            let causes = &evidence.gap_classes.observation.causes;
            assert_eq!(causes.contains(&cause), missing, "{profile} {calls}: {causes:?}");
            let is_named = |it: &render::SkippedOut| it.reason == render::LIST_NOT_SEEN_REASON;
            let named = evidence.skipped.iter().filter(|it| is_named(it)).count();
            assert_eq!(named, usize::from(missing && !profile), "metrics names it here");
            if missing {
                assert_eq!(evidence.completeness, "PARTIAL");
            }
        }
    }
}

/// Hundreds of equal lines named the opened file as `/proc/self/fd/N`.
#[test]
fn a_library_that_cannot_be_linked_is_told_once_with_its_path() {
    let refused = |slot| (slot, format!("p11_return: {}", scopekit_uprobe_multi::UnsafeToClose));
    let failures = [refused(0), refused(1), (2, "EPERM".into()), refused(0)];
    let lines = attach_failure_lines(&failures, |_| Some("/image/a\u{1b}.so"));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0], "attach failed (slot 2): EPERM");
    let start = r"attach failed (2 functions of /image/a\u{1b}.so): the file is on an overlay";
    assert!(lines[1].starts_with(start), "{lines:?}");
}
