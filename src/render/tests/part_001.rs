
/// One evidence mutation for the table-driven gate pins below.
type EvidenceMutation = fn(&mut Evidence);

/// A report on a layout-unproven slot: the scan never proved the
/// table behind it, so mechanism arguments stay unread there.
fn internal_report(name: &str, calls: u64, internal_calls: u64) -> SlotReport {
    let mut out = report(name, calls, 0, false);
    out.internal_calls = internal_calls;
    out
}

#[test]
fn internal_calls_profile_json_labels_rows_and_never_enters_totals() {
    let reports = vec![internal_report("C_Sign", 3, 2)];
    let ev = evidence();
    let capture = capture_fixture();
    let state = state_fixture();
    let default = profile_json(
        &reports,
        VersionedEvidence::wrap(&ev),
        &state,
        &capture,
        false,
    );
    assert_eq!(default["functions"][0]["calls"], 3);
    assert!(default["functions"][0].get("internal_calls").is_none());
    assert!(default["layer_totals"].get("internal").is_none());
    assert_eq!(default["layer_totals"]["logical"]["calls"], 3);
    let armed = profile_json(
        &reports,
        VersionedEvidence::wrap(&ev),
        &state,
        &capture,
        true,
    );
    assert_eq!(armed["functions"][0]["calls"], 3);
    assert_eq!(armed["functions"][0]["internal_calls"], 2);
    assert_eq!(armed["layer_totals"]["logical"]["calls"], 3);
    assert_eq!(armed["layer_totals"]["internal"]["calls"], 2);
}

#[test]
fn internal_calls_metrics_json_matches_profile_split() {
    let reports = vec![internal_report("C_Sign", 3, 2)];
    let ev = evidence();
    let capture = capture_fixture();
    let default = json(&reports, &ev, &capture, false);
    assert_eq!(default["functions"][0]["calls"], 3);
    assert!(default["functions"][0].get("internal_calls").is_none());
    assert!(default["layer_totals"].get("internal").is_none());
    let armed = json(&reports, &ev, &capture, true);
    assert_eq!(armed["functions"][0]["calls"], 3);
    assert_eq!(armed["functions"][0]["internal_calls"], 2);
    assert_eq!(armed["layer_totals"]["internal"]["calls"], 2);
}

#[test]
fn internal_calls_text_names_exclusion_or_labels_column() {
    let reports = vec![internal_report("C_Sign", 3, 2)];
    let ev = evidence();
    let frame = |count_internal: bool| {
        live_scoped_with_internal(
            &reports,
            &ev,
            Duration::ZERO,
            "owned",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Concise,
            &crate::semantics::SessionStats::default(),
            &BTreeMap::new(),
            count_internal,
        )
    };
    let default = frame(false);
    assert!(
        default.contains("2 internal calls excluded from totals (see --count-internal-calls)"),
        "{default}"
    );
    assert!(!default.contains("INTERNAL"), "{default}");
    let armed = frame(true);
    assert!(
        armed.contains("2 internal calls counted separately (never in totals)"),
        "{armed}"
    );
    assert!(armed.contains("INTERNAL"), "{armed}");
}

fn unverified_report(name: &str, calls: u64) -> SlotReport {
    let mut out = report(name, calls, 0, false);
    out.semantic_authorized = false;
    out.argument_reads = crate::metrics::ArgumentReads::Never;
    out
}
fn report(name: &str, calls: u64, in_flight: u64, aliased: bool) -> SlotReport {
    SlotReport {
        file_offset: 0,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
        names: vec![name.into()],
        aliased,
        semantic_authorized: true,
        argument_reads: crate::metrics::ArgumentReads::Always,
        module: None,
        module_ambiguous: false,
        module_unresolved: false,
        mode: CounterMode::Latency,
        calls,
        errors: 0,
        in_flight,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; LATENCY_BUCKETS],
        rv_counts: Default::default(),
        internal_calls: 0,
    }
}
#[test]
fn counter_modes_render_their_timing_availability() {
    use p11scope_ebpf_common::bucket_of;
    let capture = CaptureMeta {
        policy: CapturePolicy::AggregateOnly,
        ..capture_fixture()
    };
    for (mode, latency) in [
        (CounterMode::Counts, serde_json::Value::Null),
        (
            CounterMode::Timestamps,
            serde_json::json!({
                "approximate": false, "p50": null, "p95": null, "p99": null,
                "total": 2_500, "max": 100,
            }),
        ),
        (
            CounterMode::Latency,
            serde_json::json!({
                "approximate": true, "p50": 64, "p95": 64, "p99": 64,
                "total": 2_500, "max": 100,
            }),
        ),
    ] {
        let mut row = report("C_Sign", 25, 2, false);
        row.mode = mode;
        row.errors = 3;
        row.total_ns = 2_500;
        row.max_ns = 100;
        row.buckets[bucket_of(100) as usize] = 25;
        row.rv_counts.insert(0, 22);
        row.rv_counts.insert(5, 3);
        let output = json(&[row], &evidence(), &capture, false);
        let functions = output["functions"].as_array().unwrap();
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0]["latency_ns"], latency, "{mode:?}");
        assert_eq!(functions[0]["calls"], 25);
        assert_eq!(functions[0]["errors"], 3);
        assert_eq!(functions[0]["in_flight"], 2);
        assert_eq!(
            functions[0]["rv_counts"],
            serde_json::json!({"0x0000000000000000": 22, "0x0000000000000005": 3})
        );
    }
}
#[test]
fn counter_timing_ignores_unavailable_fields_and_preserves_measured_zero() {
    use p11scope_ebpf_common::bucket_of;
    let capture = CaptureMeta {
        policy: CapturePolicy::AggregateOnly,
        ..capture_fixture()
    };
    let mut row = report("C_Sign", 25, 0, false);
    row.mode = CounterMode::Counts;
    row.total_ns = u64::MAX;
    row.max_ns = u64::MAX;
    row.buckets[bucket_of(100) as usize] = 25;
    assert!(
        json(&[row.clone()], &evidence(), &capture, false)["functions"][0]["latency_ns"]
            .is_null()
    );
    row.mode = CounterMode::Timestamps;
    row.total_ns = 0;
    row.max_ns = 0;
    assert_eq!(
        json(&[row.clone()], &evidence(), &capture, false)["functions"][0]["latency_ns"],
        serde_json::json!({
            "approximate": false, "p50": null, "p95": null, "p99": null,
            "total": 0, "max": 0,
        })
    );
    row.mode = CounterMode::Latency;
    row.buckets = [0; LATENCY_BUCKETS];
    row.buckets[0] = 25;
    assert_eq!(
        json(&[row], &evidence(), &capture, false)["functions"][0]["latency_ns"],
        serde_json::json!({
            "approximate": true, "p50": 0, "p95": 0, "p99": 0,
            "total": 0, "max": 0,
        })
    );
}
#[test]
fn human_counter_percentiles_follow_capability_with_poisoned_buckets() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    use p11scope_ebpf_common::bucket_of;
    for (mode, expected) in [
        (CounterMode::Counts, "-"),
        (CounterMode::Timestamps, "-"),
        (CounterMode::Latency, "64ns"),
    ] {
        let mut row = report("C_Sign", 25, 2, false);
        row.mode = mode;
        row.errors = 3;
        row.buckets[bucket_of(100) as usize] = 25;
        let output = live(
            &[row],
            &evidence(),
            Duration::from_secs(1),
            "/owned/provider.so",
            "metrics",
            CapturePolicy::AggregateOnly,
        );
        let fields: Vec<_> = output
            .lines()
            .find(|line| line.starts_with("C_Sign "))
            .unwrap()
            .split_whitespace()
            .collect();
        assert_eq!(
            fields,
            [
                "C_Sign", "unknown", "25", "3", expected, expected, expected, "2"
            ],
            "{mode:?}"
        );
    }
}
#[test]
fn protected_counter_snapshot_adapters_preserve_legacy_outputs() {
    for profile in [false, true] {
        let snapshot = crate::metrics::ConsumerFixture::ordinary_snapshot(profile);
        let mut ev = evidence();
        ev.facts.counts_only = !profile;
        ev.verdict();
        let before = serde_json::to_value(&ev).unwrap();
        ev.note_snapshot(&snapshot);
        assert_eq!(serde_json::to_value(&ev).unwrap(), before);
        let capture = capture_fixture();
        let document = if profile {
            profile_json(
                snapshot.reports(),
                VersionedEvidence::wrap(&ev),
                &state_fixture(),
                &capture,
                false,
            )
        } else {
            json(snapshot.reports(), &ev, &capture, false)
        };
        assert_eq!(with_counter_snapshot(document.clone(), &snapshot), document);
        assert_eq!(
            live_snapshot_scoped(
                &snapshot,
                &ev,
                Duration::ZERO,
                "owned",
                "profile",
                capture.policy,
                "pid",
                &BTreeMap::new(),
                None,
                &crate::semantics::SessionStats::default(),
                &BTreeMap::new(),
                false,
            ),
            live_scoped(
                snapshot.reports(),
                &ev,
                Duration::ZERO,
                "owned",
                "profile",
                capture.policy,
                "pid",
                &BTreeMap::new()
            ),
        );
        assert!(
            !versioned_evidence(&ev)
                .as_object()
                .unwrap()
                .contains_key("counter_collection")
        );
    }
}
#[test]
fn protected_counter_snapshot_metadata_uses_actual_modes_and_aggregate_totals() {
    let mut detail =
        crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
    let mut event = init_event(0, 0x0D, shape::NONE, 0, 0, 0);
    event.cgroup_id = 111;
    detail.observe(&event);
    detail.observe(&event);
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let mut fixture = crate::metrics::ConsumerFixture::new();
        let snapshot = fixture.fresh(mode, 1, 5, None).unwrap();
        let mut ev = evidence();
        ev.facts.counts_only = true;
        ev.verdict();
        let before = serde_json::to_value(&ev).unwrap();
        ev.note_snapshot(&snapshot);
        assert_eq!(serde_json::to_value(&ev).unwrap(), before);
        for profile in [false, true] {
            let capture = capture_fixture();
            let document = if profile {
                profile_json(
                    snapshot.reports(),
                    VersionedEvidence::wrap(&ev),
                    &detail,
                    &capture,
                    false,
                )
            } else {
                json(snapshot.reports(), &ev, &capture, false)
            };
            let document = with_counter_snapshot(document, &snapshot);
            assert_eq!(
                document["evidence"]["counter_collection"],
                snapshot.counter_collection().unwrap()
            );
            assert_eq!(
                document["evidence"]["counter_collection"]["mode"],
                mode.name()
            );
            assert_eq!(document["functions"][0]["calls"], 5);
            if profile {
                assert_eq!(
                    document["cgroups"][0]["calls"], 2,
                    "selected detail is nonempty"
                );
            }
            let timing = &document["functions"][0]["latency_ns"];
            if mode == CounterMode::Counts {
                assert!(timing.is_null());
            } else if mode == CounterMode::Timestamps {
                assert_eq!(timing["total"], 500);
                assert!(timing["p50"].is_null());
            } else {
                assert_eq!(timing["total"], 500);
                assert!(!timing["p50"].is_null());
            }
        }
    }
}
#[test]
fn protected_counter_failures_and_discontinuity_cannot_render_complete() {
    for fault in [
        crate::metrics::ConsumerFault::Saturated,
        crate::metrics::ConsumerFault::Contended,
    ] {
        let mut fixture = crate::metrics::ConsumerFixture::new();
        fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
        let stale = fixture
            .fresh(CounterMode::Counts, 1, 8, Some(fault))
            .unwrap();
        let mut ev = evidence();
        ev.facts.counts_only = true;
        ev.verdict();
        let attribution = ev.gap_classes.attribution.clone();
        let semantics = ev.gap_classes.semantics.clone();
        ev.note_snapshot(&stale);
        ev.note_snapshot(&stale);
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
        assert_eq!(
            ev.gap_classes
                .observation
                .causes
                .iter()
                .filter(|&&cause| cause == "counter_collection")
                .count(),
            1
        );
        assert_eq!(ev.gap_classes.attribution, attribution);
        assert_eq!(ev.gap_classes.semantics, semantics);
        let frame = live_snapshot_scoped(
            &stale,
            &ev,
            Duration::ZERO,
            "owned",
            "metrics",
            CapturePolicy::AggregateOnly,
            "pid",
            &BTreeMap::new(),
            None,
            &crate::semantics::SessionStats::default(),
            &BTreeMap::new(),
            false,
        );
        assert!(frame.contains("last read stale"), "{frame}");
        assert!(frame.contains("coverage: partial"), "{frame}");
        let document = with_counter_snapshot(
            json(stale.reports(), &ev, &capture_fixture(), false),
            &stale,
        );
        assert!(document["evidence"]["counter_collection"]["health"].is_null());
        assert_eq!(document["functions"][0]["calls"], 5);
    }
    let mut fixture = crate::metrics::ConsumerFixture::new();
    fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let changed = fixture.terminal(CounterMode::Counts, 2, 8, None).unwrap();
    let mut ev = evidence();
    ev.facts.counts_only = true;
    ev.settle_terminal();
    ev.note_snapshot(&changed);
    assert_eq!(ev.completeness, "PARTIAL");
    assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
    assert_eq!(changed.counter_collection().unwrap()["status"], "fresh");
    assert_eq!(changed.counter_collection().unwrap()["discontinuity"], true);
}
fn ok_surface() -> crate::plan::SurfaceSummary {
    crate::plan::SurfaceSummary {
        source: "legacy_function_list".into(),
        walk: "full".into(),
        acquisition: "ok".into(),
        functions: 68,
    }
}
pub(crate) fn evidence() -> Evidence {
    Evidence {
        table_entries: 68,
        slots: 68,
        active_slots: 68,
        attached_probes: 136,
        attach_failures: vec![],
        kept_hooks: vec![],
        aliased: vec![],
        skipped: vec![],
        discovery_retry_classes: BTreeMap::new(),
        pin_omission_notes: vec![],
        child_programs_not_included: None,
        calls_behind_doubts: None,
        calls_before_hooks: None,
        semantic_unverified_slots: 0,
        in_flight_at_end: 0,
        surfaces: vec![ok_surface()],
        vendor_interfaces: 0,
        interface_list: "absent".into(),
        event_loss: 0,
        coverage_retired_slots: 0,
        start_insert_failures: 0,
        unmatched_returns: 0,
        rv_update_failures: 0,
        cgroup_scope_failures: 0,
        abi_refusals: 0,
        nest_suppressed: 0,
        nest_untracked: 0,
        semantic_capture_failures: 0,
        unregistered_mechanisms: 0,
        unpublished_mechanisms: 0,
        template_tail_failures: 0,
        process_tracking_fallbacks: 0,
        process_tracking_failures: 0,
        process_tracking_evictions: 0,
        state_reconciliations: 0,
        session_cancel_ambiguities: 0,
        session_cancel_unknown_flags: 0,
        operation_state_imports: 0,
        auth_state_ambiguities: 0,
        async_target_failures: 0,
        async_orphans: 0,
        async_duplicates: 0,
        async_evictions: 0,
        fork_state_ambiguities: 0,
        semantic_key_budget: crate::semantics::MAX_STATE_KEYS,
        semantic_state_drops: 0,
        mechanism_id_overflow: 0,
        unregistered_standard_layout_mechanisms: 0,
        standard_layout_slots: 0,
        standard_layout_evidence: Vec::new(),
        semantic_history_drops: 0,
        pending_at_end: 0,
        malformed_records: 0,
        orphan_ops: 0,
        unmatched_closes: 0,
        shape_decode_failures: 0,
        shape_decode_total_failures: 0,
        templates_truncated: false,
        attach_gap_ms: None,
        pause: "none",
        pause_attempts: 0,
        pause_confirmed: 0,
        pause_partial: 0,
        pause_unavailable: 0,
        pause_engine_incomplete_retirements: 0,
        pause_refused: None,
        snapshot_failure: None,
        child_still_running: None,
        run_tree_handed_back: None,
        ring_accounting: RingAccountingEvidence::unknown(),
        discovery_ring_loss: 0,
        discovery_state_failures: 0,
        discovery_read_failures: 0,
        discovery_truncated: 0,
        task_uprobe_link_losses: 0,
        kernel_control: Default::default(),
        loader_discovery: LoaderDiscovery::default(),
        interface_selection: InterfaceSelection::default(),
        attach_mechanisms: vec![],
        attach_backend: Default::default(),
        object_capture: ObjectCaptureEvidence::for_build(false),
        exit_rescans: Default::default(),
        unseen: Default::default(),
        watched_late: Vec::new(),
        counted_until_ns: None,
        sealed_ns: None,
        read_late: 0,
        member_stop_attached: 0,
        member_stop_unattached: 0,
        multi_rebuild_gaps: 0,
        learned_staged_files: 0,
        learned_event_loss: 0,
        learned_cap_skipped: 0,
        learned_proof_gaps: 0,
        gap_exe_hints: None,
        target_exec_hints: None,
        unprotected_live_windows: 0,
        module_unresolved_slots: 0,
        module_unresolved_counted_slots: None,
        provider_changed: false,
        discovery: DiscoveryEvidence {
            modules: vec![discovered_fixture()],
            ..DiscoveryEvidence::default()
        },
        scheduling: SchedulingEvidence::default(),
        stop_quiescence: Default::default(),
        drain_proven: false,
        verdict_detail: VerdictWord::forced(VERDICT_CONCRETE_GAP),
        gap_classes: GapClasses::default(),
        stdout_data_sink: false,
        trace_truncated: false,
        uretprobe_override: None,
        handoff_child_pid: None,
        pid_namespace: crate::pidns::PidNamespaceEvidence::of(
            &crate::pidns::PidNumbering::agreeing(),
        ),
        container_only_view: false,
        p11scope_env: vec![],
        completeness: Default::default(),
        facts: Default::default(),
    }
}
fn selection_tuple(rv: u64, result: bool, authority: SelectionAuthority) -> SelectionTuple {
    let request = SelectionRequest {
        name: p11scope_manifest::manifest::SelectionNameClass::ExactStandard,
        version: p11scope_manifest::manifest::SelectionVersionClass::V3_0,
        flags: 0,
    };
    SelectionTuple {
        module: 0,
        request,
        rv,
        result: result.then_some(request),
        table_match: false,
        inventory_matches: vec![],
        authority,
        count: 1,
    }
}
fn exit_rescan_evidence(processes: u32, dropped: u64) -> ExitRescanEvidence {
    let list: Vec<ExitRescanEntry> = (0..processes)
        .map(|index| ExitRescanEntry {
            pid: 4000 + index,
            start_time: Some(77),
            executable: (index == 1).then(|| "/usr/lib/firefox/firefox-bin".to_string()),
            executable_unknown: (index != 1).then_some(EXIT_RESCAN_EXECUTABLE_NOT_RETAINED),
            calls: Some(u64::from(index) * 2),
            unscanned_mapping: index == 2,
        })
        .collect();
    ExitRescanEvidence {
        processes: u64::from(processes) + dropped,
        calls: (dropped == 0).then(|| list.iter().filter_map(|entry| entry.calls).sum()),
        list,
        list_dropped: dropped,
    }
}
fn with_exit_rescans(rescans: ExitRescanEvidence) -> Evidence {
    let mut ev = evidence();
    ev.skipped = vec![capture_skipped_out(&Skipped {
        subject: "/proc/4000/mem".into(),
        reason: "memory re-scan failed while it exited; 0 captured calls".into(),
    })];
    ev.exit_rescans = rescans;
    ev.verdict();
    ev
}

/// The exit-rescan disclosure: the finite skip row, the four keys
/// only when owed, pid-ordered entries with a typed unknown
/// executable, and never a comm or command line anywhere.
#[test]
fn exit_rescan_keys_are_exact_and_publish_no_comm() {
    assert_eq!(
        with_exit_rescans(ExitRescanEvidence::default()).skipped,
        vec![SkippedOut {
            name: DISCOVERY_SUBJECT.into(),
            reason: EXIT_RESCAN_PUBLIC_REASON.into(),
        }]
    );
    // Near misses never take the public reason.
    for (subject, reason) in [
        (
            "/proc/x/mem",
            "memory re-scan failed while it exited; 1 captured calls",
        ),
        ("/proc//mem", "memory re-scan failed while it exited"),
        ("/proc/1/maps", "memory re-scan failed while it exited"),
    ] {
        assert_eq!(
            capture_skipped_out(&Skipped {
                subject: subject.into(),
                reason: reason.into(),
            })
            .reason,
            DISCOVERY_UNAVAILABLE,
            "{subject} {reason}"
        );
    }
    // The unproven record takes its own named reason, never the
    // proven-exit one.
    assert_eq!(
        capture_skipped_out(&Skipped {
            subject: "/proc/1/mem".into(),
            reason: "memory re-scan failed and the process was not proven exited".into(),
        })
        .reason,
        EXIT_RESCAN_UNPROVEN_PUBLIC_REASON,
    );
    let quiet = evidence();
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&quiet),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    for key in [
        "exit_rescan_processes",
        "exit_rescan_calls",
        "exit_rescan_list",
        "exit_rescan_list_dropped",
    ] {
        assert!(profile["evidence"].get(key).is_none(), "{key}");
    }
    let ev = with_exit_rescans(exit_rescan_evidence(3, 0));
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    let metrics = json(&reports_fixture(), &ev, &capture_fixture(), false);
    for document in [&profile, &metrics] {
        let evidence = &document["evidence"];
        assert_eq!(evidence["exit_rescan_processes"], 3);
        assert_eq!(evidence["exit_rescan_calls"], 6);
        assert_eq!(evidence["exit_rescan_list_dropped"], 0);
        assert_eq!(
            evidence["exit_rescan_list"],
            serde_json::json!([
                {"pid": 4000, "start_time": 77, "executable": null,
                 "executable_unknown": "not_retained", "calls": 0,
                 "unscanned_mapping": false},
                {"pid": 4001, "start_time": 77,
                 "executable": "/usr/lib/firefox/firefox-bin", "calls": 2,
                 "unscanned_mapping": false},
                {"pid": 4002, "start_time": 77, "executable": null,
                 "executable_unknown": "not_retained", "calls": 4,
                 "unscanned_mapping": true},
            ])
        );
        let text = document.to_string();
        for forbidden in ["\"comm\"", "cmdline", "\"argv\"", "environ"] {
            assert!(!text.contains(forbidden), "{forbidden} in {text}");
        }
        // The pid appears only inside the bounded list.
        let mut without_list = evidence.clone();
        without_list
            .as_object_mut()
            .unwrap()
            .remove("exit_rescan_list");
        assert!(!without_list.to_string().contains("4001"), "{without_list}");
    }
    let unknown = with_exit_rescans(exit_rescan_evidence(16, 2));
    let metrics = json(&reports_fixture(), &unknown, &capture_fixture(), false);
    assert_eq!(
        metrics["evidence"]["exit_rescan_calls"],
        serde_json::Value::Null
    );
    assert_eq!(metrics["evidence"]["exit_rescan_list_dropped"], 2);
    assert_eq!(metrics["evidence"]["exit_rescan_processes"], 18);
}

/// Default text: the totals and up to three `pid N (basename)`
/// fragments then `+N more`; `-v` shows every listed entry, and the
/// dropped remainder.
#[test]
fn exit_rescan_coverage_line_names_processes_with_a_cap() {
    let ev = with_exit_rescans(exit_rescan_evidence(5, 0));
    assert_eq!(ev.completeness, "PARTIAL");
    let concise = coverage_line(&ev, false);
    assert!(
        concise.contains("5 processes exited during their memory re-scan (20 captured calls)"),
        "{concise}"
    );
    assert!(
        concise.contains("pid 4000 (Unknown executable): 0 captured calls"),
        "{concise}"
    );
    assert!(
        concise.contains("pid 4001 (firefox-bin): 2 captured calls"),
        "{concise}"
    );
    assert!(
        concise.contains("pid 4002 (Unknown executable): 4 captured calls; a provider mapping was not scanned"),
        "{concise}"
    );
    assert!(!concise.contains("pid 4003"), "{concise}");
    assert!(concise.contains("+2 more"), "{concise}");
    assert!(!concise.contains("discovery step"), "{concise}");
    let verbose = coverage_line(&ev, true);
    assert!(
        verbose.contains("pid 4003 (Unknown executable): 6 captured calls"),
        "{verbose}"
    );
    assert!(
        verbose.contains("pid 4004 (Unknown executable): 8 captured calls"),
        "{verbose}"
    );
    assert!(!verbose.contains("more"), "{verbose}");
    let one = with_exit_rescans(exit_rescan_evidence(1, 0));
    let line = coverage_line(&one, false);
    assert!(
        line.contains("1 process exited during its memory re-scan (0 captured calls)"),
        "{line}"
    );
    assert!(!line.contains("more"), "{line}");
    let dropped = with_exit_rescans(exit_rescan_evidence(16, 4));
    let verbose = coverage_line(&dropped, true);
    assert!(verbose.contains("(captured calls unknown)"), "{verbose}");
    assert!(verbose.contains("+4 more"), "{verbose}");
    assert!(coverage_line(&dropped, false).contains("+17 more"));
}

/// A held process never proven exited by capture end renders as its
/// own named fragment, not as a generic unavailable discovery step.
#[test]
fn exit_rescan_unproven_row_renders_named() {
    let mut ev = evidence();
    ev.skipped = vec![capture_skipped_out(&Skipped {
        subject: "/proc/4100/mem".into(),
        reason: crate::discovery::exit_rescan::EXIT_RESCAN_UNPROVEN_REASON.into(),
    })];
    ev.verdict();
    let line = coverage_line(&ev, false);
    assert!(line.contains("exit not proven at capture end: 1"), "{line}");
    assert!(!line.contains("discovery step"), "{line}");
    assert!(!line.contains("4100"), "{line}");
}
#[test]
fn profile_v3_selection_contract_is_exact() {
    let ev = evidence();
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(profile["schema"], "p11scope/observed-profile/v3");
    assert_eq!(
        profile["evidence"]["interface_selection"],
        serde_json::json!({
            "providers": [],
            "standard_exports": [],
            "inventory_surfaces": [],
            "tuples": [],
            "selection_truncated": false,
        })
    );
    assert_eq!(
        profile["evidence"]["attach_mechanisms"],
        serde_json::json!([])
    );
    assert_eq!(
        profile["evidence"]["attach_backend"],
        serde_json::json!({"selection": "auto", "fallback": null, "scope_filter": null})
    );
    assert_eq!(profile["evidence"]["pid_descendant_gaps"], 0);
    assert_eq!(profile["evidence"]["multi_rebuild_gaps"], 0);
    // Disarmed: the split key is absent, never null.
    assert!(profile["evidence"].get("gap_exe_hints").is_none());
    let metrics = json(&reports_fixture(), &ev, &capture_fixture(), false);
    assert_eq!(metrics["schema"], "p11scope/observed-profile/v3-metrics");
    assert_eq!(
        metrics["evidence"]["attach_backend"],
        profile["evidence"]["attach_backend"]
    );
    // v0.7.2 metrics disclosure (controller ruling, option B):
    // only selection state stays profile-only; the gap and
    // learned counts ride the metrics evidence too.
    for field in ["interface_selection", "attach_mechanisms"] {
        assert!(metrics["evidence"].get(field).is_none(), "{field}");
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
        "learned_proof_gaps",
    ] {
        assert_eq!(metrics["evidence"][field], 0, "{field}");
    }
}
#[test]
fn profile_v3_gap_exe_hints_split_is_exact_when_armed() {
    let mut ev = evidence();
    ev.gap_exe_hints = Some(GapExeHints {
        links_provider: 2,
        links_pkcs11_loader: 1,
        no_static_link_within_scope: 4,
        unknown: 3,
    });
    let profile = profile_json(
        &reports_fixture(),
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(
        profile["evidence"]["gap_exe_hints"],
        serde_json::json!({
            "label": "STATIC HINT",
            "scope": STATIC_HINT_SCOPE_D_TRANSITIVE,
            "links_provider": 2,
            "links_pkcs11_loader": 1,
            "no_static_link_within_scope": 4,
            "unknown": 3,
        })
    );
    // 7.10b: the metrics lane hoists the armed split with the
    // same closed shape the profile lane publishes.
    let metrics = json(&reports_fixture(), &ev, &capture_fixture(), false);
    assert_eq!(
        metrics["evidence"]["gap_exe_hints"],
        profile["evidence"]["gap_exe_hints"]
    );
}
