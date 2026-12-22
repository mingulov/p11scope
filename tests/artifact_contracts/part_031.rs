
/// CI viability (8.1 review, Important 1): after Task 8 Step 2 the extended
/// checker contract that `scripts/verify-attach-e2e.sh` runs over *real*
/// artifacts must be satisfiable by the real renderer's output.
///
/// This proves it without privileges and without a container: the document
/// below is produced by the production renderer — `render::json` over a real
/// `render::Evidence` and real `metrics::SlotReport` rows — and is then handed
/// to the checker's own extended functions, imported from the script itself
/// rather than reimplemented here. Positive control first: the real output is
/// accepted, and only then is a mutation shown to be rejected, so an accepting
/// run cannot be a broken driver.
#[test]
fn the_real_renderer_output_satisfies_the_extended_checker_contract() {
    use p11scope::plan::{ModuleId, SurfaceSummary, TableSummary};
    use p11scope::render::{
        DiscoveredModule, DiscoveryEvidence, Evidence, InterfaceSelection, ObjectSummary,
    };

    let object = ObjectSummary {
        dev: (8, 1),
        ino: 4242,
        sha256: Some("11".repeat(32)),
        path: "/opt/p11.so".into(),
        build_id: Some("aabb".into()),
        identity_source: "mountinfo",
        note: None,
        sources: vec!["scan"],
    };
    let module = DiscoveredModule {
        id: ModuleId(0),
        admission_class: None,
        dev: object.dev,
        ino: object.ino,
        sha256: object.sha256.clone(),
        path: object.path.clone(),
        build_id: object.build_id.clone(),
        layer: None,
        objects: vec![object],
        sources: vec!["scan"],
        corroborated: false,
        corroboration: vec!["single_source"],
        tables: vec![TableSummary {
            version: (2, 40),
            entries: 68,
            source: "scan",
            file_offset: None,
            linkage: "heuristic",
            exports_agreeing: Some(0),
        }],
        watch: None,
        attached_at_ns: None,
        unobserved_windows: None,
        coverage_retired_folded: None,
        first_attached_at_ns: None,
        first_attach_points: None,
        first_loaded_by: None,
        interfaces: 0,
        skipped: vec![],
    };
    let mut evidence = Evidence {
        table_entries: 68,
        slots: 68,
        // U-14: this fixture models `verify-attach-e2e.sh`'s `observed-scan`
        // lane (`sources: ["scan"]` above, no manifest) — a scan-only exit
        // capture, where active_slots reads 0. The same script's manifest-
        // backed `observed` lane ends 68/68 instead: a manifest-attested
        // object stays pinned and active after its process view exits, so
        // 0 is not the reading for every real artifact, only this lane's.
        // Exercised below by `checker.exact_active_to_empty`.
        active_slots: 0,
        attached_probes: 136,
        attach_failures: vec![],
        aliased: vec![],
        skipped: vec![],
        discovery_retry_classes: BTreeMap::new(),
        pin_omission_notes: vec![],
        semantic_unverified_slots: 0,
        in_flight_at_end: 0,
        surfaces: vec![SurfaceSummary {
            source: "legacy_function_list".into(),
            walk: "full".into(),
            acquisition: "ok".into(),
            functions: 68,
        }],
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
        semantic_key_budget: 262_144,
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
        provider_changed: false,
        // A capture that lived through live loader discovery: exactly the
        // shape a real `verify-attach-e2e.sh` lane now produces.
        attach_gap_ms: Some(7),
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
        ring_accounting: p11scope::render::RingAccountingEvidence::unknown(),
        discovery_ring_loss: 0,
        discovery_state_failures: 0,
        discovery_read_failures: 0,
        discovery_truncated: 0,
        task_uprobe_link_losses: 0,
        kernel_control: Default::default(),
        loader_discovery: p11scope::render::LoaderDiscovery {
            strategies: p11scope::render::LoaderStrategies {
                debug_state_every_hit: 1,
                ..Default::default()
            },
            dlopen_timing: p11scope::render::LoaderTiming {
                unproven: 1,
                ..Default::default()
            },
            initial_set_timing: Default::default(),
            initial_set_capture: Default::default(),
            hits: 4,
            benign_hits: 0,
            state_read_failures: 0,
        },
        interface_selection: InterfaceSelection::default(),
        attach_mechanisms: vec!["per-offset"],
        attach_backend: Default::default(),
        object_capture: p11scope::render::ObjectCaptureEvidence::for_build(false),
        exit_rescans: Default::default(),
        pid_descendant_gaps: 0,
        pid_descendant_gaps_admitted: 0,
        member_stop_attached: 0,
        member_stop_unattached: 0,
        multi_rebuild_gaps: 0,
        learned_staged_files: 0,
        learned_event_loss: 0,
        learned_cap_skipped: 0,
        learned_proof_gaps: 0,
        gap_exe_hints: None,
        target_exec_hints: None,
        instance_reload_not_excluded: None,
        unprotected_live_windows: 1,
        module_unresolved_slots: 0,
        module_unresolved_counted_slots: None,
        discovery: DiscoveryEvidence {
            modules: vec![module],
            ..DiscoveryEvidence::default()
        },
        scheduling: p11scope::render::SchedulingEvidence {
            terminal_drain_bound: 65536,
            ..Default::default()
        },
        stop_quiescence: Default::default(),
        drain_proven: false,
        verdict_detail: p11scope::render::VERDICT_CONCRETE_GAP,
        gap_classes: p11scope::render::GapClasses::default(),
        stdout_data_sink: false,
        trace_truncated: false,
        uretprobe_override: None,
        handoff_child_pid: None,
        pid_namespace: p11scope::pidns::PidNamespaceEvidence::of(
            &p11scope::pidns::PidNumbering::agreeing(),
        ),
        container_only_view: false,
        p11scope_env: vec![],
        completeness: "UNKNOWN",
    };
    evidence.verdict();
    assert_eq!(evidence.completeness, "PARTIAL");

    let mut owned = p11scope::metrics::SlotReport {
        file_offset: 0,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
        names: vec!["C_Sign".into()],
        aliased: false,
        semantic_authorized: true,
        module: Some(ModuleId(0)),
        module_ambiguous: false,
        module_unresolved: false,
        mode: p11scope_ebpf_common::CounterMode::Latency,
        calls: 3,
        errors: 0,
        in_flight: 0,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; p11scope_ebpf_common::LATENCY_BUCKETS],
        rv_counts: Default::default(),
        internal_calls: 0,
    };
    let mut unresolved = owned.clone();
    unresolved.names = vec!["C_Encrypt".into()];
    unresolved.module = None;
    unresolved.module_unresolved = true;
    let mut ambiguous = owned.clone();
    ambiguous.names = vec!["C_Digest".into()];
    ambiguous.module = None;
    ambiguous.module_ambiguous = true;
    owned.calls = 1;

    let document = p11scope::render::json(
        &[owned, unresolved, ambiguous],
        &evidence,
        &p11scope::render::CaptureMeta {
            started: "1970-01-01T00:00:00Z",
            ended: "1970-01-01T00:00:01Z",
            kernel: "6.8.0",
            policy: p11scope::attach::CapturePolicy::AggregateOnly,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        },
        false,
    );

    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("checker-viability");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rendered.json");
    fs::write(&path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();

    // The driver imports the checker by path and runs exactly the extended
    // contract `exact_common`/`exact_capture_modules` now reach.
    let driver = r#"
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("checker", "scripts/check-capture-evidence.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
document = json.load(open(sys.argv[1]))
checker.exact_live_discovery_evidence(document["evidence"])
checker.exact_module_ownership(document)
checker.exact_active_to_empty(document)
checker.exact_capture_modules(document)
checker.exact_scheduling_evidence(document["evidence"])
print("accepted")
"#;
    let accepted = std::process::Command::new("python3")
        .args(["-c", driver])
        .arg(&path)
        .output()
        .expect("running python3");
    assert!(
        accepted.status.success(),
        "the real renderer output is not checker-viable:\n{}\n{}",
        String::from_utf8_lossy(&accepted.stdout),
        String::from_utf8_lossy(&accepted.stderr)
    );

    // Positive control passed; now the same driver must reject a mutation.
    let mut broken = document.clone();
    broken["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("loader_discovery");
    let broken_path = dir.join("mutated.json");
    fs::write(&broken_path, serde_json::to_vec_pretty(&broken).unwrap()).unwrap();
    let rejected = std::process::Command::new("python3")
        .args(["-c", driver])
        .arg(&broken_path)
        .output()
        .expect("running python3");
    assert!(
        !rejected.status.success(),
        "the checker accepted a document with no loader_discovery"
    );

    // Same for the scheduling evidence: a document whose loss splits are
    // missing is not checker-viable either.
    let mut unscheduled = document.clone();
    unscheduled["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("scheduling");
    let unscheduled_path = dir.join("unscheduled.json");
    fs::write(
        &unscheduled_path,
        serde_json::to_vec_pretty(&unscheduled).unwrap(),
    )
    .unwrap();
    let unscheduled_rejected = std::process::Command::new("python3")
        .args(["-c", driver])
        .arg(&unscheduled_path)
        .output()
        .expect("running python3");
    assert!(
        !unscheduled_rejected.status.success(),
        "the checker accepted a document with no scheduling evidence"
    );

    // The unowned row is accepted because it states its reason, not because the
    // checker stopped looking: the same row with no reason must be rejected.
    let mut reasonless = document.clone();
    reasonless["functions"][1]
        .as_object_mut()
        .unwrap()
        .insert("module_unresolved".into(), serde_json::Value::Bool(false));
    let reasonless_path = dir.join("reasonless.json");
    fs::write(
        &reasonless_path,
        serde_json::to_vec_pretty(&reasonless).unwrap(),
    )
    .unwrap();
    let rejected = std::process::Command::new("python3")
        .args(["-c", driver])
        .arg(&reasonless_path)
        .output()
        .expect("running python3");
    assert!(
        !rejected.status.success(),
        "the checker accepted an unattributed slot with no stated reason"
    );
}

/// The downsized producer renders `evidence.slot_sizing`, and the
/// capture checker admits it: a real rendered sizing object (wide: the
/// true host-scaled `size_detailed_slots` output; other builds: the same
/// shape the render twin pins) rides the checker's clean-metrics lane,
/// as does the 512 floor with its over-budget estimate, while a
/// malformed object and an untrimmed ceiling are refused.
#[test]
fn downsized_renderer_output_satisfies_the_slot_sizing_consumer() {
    #[cfg(feature = "wide-detailed-2112")]
    let sizing = p11scope::capacity::size_detailed_slots(256, 2 * 1024 * 1024 * 1024);
    #[cfg(not(feature = "wide-detailed-2112"))]
    let sizing = p11scope::capacity::SlotSizing {
        requested_slots: 2_112,
        effective_slots: 662,
        possible_cpus: 256,
        mem_total_bytes: 2 * 1024 * 1024 * 1024,
        budget_bytes: 64 * 1024 * 1024,
        stats_bytes: 67_072_000,
    };
    assert!(sizing.downsized());
    let rendered = serde_json::to_value(sizing).expect("sizing serializes");
    assert_eq!(rendered["requested_slots"], 2_112);
    assert_eq!(rendered["effective_slots"], 662);
    assert_eq!(rendered["possible_cpus"], 256);
    assert_eq!(rendered["budget_bytes"], 64 * 1024 * 1024);
    assert_eq!(rendered["stats_bytes"], 67_072_000);
    #[cfg(feature = "wide-detailed-2112")]
    let floor = p11scope::capacity::size_detailed_slots(4_096, 1024 * 1024 * 1024);
    #[cfg(not(feature = "wide-detailed-2112"))]
    let floor = p11scope::capacity::SlotSizing {
        requested_slots: 2_112,
        effective_slots: 512,
        possible_cpus: 4_096,
        mem_total_bytes: 1024 * 1024 * 1024,
        budget_bytes: 64 * 1024 * 1024,
        stats_bytes: 889_323_520,
    };
    assert!(floor.downsized());
    let rendered_floor = serde_json::to_value(floor).expect("floor sizing serializes");
    assert_eq!(rendered_floor["effective_slots"], 512);
    assert_eq!(rendered_floor["stats_bytes"], 889_323_520);

    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("checker-slot-sizing");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sizing.json");
    fs::write(&path, serde_json::to_vec(&rendered).unwrap()).unwrap();
    let floor_path = dir.join("floor.json");
    fs::write(&floor_path, serde_json::to_vec(&rendered_floor).unwrap()).unwrap();

    // The driver builds the checker's own clean-metrics fixture, injects
    // the Rust-rendered sizing object (or a mutation of it), and runs the
    // real consumer lane.
    let driver = r#"
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("checker", "scripts/check-capture-evidence.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
sizing = json.load(open(sys.argv[1]))
floor = json.load(open(sys.argv[2]))
mode = sys.argv[3]
evidence = checker.evidence_fixture(checker.LEGACY_SURFACES)
# Scan tables carry scan labels even alone: production labels every
# scanned table by path and version, never legacy.
evidence["surfaces"][0]["source"] = (
    f"{evidence['discovery'][0]['path']} table 2.40")
evidence.update(table_entries=68, slots=68, active_slots=68, attached_probes=136)
document = checker.document_fixture(
    evidence, schema=checker.METRICS_SCHEMA, mode="metrics", privacy="aggregate-only")
document["functions"] = checker.function_items(
    [(["C_GetFunctionList"], 1), (["C_Initialize"], 1)])
if mode == "sized":
    document["evidence"]["slot_sizing"] = sizing
elif mode == "floor":
    document["evidence"]["slot_sizing"] = floor
elif mode == "broken-keys":
    broken = dict(sizing)
    del broken["stats_bytes"]
    document["evidence"]["slot_sizing"] = broken
elif mode == "broken-fit":
    broken = dict(sizing)
    broken["effective_slots"] = broken["requested_slots"]
    document["evidence"]["slot_sizing"] = broken
elif mode != "absent":
    raise AssertionError(f"unknown driver mode: {mode}")
checker.validate_clean_metrics(document, {"C_Initialize": 1})
print("accepted")
"#;
    for mode in ["sized", "floor", "absent"] {
        let accepted = std::process::Command::new("python3")
            .args(["-c", driver])
            .arg(&path)
            .arg(&floor_path)
            .arg(mode)
            .output()
            .expect("running python3");
        assert!(
            accepted.status.success(),
            "the checker refused a real rendered {mode} document:\n{}\n{}",
            String::from_utf8_lossy(&accepted.stdout),
            String::from_utf8_lossy(&accepted.stderr)
        );
        assert!(
            String::from_utf8_lossy(&accepted.stdout).contains("accepted"),
            "the {mode} driver run printed no acceptance marker",
        );
    }
    for mode in ["broken-keys", "broken-fit"] {
        let refused = std::process::Command::new("python3")
            .args(["-c", driver])
            .arg(&path)
            .arg(&floor_path)
            .arg(mode)
            .output()
            .expect("running python3");
        assert!(
            !refused.status.success(),
            "the checker accepted a {mode} slot_sizing object",
        );
    }
}

/// The retry-breakdown producer renders `evidence.discovery_retry_classes`,
/// and the capture checker admits it: a real aggregated map — classified by
/// the production noise classifier, serialized in the production shape —
/// rides the checker's metrics and profile lanes through
/// `exact_evidence_keys`, while malformed objects (an unknown label, a zero
/// count, present-but-empty, null) are refused.
#[test]
fn rendered_retry_breakdown_satisfies_the_discovery_retry_consumer() {
    use p11scope::discovery::noise::DiscoveryNoiseAggregator;
    let mut noise = DiscoveryNoiseAggregator::default();
    noise.note_skip(
        "capture discovery",
        "memory scan refused: initial mapping validation unavailable: empty or truncated /proc maps snapshot",
    );
    noise.note_skip(
        "process view",
        "the process generation could not be retained: gone",
    );
    noise.note_skip(
        "process view",
        "the process generation could not be scanned: gone",
    );
    noise.note_skip(
        "live discovery generation",
        "candidate generation exited before mutation; canonical identity, plan, and links were unchanged",
    );
    noise.note_skip(
        "capture discovery",
        "open failed: No such file or directory (os error 2)",
    );
    noise.note_skip(
        "process view",
        "accepted process generation changed during attach preparation",
    );
    noise.note_skip(
        "capture discovery",
        "a discovery pass ended without a stated cause",
    );
    let rendered: BTreeMap<String, u64> = noise
        .counts_by_label()
        .into_iter()
        .map(|(label, count)| (label.to_string(), count))
        .collect();
    assert_eq!(rendered.get("maps-snapshot"), Some(&1));
    assert_eq!(rendered.get("process-view"), Some(&2));
    assert_eq!(rendered.get("process-ended"), Some(&1));
    assert_eq!(rendered.get("object-missing"), Some(&1));
    assert_eq!(rendered.get("stale-view"), Some(&1));
    assert_eq!(rendered.get("other"), Some(&1));
    assert_eq!(
        rendered.len(),
        6,
        "only nonzero classes appear: {rendered:?}"
    );
    let rendered = serde_json::to_value(&rendered).expect("breakdown serializes");

    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("checker-retry-breakdown");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("breakdown.json");
    fs::write(&path, serde_json::to_vec(&rendered).unwrap()).unwrap();

    // The driver builds the checker's own fixtures, injects the
    // Rust-rendered breakdown (or a mutation of it), and runs the real
    // consumer lane in both document lanes.
    let driver = r#"
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("checker", "scripts/check-capture-evidence.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
rendered = json.load(open(sys.argv[1]))
mode = sys.argv[2]
def metrics_document():
    evidence = checker.evidence_fixture(checker.LEGACY_SURFACES)
    evidence.update(table_entries=68, slots=68, active_slots=68, attached_probes=136)
    return checker.document_fixture(
        evidence, schema=checker.METRICS_SCHEMA, mode="metrics", privacy="aggregate-only")
def profile_document():
    evidence = checker.evidence_fixture(checker.LEGACY_SURFACES)
    evidence.update(table_entries=68, slots=68, active_slots=68, attached_probes=136)
    return checker.document_fixture(evidence)
breakdown = dict(rendered)
if mode == "broken-label":
    breakdown["bogus-label"] = 1
elif mode == "broken-zero":
    breakdown["other"] = 0
elif mode == "broken-empty":
    breakdown = {}
elif mode == "broken-null":
    breakdown = None
elif mode != "sized" and mode != "absent":
    raise AssertionError(f"unknown driver mode: {mode}")
for lane in ("metrics", "profile"):
    document = metrics_document() if lane == "metrics" else profile_document()
    if mode != "absent":
        document["evidence"]["discovery_retry_classes"] = breakdown
    if lane == "metrics":
        checker.exact_metrics_schema(document)
    else:
        checker.exact_profile_v3_selection(document)
print("accepted")
"#;
    for mode in ["sized", "absent"] {
        let accepted = Command::new("python3")
            .args(["-c", driver])
            .arg(&path)
            .arg(mode)
            .output()
            .expect("running python3");
        assert!(
            accepted.status.success(),
            "the checker refused a real rendered {mode} document:\n{}\n{}",
            String::from_utf8_lossy(&accepted.stdout),
            String::from_utf8_lossy(&accepted.stderr)
        );
        assert!(
            String::from_utf8_lossy(&accepted.stdout).contains("accepted"),
            "the {mode} driver run printed no acceptance marker",
        );
    }
    for mode in ["broken-label", "broken-zero", "broken-empty", "broken-null"] {
        let refused = Command::new("python3")
            .args(["-c", driver])
            .arg(&path)
            .arg(mode)
            .output()
            .expect("running python3");
        assert!(
            !refused.status.success(),
            "the checker accepted a {mode} discovery_retry_classes object",
        );
    }
}

/// The settled-omission producer renders `evidence.pin_omission_notes`,
/// and the capture checker admits it: a real Rust-rendered proof note
/// rides the checker's metrics and profile lanes through
/// `exact_evidence_keys`, while malformed notes (a wrong kind, a broken
/// window, a moved loss pair, present-but-empty, null) are refused.
#[test]
fn rendered_pin_omission_note_satisfies_the_notes_consumer() {
    use p11scope::render::{PIN_OMISSION_NOTE_KIND, PinOmissionNote};
    let note = PinOmissionNote {
        kind: PIN_OMISSION_NOTE_KIND,
        path: "/usr/lib64/pkcs11/libsofthsm2.so".into(),
        dev: (0, 37),
        ino: 150603,
        sha256: "611254bf118e3c4ef0f3ef3dd25667d984202ef10055b7d6d5da20d60898c5a5".into(),
        omitted_ns: 100,
        rejoined_ns: 150,
        settled_ns: 200,
        duration_ns: 50,
        module_entries_skipped_at_omission: 0,
        module_entries_skipped_at_settle: 0,
        module_history_skips_at_omission: 0,
        module_history_skips_at_settle: 0,
        module_refused_at_omission: false,
        module_refused_at_settle: false,
        module_lowered_at_omission: false,
        module_lowered_at_settle: false,
    };
    let rendered = serde_json::to_value(vec![note]).expect("notes serialize");

    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("checker-pin-omission");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("notes.json");
    fs::write(&path, serde_json::to_vec(&rendered).unwrap()).unwrap();

    // The driver builds the checker's own fixtures, injects the
    // Rust-rendered notes (or a mutation of them), and runs the real
    // consumer lane in both document lanes.
    let driver = r#"
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("checker", "scripts/check-capture-evidence.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
rendered = json.load(open(sys.argv[1]))
mode = sys.argv[2]
def metrics_document():
    evidence = checker.evidence_fixture(checker.LEGACY_SURFACES)
    evidence.update(table_entries=68, slots=68, active_slots=68, attached_probes=136)
    return checker.document_fixture(
        evidence, schema=checker.METRICS_SCHEMA, mode="metrics", privacy="aggregate-only")
def profile_document():
    evidence = checker.evidence_fixture(checker.LEGACY_SURFACES)
    evidence.update(table_entries=68, slots=68, active_slots=68, attached_probes=136)
    return checker.document_fixture(evidence)
notes = [dict(entry) for entry in rendered]
if mode == "broken-kind":
    notes[0]["kind"] = "settled"
elif mode == "broken-window":
    notes[0]["duration_ns"] = 99
elif mode == "broken-moved":
    notes[0]["module_entries_skipped_at_settle"] = 1
elif mode == "broken-empty":
    notes = []
elif mode == "broken-null":
    notes = None
elif mode != "sized" and mode != "absent":
    raise AssertionError(f"unknown driver mode: {mode}")
for lane in ("metrics", "profile"):
    document = metrics_document() if lane == "metrics" else profile_document()
    if mode != "absent":
        document["evidence"]["pin_omission_notes"] = notes
    if lane == "metrics":
        checker.exact_metrics_schema(document)
    else:
        checker.exact_profile_v3_selection(document)
print("accepted")
"#;
    for mode in ["sized", "absent"] {
        let accepted = Command::new("python3")
            .args(["-c", driver])
            .arg(&path)
            .arg(mode)
            .output()
            .expect("running python3");
        assert!(
            accepted.status.success(),
            "the checker refused a real rendered {mode} document:\n{}\n{}",
            String::from_utf8_lossy(&accepted.stdout),
            String::from_utf8_lossy(&accepted.stderr)
        );
        assert!(
            String::from_utf8_lossy(&accepted.stdout).contains("accepted"),
            "the {mode} driver run printed no acceptance marker",
        );
    }
    for mode in [
        "broken-kind",
        "broken-window",
        "broken-moved",
        "broken-empty",
        "broken-null",
    ] {
        let refused = Command::new("python3")
            .args(["-c", driver])
            .arg(&path)
            .arg(mode)
            .output()
            .expect("running python3");
        assert!(
            !refused.status.success(),
            "the checker accepted a {mode} pin_omission_notes object",
        );
    }
}

/// The six retry labels are one finite vocabulary shared by the Rust
/// classifier, the v3 schema enum and the checker: every
/// `DiscoveryNoiseClass` variant must equal both consumers exactly, so a
/// new label cannot land in one and miss the others. The match below is
/// exhaustive on purpose — adding a variant breaks it at compile time —
/// while the set comparison catches a missing or extra arm at run time.
#[test]
fn retry_labels_match_the_schema_enum_and_checker_exhaustively() {
    use p11scope::discovery::noise::DiscoveryNoiseClass;
    // Exhaustive: a new variant fails this match at compile time.
    fn expected_label(class: DiscoveryNoiseClass) -> &'static str {
        match class {
            DiscoveryNoiseClass::ProcessEnded => "process-ended",
            DiscoveryNoiseClass::MapsSnapshot => "maps-snapshot",
            DiscoveryNoiseClass::ObjectMissing => "object-missing",
            DiscoveryNoiseClass::ProcessView => "process-view",
            DiscoveryNoiseClass::StaleView => "stale-view",
            DiscoveryNoiseClass::Other => "other",
        }
    }
    let all = [
        DiscoveryNoiseClass::ProcessEnded,
        DiscoveryNoiseClass::MapsSnapshot,
        DiscoveryNoiseClass::ObjectMissing,
        DiscoveryNoiseClass::ProcessView,
        DiscoveryNoiseClass::StaleView,
        DiscoveryNoiseClass::Other,
    ];
    let rust_labels: BTreeSet<&str> = all
        .iter()
        .map(|class| {
            assert_eq!(
                class.label(),
                expected_label(*class),
                "the Rust label drifted from the pinned vocabulary"
            );
            class.label()
        })
        .collect();
    assert_eq!(
        rust_labels.len(),
        6,
        "the Rust vocabulary lost a label: {rust_labels:?}"
    );

    let schema: serde_json::Value =
        serde_json::from_str(&read("docs/schema/observed-profile-v3.schema.json"))
            .expect("the v3 schema parses");
    let schema_labels: BTreeSet<&str> =
        schema["properties"]["evidence"]["properties"]["discovery_retry_classes"]["propertyNames"]
            ["enum"]
            .as_array()
            .expect("the schema carries a retry-label enum")
            .iter()
            .map(|label| label.as_str().expect("every enum entry is a string"))
            .collect();
    assert_eq!(
        rust_labels, schema_labels,
        "Rust labels drifted from the v3 schema enum"
    );

    let driver = r#"
import importlib.util, json
spec = importlib.util.spec_from_file_location("checker", "scripts/check-capture-evidence.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
print(json.dumps(sorted(checker.DISCOVERY_RETRY_CLASSES)))
"#;
    let listed = Command::new("python3")
        .args(["-c", driver])
        .output()
        .expect("running python3");
    assert!(
        listed.status.success(),
        "the checker label listing failed:\n{}\n{}",
        String::from_utf8_lossy(&listed.stdout),
        String::from_utf8_lossy(&listed.stderr)
    );
    let checker_labels: BTreeSet<String> =
        serde_json::from_str(&String::from_utf8_lossy(&listed.stdout))
            .expect("the checker label listing parses");
    let checker_labels: BTreeSet<&str> = checker_labels.iter().map(String::as_str).collect();
    assert_eq!(
        rust_labels, checker_labels,
        "Rust labels drifted from the checker vocabulary"
    );
}

/// Task 8 Step 2, "Freeze the consumer map explicitly": metrics and function
/// attribution use capture aggregate owners; semantic attachment decisions use
/// active topology; final evidence/discovery and module labels use sanitized
/// capture facts; coordinator fields use only its own finite aggregate.
#[test]
fn the_capture_loop_consumer_map_is_frozen() {
    let sig = split_sources::item_sig("src/run.rs", "fn evidence_for");
    let evidence = split_sources::item_inner("src/run.rs", "fn evidence_for");

    // Final evidence and discovery: sanitized capture facts, never the live
    // plan's own counts. `active_slots` is the deliberate exception to
    // "history": it is a current-state count (U-14), but the one place
    // allowed to read it — `AttachPlan::active_slot_count`, via
    // `Engine::capture_facts` — is `capture_facts()` itself; `evidence_for`
    // below must still only ever consume the already-read
    // `facts.active_slots()` value, exactly like every other field here.
    check_consumer_map(sig, evidence).unwrap();
    // The loop and the function it seals through, read as one text.
    let profile_text = ["fn capture_profile", "fn run_terminal"]
        .map(|item| split_sources::item_inner("src/run.rs", item))
        .concat();
    let profile = profile_text.as_str();
    // The loop and the function it seals through, read as one text.
    let trace_text = ["fn capture_trace", "fn seal_trace_terminal"]
        .map(|item| split_sources::item_inner("src/run.rs", item))
        .concat();
    let trace = trace_text.as_str();
    check_evidence_callers(profile, trace).unwrap();
    // Module labels: capture-lifetime facts only. The old active-topology
    // label is gone, and every heading goes through the one policy.
    split_sources::assert_absent_in_run(
        "fn module_label(",
        "the active-topology heading must not survive",
    );
    // Three headings exist at all: the profile loop's live frame, its
    // terminal frame and the owned-handoff profile seal's frame. The trace
    // loop prints no heading, and its terminal evidence line is rendered
    // from the same `Evidence` the JSON uses.
    split_sources::assert_count_in_run(
        ".heading()",
        3,
        "every live and terminal heading must come from capture facts",
    );
    let handoff_seal = split_sources::item_inner("src/run.rs", "fn seal_owned_handoff_profile");
    check_handoff_seal(handoff_seal).unwrap();

    // Semantic attachment decisions still read the active topology.
    for (marker, expected) in [
        (
            "semantics::State::for_capture(engine.plan(), policy, domain.clone())",
            2,
        ),
        ("consumers.state.sync_plan(plan);", 1),
        ("trace::Tracer::new(engine.plan())", 1),
        ("tracer.sync_plan(plan);", 2),
    ] {
        split_sources::assert_count_in_run(
            marker,
            expected,
            "semantic attachment must keep active topology",
        );
    }
}

#[test]
fn live_discovery_evidence_validator_rejects_every_frozen_claim_mutation() {
    let stdout = run_ok(
        "python3",
        &["scripts/check-live-discovery-evidence.py", "--self-test"],
    );
    for marker in [
        "frozen manifest binding: OK",
        "exported/hidden provider byte identities differ: OK",
        "execution manifest mutations rejected: OK",
        "campaign row mutations rejected: OK",
        "preflight PASS-list mutations rejected: OK",
    ] {
        assert!(
            stdout.contains(marker),
            "evidence validator self-test misses {marker}"
        );
    }

    // The production lifecycle oracle is not the isolated A/B spike's.
    let validator = read("scripts/check-live-discovery-evidence.py");
    assert!(
        validator.contains("AB_FOUR_MAP_ORACLE = (\"COUNTERS\", \"DISCOVERY\", \"DISCOVERY_STATE\", \"PAUSE_PIDS\")"),
        "the A/B four-map oracle must stay named and rejected by the production validator"
    );
    for claim in [
        "the A/B spike's four-map oracle is not the production lifecycle oracle",
        "lifecycle did not cover the complete production map inventory",
    ] {
        assert!(
            validator.contains(claim),
            "missing lifecycle claim: {claim}"
        );
    }
}
