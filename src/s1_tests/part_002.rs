
#[test]
fn d2_same_file_double_load_with_scan_evidence_forces_unknown_with_named_gap() {
    // F7b path (2): an OWNED `dlmopen` double-load — the fixture
    // driver loads one provider object in two new namespaces with
    // overlapping lifetime — detected from the child's REAL scan
    // mapping evidence (real maps → real `candidate_groups` → the
    // real `duplicate_exec_coverage` verdict), failing the merged
    // edge closed: unknown semantics + the named gap, never a silent
    // join. A later single-load note unlatches and later calls
    // attribute; the one gap stands as the window's history.
    use sha2::Digest as _;
    let dir = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/s1-dlmopen-double-load.c");
    let provider = dir.path().join("s1-dlmopen-provider.so");
    let driver = dir.path().join("s1-dlmopen-driver");
    for (output, extra) in [
        (
            &provider,
            &["-shared", "-fPIC", "-DS1_DLMOPEN_PROVIDER"][..],
        ),
        (&driver, &[][..]),
    ] {
        assert!(
            std::process::Command::new("gcc")
                .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
                .args(extra)
                .arg(&source)
                .arg("-o")
                .arg(output)
                .arg("-ldl")
                .status()
                .expect("compile the owned double-load fixture")
                .success()
        );
    }
    let mut spawned = std::process::Command::new(&driver)
        .arg(&provider)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .die_with_parent()
        .spawn()
        .expect("start the owned double-loader");
    // Bounded READY read: the loader acks or the test fails loud.
    let stdout = spawned.stdout.take().unwrap();
    let (ack_tx, ack_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead as _;
        let mut lines = std::io::BufReader::new(stdout).lines();
        let _ = ack_tx.send(lines.next().map(|line| line.unwrap_or_default()));
    });
    let child = DoubleLoadChild { child: spawned };
    let ack = ack_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the double-loader acks within 10s")
        .expect("the double-loader's stdout stays open through READY");
    let ack: Vec<&str> = ack.split_whitespace().collect();
    assert_eq!(ack.len(), 4, "READY shape");
    assert_eq!(ack[0], "READY");
    assert_eq!(
        ack[1].parse::<u32>().unwrap(),
        child.child.id(),
        "the ack names the owned child"
    );
    assert_ne!(ack[2], "0x0", "the first namespace handle is loaded");
    assert_ne!(ack[3], "0x0", "the second namespace handle is loaded");
    assert_ne!(ack[2], ack[3], "two namespaces, two handles");
    // Scan evidence: the child's REAL maps through the REAL grouping
    // and the REAL detector.
    let maps_text = std::fs::read(format!("/proc/{}/maps", child.child.id()))
        .expect("read the owned child's maps while both loads live");
    let maps = scopekit_procfs::maps::parse_maps(&maps_text).unwrap();
    let groups = crate::discovery::scan::candidate_groups(&maps);
    let provider_name = b"s1-dlmopen-provider.so";
    let provider_key = maps
        .iter()
        .find(|entry| {
            entry
                .raw_path
                .as_ref()
                .is_some_and(|path| path.ends_with(provider_name))
        })
        .map(scopekit_procfs::maps::ObjectKey::of)
        .expect("the provider maps in the owned child");
    let provider_group = groups.get(&provider_key).unwrap();
    let exec_starts: Vec<u64> = provider_group
        .iter()
        .filter(|entry| entry.permissions[2] == b'x')
        .map(|entry| entry.start)
        .collect();
    assert!(
        exec_starts.len() >= 2,
        "two executable mappings of one file: {exec_starts:x?}"
    );
    let detected = crate::discovery::scan::duplicate_exec_coverage(provider_group);
    assert!(detected, "scan evidence shows the double-load");
    // Control: the driver's own executable loads once — no duplicate.
    let driver_bytes = driver.as_os_str().as_encoded_bytes();
    let driver_key = maps
        .iter()
        .find(|entry| entry.raw_path.as_deref() == Some(driver_bytes))
        .map(scopekit_procfs::maps::ObjectKey::of)
        .expect("the driver maps in the owned child");
    assert!(
        !crate::discovery::scan::duplicate_exec_coverage(groups.get(&driver_key).unwrap()),
        "a single load shows no duplicate"
    );
    // The registry fact keys the REAL file: the maps identity the
    // scan saw, the SHA-256 of the provider bytes, its real path —
    // and the detector's own verdict staged as the note's evidence.
    let provider_bytes = std::fs::read(&provider).unwrap();
    let mut digest = sha2::Sha256::new();
    digest.update(&provider_bytes);
    let sha256: String = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let key = ModuleKey::physical(
        provider_key.device.major,
        provider_key.device.minor,
        provider_key.inode,
        Some(sha256),
        provider.to_str().unwrap(),
    );
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "s1-double-load",
        callers: 1,
        modules: 0,
        edges_per_caller: 0,
        endpoints_per_module: 1,
        first_pid: 9960,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let caller = caller_of(&harness, 9960);
    let now = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_mapping(
        caller,
        child.child.id(),
        ModuleInfo {
            path: provider.to_str().unwrap().into(),
            key: key.clone(),
            double_loaded: detected,
            build_id: None,
            identity_source: Some("workload".into()),
            admission: crate::discovery::caller_registry::AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        now,
    );
    harness.commit();
    // Overlapping numeric handle 7 on both instances, different
    // mechanisms and categories — the shape that joined silently
    // before detection.
    harness.observe_semantic(caller, &key, init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &key, op("C_Sign", 7, 110));
    harness.observe_semantic(caller, &key, init("C_EncryptInit", 7, AES_GCM, 120));
    harness.observe_semantic(caller, &key, op("C_Encrypt", 7, 130));
    let document = render(&mut harness);
    // The merge stands (one key, one module, one edge) but fails
    // closed: no claims, the double-load label, exactly the named gap.
    assert_eq!(document["modules"].as_array().unwrap().len(), 1);
    let edges = document["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["semantics"], "unknown (same-file double-load)");
    assert!(edges[0]["mechanisms"].is_null());
    assert!(edges[0]["operations"].is_null());
    let gaps = document["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0]["subject"], "same-file double-load detected");
    assert_eq!(gaps[0]["caller"], "c0");
    assert_eq!(gaps[0]["module"], "m0");
    assert_eq!(gaps[0]["pid"], child.child.id());
    assert_eq!(document["budgets"]["semantic_state"]["occupied"], 1);
    assert_eq!(document["budgets"]["semantic_state"]["unknown_edges"], 1);
    let presentation = presentation_for(&harness, &document);
    assert_four_way_semantic_agreement(&document, &presentation);
    // Resolution: a later single-load note unlatches and later calls
    // attribute; the one gap stands as the window's history.
    let now = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_mapping(
        caller,
        child.child.id(),
        ModuleInfo {
            path: provider.to_str().unwrap().into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("workload".into()),
            admission: crate::discovery::caller_registry::AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        now,
    );
    harness.observe_semantic(caller, &key, init("C_SignInit", 7, RSA_PSS, 200));
    harness.observe_semantic(caller, &key, op("C_Sign", 7, 210));
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    assert_eq!(edge["semantics"], "observed");
    assert_eq!(edge["operations"]["started"], 1);
    assert_eq!(edge["operations"]["completed"], 1);
    assert_eq!(document["gaps"].as_array().unwrap().len(), 1);
    assert_eq!(
        document["gaps"][0]["subject"],
        "same-file double-load detected"
    );
}

#[test]
fn double_load_after_existing_claims_forces_unknown_across_outputs() {
    // F7c: claims established BEFORE detection keep their counters,
    // but the label reads unknown from detection on — in JSON, the
    // pager snapshot, the dashboard, and the event stream (one
    // capture point, no divergent computation). Later calls void;
    // a later single-load note unlatches and claims read observed
    // again.
    let (mut harness, caller, key) = single_edge();
    harness.observe_semantic(caller, &key, init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &key, op("C_Sign", 7, 110));
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    assert_eq!(edge["semantics"], "observed");
    assert_eq!(edge["operations"]["started"], 1);
    assert_eq!(edge["operations"]["completed"], 1);
    // Detection lands with no further call: the very next render —
    // every output — already reads unknown, counters retained.
    let now = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_mapping(
        caller,
        9000,
        ModuleInfo {
            path: "/scale/m0.so".into(),
            key: key.clone(),
            double_loaded: true,
            build_id: None,
            identity_source: Some("workload".into()),
            admission: crate::discovery::caller_registry::AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        now,
    );
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    assert_eq!(edge["semantics"], "unknown (same-file double-load)");
    assert_eq!(
        edge["mechanisms"].as_array().unwrap().len(),
        1,
        "the mechanism row stands as history"
    );
    assert_eq!(edge["operations"]["calls"], 2);
    assert_eq!(edge["operations"]["started"], 1);
    assert_eq!(edge["operations"]["completed"], 1);
    assert_eq!(
        document["gaps"][0]["subject"],
        "same-file double-load detected"
    );
    let presentation = presentation_for(&harness, &document);
    assert_four_way_semantic_agreement(&document, &presentation);
    // Subsequent calls void at the gate: the label stands unknown
    // and the retained counters do not move.
    harness.observe_semantic(caller, &key, init("C_EncryptInit", 7, AES_GCM, 120));
    harness.observe_semantic(caller, &key, op("C_Encrypt", 7, 130));
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    assert_eq!(edge["semantics"], "unknown (same-file double-load)");
    assert_eq!(edge["mechanisms"].as_array().unwrap().len(), 1);
    assert_eq!(edge["operations"]["calls"], 2);
    assert_eq!(edge["operations"]["started"], 1);
    assert_eq!(edge["operations"]["completed"], 1);
    let presentation = presentation_for(&harness, &document);
    assert_four_way_semantic_agreement(&document, &presentation);
    // Resolution: a later single-load note unlatches; later calls
    // attribute and the claims read observed again.
    let now = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_mapping(
        caller,
        9000,
        ModuleInfo {
            path: "/scale/m0.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("workload".into()),
            admission: crate::discovery::caller_registry::AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        now,
    );
    harness.observe_semantic(caller, &key, init("C_SignInit", 7, RSA_PSS, 200));
    harness.observe_semantic(caller, &key, op("C_Sign", 7, 210));
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    assert_eq!(edge["semantics"], "observed");
    assert_eq!(edge["operations"]["started"], 2);
    assert_eq!(edge["operations"]["completed"], 2);
    let presentation = presentation_for(&harness, &document);
    assert_four_way_semantic_agreement(&document, &presentation);
}

#[test]
fn d2_successive_lifetimes_never_merge() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "s1-lifetimes",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 9500,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let first = caller_of(&harness, 9500);
    harness.observe_semantic(first, &scale_key(0), init("C_SignInit", 7, RSA_PSS, 100));
    harness.commit();
    // The pid dies: the first incarnation retires, its live operation
    // ends unknown (never completed), its claims are retained.
    harness.source().kill(9500);
    harness.advance(10);
    let now = harness.now_ns();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &BTreeSet::new(),
        &mut |_| crate::discovery::caller_registry::ImageAuthority::ScanPinned,
        now,
    );
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.commit();
    // The pid is reused by a new generation: a new incarnation with
    // the same numeric handle space, never merged.
    harness.source().spawn(9500, 9999);
    harness.advance(10);
    let now = harness.now_ns();
    let mut observed = BTreeSet::new();
    observed.insert(9500);
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| crate::discovery::caller_registry::ImageAuthority::ScanPinned,
        now,
    );
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.commit();
    let second = caller_of(&harness, 9500);
    assert_ne!(first, second);
    // The new incarnation maps the module (its own edge) and starts
    // its own operation on the same numeric handle.
    let now = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_mapping(
        second,
        9500,
        crate::discovery::caller_registry::ModuleInfo {
            path: "/scale/m0.so".into(),
            key: scale_key(0),
            double_loaded: false,
            build_id: None,
            identity_source: Some("workload".into()),
            admission: crate::discovery::caller_registry::AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        now,
    );
    harness.commit();
    harness.observe_semantic(
        second,
        &scale_key(0),
        init("C_EncryptInit", 7, AES_GCM, 200),
    );
    let document = render(&mut harness);
    let old = edge_json(&document, &first.label(), "m0");
    let new = edge_json(&document, &second.label(), "m0");
    // Old edge: claims retained, live op ended unknown by retirement.
    assert_eq!(old["mechanisms"][0]["mechanism"], RSA_PSS);
    assert_eq!(old["operations"]["started"], 1);
    assert_eq!(old["operations"]["unknown"], 1);
    assert_eq!(old["operations"]["completed"], 0);
    assert_eq!(old["mapping"]["state"], "ended");
    // New edge: its own operation, none of the old claims.
    assert_eq!(new["mechanisms"][0]["mechanism"], AES_GCM);
    assert_eq!(new["mechanisms"].as_array().unwrap().len(), 1);
    assert_eq!(new["operations"]["started"], 1);
    assert_eq!(new["operations"]["unknown"], 0);
    assert_eq!(
        new["operations"]["active"],
        serde_json::json!([{"category": "encrypt", "state": "initialized", "count": 1}])
    );
}

#[test]
fn d2_cross_session_init_update_never_joins() {
    let (mut harness, caller, key) = single_edge();
    harness.observe_semantic(caller, &key, init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &key, op("C_SignUpdate", 8, 110));
    let document = render(&mut harness);
    let ops = &edge_json(&document, "c0", "m0")["operations"];
    assert_eq!(ops["started"], 1);
    assert_eq!(ops["orphans"], 1);
    assert_eq!(
        ops["active"],
        serde_json::json!([{"category": "sign", "state": "initialized", "count": 1}])
    );
}

#[test]
fn d2_midlife_attach_treats_preexisting_as_unknown_origin() {
    let (mut harness, caller, key) = single_edge();
    // No Init, no Open observed: an Update, a completion for nothing
    // pending, and a close the capture never saw opening.
    harness.observe_semantic(caller, &key, op("C_SignUpdate", 7, 100));
    let mut complete = call("C_AsyncComplete", 7, CkRv::OK.0, 110);
    complete.target_function = crate::kinds::function_id("C_Sign").unwrap();
    harness.observe_semantic(caller, &key, complete);
    harness.observe_semantic(caller, &key, call("C_CloseSession", 7, CkRv::OK.0, 120));
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    // Unknown-origin evidence, never invented operations.
    assert_eq!(edge["semantics"], "unknown (no operation evidence)");
    assert!(edge["mechanisms"].is_null());
    assert!(edge["operations"].is_null());
    // ... while the registry still counts the orphans internally:
    // re-run with an Init first and the orphans show in the open.
    let (mut harness, caller, key) = single_edge();
    harness.observe_semantic(caller, &key, init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &key, op("C_SignUpdate", 8, 110));
    let document = render(&mut harness);
    let ops = &edge_json(&document, "c0", "m0")["operations"];
    assert_eq!(ops["started"], 1);
    assert_eq!(ops["orphans"], 1);
}

#[test]
fn d2_capture_loss_invalidates_with_explicit_accounting() {
    let (mut harness, caller, key) = single_edge();
    harness.observe_semantic(caller, &key, init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &key, op("C_SignUpdate", 7, 110));
    harness.note_semantic_loss("ring-buffer overflow evicted 12 events");
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    let ops = &edge["operations"];
    assert_eq!(ops["unknown"], 1);
    assert_eq!(ops["completed"], 0);
    assert_eq!(ops["active"], serde_json::json!([]));
    // Historical claims stand.
    assert_eq!(edge["mechanisms"][0]["calls"], 2);
    // The loss itself is a named gap, never silent.
    let gaps = document["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0]["subject"], "semantic capture loss");
    assert_eq!(gaps[0]["reason"], "ring-buffer overflow evicted 12 events");
}

#[test]
fn d2_semantic_budget_refusal_is_named_and_counted() {
    let mut harness =
        Harness::new(RegistryLimits::new(64, 64, 64, 64, 1 << 20, 1).unwrap()).unwrap();
    let spec = ScaleSpec {
        name: "s1-semantic-budget",
        callers: 1,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 1,
        first_pid: 9600,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let caller = caller_of(&harness, 9600);
    harness.observe_semantic(caller, &scale_key(0), init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &scale_key(1), init("C_SignInit", 7, RSA_PSS, 110));
    let document = render(&mut harness);
    let budget = &document["budgets"]["semantic_state"];
    assert_eq!(budget["limit"], 1);
    assert_eq!(budget["occupied"], 1);
    assert_eq!(budget["refused"], 1);
    assert_eq!(edge_json(&document, "c0", "m0")["semantics"], "observed");
    // The refused edge stays withheld: refusal never invents state.
    assert_eq!(
        edge_json(&document, "c0", "m1")["semantics"],
        "unknown (semantic capture withheld)"
    );
    let gaps = document["gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .any(|gap| gap["subject"] == "semantic state capacity exhausted"
                && gap["budget"]["resource"] == "semantic_state"
                && gap["budget"]["limit"] == 1
                && gap["budget"]["requested"] == 2)
    );
}

// ---------------------------------------------------------------------------
// D3: Phase-4 workload replay with four-way agreement (JSON, snapshot,
// dashboard, stream) on identities, states, totals, gaps, AND the new
// semantic fields — through the SAME in-crate harness.
// ---------------------------------------------------------------------------

#[test]
fn d3_replay_scale_workload_with_four_way_semantic_agreement() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "s1-replay",
        callers: 4,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 2,
        first_pid: 9700,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let now = harness.now_ns();
    // Completed sign, in-flight encrypt, unauthorized feed, failed
    // Init, plus bare entries — every semantic shape in one replay.
    let c0 = caller_of(&harness, 9700);
    harness.observe_semantic(c0, &scale_key(0), init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(c0, &scale_key(0), op("C_Sign", 7, 110));
    let c1 = caller_of(&harness, 9701);
    harness.observe_semantic(c1, &scale_key(1), init("C_EncryptInit", 7, AES_GCM, 120));
    harness.observe_semantic(c1, &scale_key(1), op("C_EncryptUpdate", 7, 130));
    let c2 = caller_of(&harness, 9702);
    let mut unauthorized = init("C_SignInit", 7, RSA_PSS, 140);
    unauthorized.authorized = false;
    harness.observe_semantic(c2, &scale_key(0), unauthorized);
    let c3 = caller_of(&harness, 9703);
    let failed = SemanticCall {
        rv: CkRv::OPERATION_ACTIVE.0,
        ..init("C_SignInit", 7, RSA_PSS, 150)
    };
    harness.observe_semantic(c3, &scale_key(1), failed);
    harness
        .coordinator_mut()
        .registry_mut()
        .note_counted_use(None, c0, &scale_key(1), 5, now, now, 0);
    let document = render(&mut harness);
    assert_eq!(document["callers"].as_array().unwrap().len(), 4);
    assert_eq!(document["modules"].as_array().unwrap().len(), 2);
    assert_eq!(document["edges"].as_array().unwrap().len(), 8);
    assert_eq!(document["budgets"]["semantic_state"]["occupied"], 4);
    assert_eq!(document["budgets"]["semantic_state"]["status"], "observed");
    assert_eq!(document["budgets"]["semantic_state"]["unknown_edges"], 6);
    let presentation = presentation_for(&harness, &document);
    assert_four_way_semantic_agreement(&document, &presentation);
}

#[test]
fn d3_canonical_churn_storm_stays_withheld_and_agrees() {
    // Equal-coverage leg: the VERBATIM canonical Phase-4 churn-storm
    // spec (128 pids x 8 generations x 16 modules) replays through S1
    // with no semantic feed — nothing materializes, every column
    // reads withheld, and all four renderers agree.
    let mut harness = harness();
    let spec = crate::discovery::inventory_workload::ChurnSpec {
        pids: 128,
        generations: 8,
        modules: 16,
        first_pid: 80_000,
    };
    let (admitted, _events) = harness.run_churn(&spec);
    assert_eq!(admitted, 1024, "canonical storm admits every incarnation");
    let document = harness.render();
    assert_eq!(document["edges"].as_array().unwrap().len(), 1024);
    assert_eq!(document["budgets"]["semantic_state"]["occupied"], 0);
    assert_eq!(document["budgets"]["semantic_state"]["status"], "withheld");
    assert_eq!(document["budgets"]["semantic_state"]["refused"], 0);
    assert_eq!(document["budgets"]["semantic_state"]["unknown_edges"], 1024);
    for edge in document["edges"].as_array().unwrap() {
        assert_eq!(edge["semantics"], "unknown (semantic capture withheld)");
        assert!(edge["mechanisms"].is_null());
        assert!(edge["operations"].is_null());
    }
    let presentation = presentation_for(&harness, &document);
    assert_four_way_semantic_agreement(&document, &presentation);
}

/// The F6 divergent fixture: 7 edges with deliberately different
/// counts, categories, recencies, returns, and gaps, plus 3 gaps
/// with distinct subjects. Staged and fed; the caller renders.
/// Shared by the four-way proof and the 80x14 display leg so both
/// validate the SAME fixture.
fn divergent_harness() -> Harness {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "s1-divergent",
        callers: 1,
        modules: 7,
        edges_per_caller: 7,
        endpoints_per_module: 1,
        first_pid: 9800,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let caller = caller_of(&harness, 9800);
    let now = harness.now_ns();
    // m0: two mechanisms completed, one with a retry error.
    harness.observe_semantic(caller, &scale_key(0), init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &scale_key(0), op("C_Sign", 7, 110));
    harness.observe_semantic(
        caller,
        &scale_key(0),
        init("C_EncryptInit", 8, AES_GCM, 120),
    );
    let mut retry = op("C_EncryptUpdate", 8, 130);
    retry.rv = CkRv::BUFFER_TOO_SMALL.0;
    harness.observe_semantic(caller, &scale_key(0), retry);
    harness.observe_semantic(caller, &scale_key(0), op("C_EncryptUpdate", 8, 140));
    harness.observe_semantic(caller, &scale_key(0), op("C_EncryptFinal", 8, 150));
    harness
        .coordinator_mut()
        .registry_mut()
        .note_counted_use(None, caller, &scale_key(0), 3, now, now, 0);
    // m1: a live decrypt, ended unknown by the pass-wide loss below.
    harness.observe_semantic(caller, &scale_key(1), init("C_DecryptInit", 7, ECDSA, 200));
    harness.observe_semantic(caller, &scale_key(1), op("C_DecryptUpdate", 7, 210));
    // m2: a failed verify plus an unmatched close.
    harness.observe_semantic(caller, &scale_key(2), init("C_VerifyInit", 7, RSA_PSS, 300));
    harness.observe_semantic(
        caller,
        &scale_key(2),
        call("C_Verify", 7, CkRv::SIGNATURE_INVALID.0, 310),
    );
    harness.observe_semantic(
        caller,
        &scale_key(2),
        call("C_CloseSession", 7, CkRv::OK.0, 320),
    );
    // m3: an unauthoritative feed — materialized, unknown, no claims.
    let mut unauthorized = init("C_SignInit", 7, RSA_PSS, 400);
    unauthorized.authorized = false;
    harness.observe_semantic(caller, &scale_key(3), unauthorized);
    // m4: bare — never fed, withheld.
    // m5: an unknown-mechanism operation (F5): operations without rows.
    let mut unreadable = init("C_SignInit", 7, 0, 500);
    unreadable.capture = capture::MECHANISM_UNREADABLE | capture::OUTPUT_NON_NULL;
    harness.observe_semantic(caller, &scale_key(5), unreadable);
    harness.observe_semantic(caller, &scale_key(5), op("C_SignUpdate", 7, 510));
    harness.observe_semantic(caller, &scale_key(5), op("C_SignFinal", 7, 520));
    // m6: nine single-use mechanisms — past the dashboard's per-edge
    // cap, so the cap marker itself is pinned per edge.
    for index in 0..9 {
        let session = 20 + index as u64;
        let ts = 600 + index as u64 * 2;
        harness.observe_semantic(
            caller,
            &scale_key(6),
            init("C_SignInit", session, 0x2000 + index as u64, ts),
        );
        harness.observe_semantic(caller, &scale_key(6), op("C_Sign", session, ts + 1));
    }
    // The Detailed feed counts every edge it delivers semantics for
    // (Task 6 plan §3.5, C6): the claim-bearing edges are counted.
    for index in [0, 1, 2, 5, 6] {
        harness.coordinator_mut().registry_mut().note_coverage(
            caller,
            &scale_key(index),
            crate::discovery::caller_registry::CoverageNote::Counted { since_ns: now },
        );
    }
    // Three gaps with distinct subjects: capture loss, a semantic
    // call without mapping evidence, entries without mapping evidence.
    harness.note_semantic_loss("divergent replay loss");
    harness.observe_semantic(caller, &scale_key(99), init("C_SignInit", 7, RSA_PSS, 700));
    harness
        .coordinator_mut()
        .registry_mut()
        .note_counted_use(None, caller, &scale_key(99), 5, now, now, 0);
    harness
}

#[test]
fn d3_divergent_edges_compare_per_edge_across_all_outputs() {
    // F6 focused regression: several edges with deliberately different
    // counts, categories, recencies, returns, and gaps — each
    // dashboard edge's facts must match its own JSON edge.
    let mut harness = divergent_harness();
    let document = render(&mut harness);
    let edge = |module: &str| edge_json(&document, "c0", module);
    assert_eq!(edge("m0")["operations"]["started"], 2);
    assert_eq!(edge("m0")["operations"]["completed"], 2);
    assert_eq!(edge("m0")["mechanisms"].as_array().unwrap().len(), 2);
    assert_eq!(edge("m0")["entries"]["count"], 3);
    assert_eq!(edge("m1")["operations"]["unknown"], 1);
    assert_eq!(edge("m1")["operations"]["active"], serde_json::json!([]));
    assert_eq!(edge("m2")["operations"]["failed"], 1);
    assert_eq!(edge("m2")["operations"]["evidence"]["unmatched_closes"], 1);
    assert_eq!(edge("m3")["semantics"], "unknown (unauthoritative module)");
    assert!(edge("m3")["operations"].is_null());
    assert_eq!(
        edge("m4")["semantics"],
        "unknown (semantic capture withheld)"
    );
    assert!(edge("m5")["mechanisms"].is_null());
    assert_eq!(edge("m5")["operations"]["completed"], 1);
    assert_eq!(edge("m6")["mechanisms"].as_array().unwrap().len(), 9);
    assert_eq!(edge("m6")["operations"]["completed"], 9);
    assert_eq!(document["gaps"].as_array().unwrap().len(), 3);
    let presentation = presentation_for(&harness, &document);
    assert_four_way_semantic_agreement(&document, &presentation);
}
