
const AES_GCM: u64 = 0x1087;
const RSA_PSS: u64 = 0x000d;
const ECDSA: u64 = 0x1041;
const VENDOR: u64 = 0x8000_1042;

/// The nine operation-evidence counters as (full JSON key, short
/// dashboard key) — the `evidence_items` legend, asserted whole on
/// the summary page (proof viewports) and the evidence page (every
/// viewport, including 80x14).
const EVIDENCE_SHORT_KEYS: [(&str, &str); 9] = [
    ("state_reconciliations", "reconc"),
    ("session_cancel_ambiguities", "cancel_amb"),
    ("session_cancel_unknown_flags", "cancel_flags"),
    ("operation_state_imports", "op_imports"),
    ("auth_state_ambiguities", "auth_amb"),
    ("semantic_capture_failures", "cap_fail"),
    ("async_duplicates", "async_dup"),
    ("async_evictions", "async_evict"),
    ("unmatched_closes", "unmatch_close"),
];

fn harness() -> Harness {
    Harness::new(RegistryLimits::default_limits()).unwrap()
}

/// One caller, one module, one edge, committed: the D1/D2 stage.
fn single_edge() -> (Harness, CallerId, ModuleKey) {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "s1-single",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 9000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let caller = caller_of(&harness, 9000);
    (harness, caller, scale_key(0))
}

fn scale_key(index: usize) -> ModuleKey {
    let path = format!("/scale/m{index}.so");
    ModuleKey::physical(
        8,
        1,
        100_000 + index as u64,
        Some(format!("sha{index:06}")),
        &path,
    )
}

fn caller_of(harness: &Harness, pid: u32) -> CallerId {
    harness
        .coordinator()
        .adapter()
        .live_id(pid)
        .expect("live caller")
}

fn call(function: &str, session: u64, rv: u64, ts_ns: u64) -> SemanticCall {
    SemanticCall {
        function: function.into(),
        rv,
        session,
        ts_ns,
        ..SemanticCall::default()
    }
}

fn init(function: &str, session: u64, mechanism: u64, ts_ns: u64) -> SemanticCall {
    SemanticCall {
        function: function.into(),
        session,
        mechanism,
        capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
        ts_ns,
        ..SemanticCall::default()
    }
}

fn op(function: &str, session: u64, ts_ns: u64) -> SemanticCall {
    SemanticCall {
        function: function.into(),
        session,
        capture: capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
        ts_ns,
        ..SemanticCall::default()
    }
}

fn edge_json<'a>(
    document: &'a serde_json::Value,
    caller: &str,
    module: &str,
) -> &'a serde_json::Value {
    document["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|edge| edge["caller"] == caller && edge["module"] == module)
        .unwrap_or_else(|| panic!("missing edge {caller}->{module}"))
}

fn render(harness: &mut Harness) -> serde_json::Value {
    harness.commit();
    harness.render()
}

// ---------------------------------------------------------------------------
// D1: reference-model sequences through the real reducer to JSON.
// ---------------------------------------------------------------------------

#[test]
fn d1_init_success_completes_with_exact_mechanism_row() {
    let (mut harness, caller, key) = single_edge();
    harness.observe_semantic(caller, &key, init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &key, op("C_Sign", 7, 110));
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    assert_eq!(edge["semantics"], "observed");
    let mechs = edge["mechanisms"].as_array().unwrap();
    assert_eq!(mechs.len(), 1);
    assert_eq!(mechs[0]["mechanism"], RSA_PSS);
    assert_eq!(mechs[0]["mechanism_hex"], "0xd");
    assert_eq!(mechs[0]["name"], "CKM_RSA_PKCS_PSS");
    assert_eq!(mechs[0]["operations"], serde_json::json!(["sign"]));
    assert_eq!(mechs[0]["calls"], 2);
    assert_eq!(mechs[0]["errors"], 0);
    assert_eq!(mechs[0]["last_seen_ns"], 110);
    assert_eq!(
        mechs[0]["evidence"]["functions"],
        serde_json::json!(["C_Sign", "C_SignInit"])
    );
    assert_eq!(
        mechs[0]["evidence"]["returns"],
        serde_json::json!([{"rv": 0, "rv_hex": "0x0", "name": "CKR_OK"}])
    );
    assert_eq!(mechs[0]["evidence"]["truncated"], false);
    let ops = &edge["operations"];
    assert_eq!(ops["calls"], 2);
    assert_eq!(ops["started"], 1);
    assert_eq!(ops["completed"], 1);
    assert_eq!(ops["cancelled"], 0);
    assert_eq!(ops["failed"], 0);
    assert_eq!(ops["unknown"], 0);
    assert_eq!(ops["orphans"], 0);
    assert_eq!(ops["active"], serde_json::json!([]));
    assert_eq!(document["budgets"]["semantic_state"]["occupied"], 1);
    assert_eq!(document["budgets"]["semantic_state"]["status"], "observed");
    assert_eq!(document["budgets"]["semantic_state"]["unknown_edges"], 0);
}

#[test]
fn d1_unreadable_mechanism_init_reports_operation_without_mechanism_row() {
    // F5 at JSON level: one operation, completed, with null
    // mechanisms — the unknown mechanism invents no row.
    let (mut harness, caller, key) = single_edge();
    let mut unreadable = init("C_SignInit", 7, 0, 100);
    unreadable.capture = capture::MECHANISM_UNREADABLE | capture::OUTPUT_NON_NULL;
    harness.observe_semantic(caller, &key, unreadable);
    harness.observe_semantic(caller, &key, op("C_Sign", 7, 110));
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    assert_eq!(edge["semantics"], "observed");
    assert!(edge["mechanisms"].is_null(), "no invented mechanism row");
    let ops = &edge["operations"];
    assert_eq!(ops["calls"], 2);
    assert_eq!(ops["started"], 1);
    assert_eq!(ops["completed"], 1);
    assert_eq!(ops["orphans"], 0);
}

#[test]
fn d1_failed_init_means_no_operation_and_no_evidence_label() {
    let (mut harness, caller, key) = single_edge();
    let failed = SemanticCall {
        rv: CkRv::OPERATION_ACTIVE.0,
        ..init("C_SignInit", 7, RSA_PSS, 100)
    };
    harness.observe_semantic(caller, &key, failed);
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    assert_eq!(edge["semantics"], "unknown (no operation evidence)");
    assert!(edge["mechanisms"].is_null());
    assert!(edge["operations"].is_null());
    // The feed exists (occupied) but established no claim (unknown).
    assert_eq!(document["budgets"]["semantic_state"]["occupied"], 1);
    assert_eq!(document["budgets"]["semantic_state"]["status"], "observed");
    assert_eq!(document["budgets"]["semantic_state"]["unknown_edges"], 1);
}

#[test]
fn d1_multipart_retry_is_n_calls_one_operation() {
    let (mut harness, caller, key) = single_edge();
    harness.observe_semantic(caller, &key, init("C_EncryptInit", 7, AES_GCM, 100));
    let mut retry = op("C_EncryptUpdate", 7, 110);
    retry.rv = CkRv::BUFFER_TOO_SMALL.0;
    harness.observe_semantic(caller, &key, retry);
    harness.observe_semantic(caller, &key, op("C_EncryptUpdate", 7, 120));
    harness.observe_semantic(caller, &key, op("C_EncryptFinal", 7, 130));
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    let ops = &edge["operations"];
    assert_eq!(ops["calls"], 4, "retry loop: N calls");
    assert_eq!(ops["started"], 1, "retry loop: one operation");
    assert_eq!(ops["completed"], 1);
    assert_eq!(edge["mechanisms"][0]["calls"], 4);
    assert_eq!(edge["mechanisms"][0]["errors"], 1);
    assert_eq!(edge["mechanisms"][0]["name"], "CKM_AES_GCM");
}

#[test]
fn d1_size_query_then_retry_completes() {
    let (mut harness, caller, key) = single_edge();
    harness.observe_semantic(caller, &key, init("C_SignInit", 7, RSA_PSS, 100));
    let mut query = op("C_Sign", 7, 110);
    query.rv = CkRv::BUFFER_TOO_SMALL.0;
    harness.observe_semantic(caller, &key, query);
    harness.observe_semantic(caller, &key, op("C_Sign", 7, 120));
    let document = render(&mut harness);
    let ops = &edge_json(&document, "c0", "m0")["operations"];
    assert_eq!(ops["calls"], 3);
    assert_eq!(ops["started"], 1);
    assert_eq!(ops["completed"], 1);
}

#[test]
fn d1_cancellation_paths_end_cancelled_never_completed() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "s1-cancel",
        callers: 1,
        modules: 4,
        edges_per_caller: 4,
        endpoints_per_module: 1,
        first_pid: 9100,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let caller = caller_of(&harness, 9100);
    // Explicit cancel.
    harness.observe_semantic(caller, &scale_key(0), init("C_SignInit", 7, RSA_PSS, 100));
    let mut cancel = call("C_SessionCancel", 7, CkRv::OK.0, 110);
    cancel.flags = 0x0000_0800; // CKF_SIGN
    harness.observe_semantic(caller, &scale_key(0), cancel);
    // Competing Init.
    harness.observe_semantic(caller, &scale_key(1), init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &scale_key(1), init("C_SignInit", 7, AES_GCM, 110));
    // Session close.
    harness.observe_semantic(caller, &scale_key(2), init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(
        caller,
        &scale_key(2),
        call("C_CloseSession", 7, CkRv::OK.0, 110),
    );
    // Finalize.
    harness.observe_semantic(caller, &scale_key(3), init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(
        caller,
        &scale_key(3),
        call("C_Finalize", SESSION_NONE, CkRv::OK.0, 110),
    );
    let document = render(&mut harness);
    for (module, started) in [("m0", 1), ("m1", 2), ("m2", 1), ("m3", 1)] {
        let ops = &edge_json(&document, "c0", module)["operations"];
        assert_eq!(ops["started"], started, "{module}");
        assert_eq!(ops["cancelled"], 1, "{module}");
        assert_eq!(ops["completed"], 0, "{module}: never completed");
    }
    for module in ["m0", "m2", "m3"] {
        let ops = &edge_json(&document, "c0", module)["operations"];
        assert_eq!(ops["active"], serde_json::json!([]), "{module}");
    }
    // The competing Init cancelled exactly the replaced operation —
    // and its replacement is still live.
    let ops = &edge_json(&document, "c0", "m1")["operations"];
    assert_eq!(ops["cancelled"], 1);
    assert_eq!(
        ops["active"],
        serde_json::json!([{"category": "sign", "state": "initialized", "count": 1}])
    );
}

#[test]
fn d1_message_based_flow_completes_in_its_category() {
    let (mut harness, caller, key) = single_edge();
    harness.observe_semantic(caller, &key, init("C_MessageSignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &key, op("C_SignMessage", 7, 110));
    harness.observe_semantic(caller, &key, op("C_MessageSignFinal", 7, 120));
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    let ops = &edge["operations"];
    assert_eq!(ops["calls"], 3);
    assert_eq!(ops["started"], 1);
    assert_eq!(ops["completed"], 1);
    assert_eq!(
        edge["mechanisms"][0]["operations"],
        serde_json::json!(["message_sign"])
    );
}

#[test]
fn d1_async_pending_flow_completes() {
    let (mut harness, caller, key) = single_edge();
    harness.observe_semantic(caller, &key, init("C_SignInit", 7, RSA_PSS, 100));
    let mut pending = op("C_Sign", 7, 110);
    pending.rv = CkRv::PENDING.0;
    harness.observe_semantic(caller, &key, pending);
    let mut complete = call("C_AsyncComplete", 7, CkRv::OK.0, 120);
    complete.target_function = crate::kinds::function_id("C_Sign").unwrap();
    harness.observe_semantic(caller, &key, complete);
    let document = render(&mut harness);
    let ops = &edge_json(&document, "c0", "m0")["operations"];
    assert_eq!(ops["calls"], 3);
    assert_eq!(ops["started"], 1);
    assert_eq!(ops["completed"], 1);
}

#[test]
fn d1_no_overclaim_keys_and_exact_shapes() {
    // One multi-mechanism edge: GCM encrypt, PSS sign, ECDSA sign,
    // plus a vendor id — then the output must carry no size, curve,
    // or parameter keys anywhere (B2).
    let (mut harness, caller, key) = single_edge();
    harness.observe_semantic(caller, &key, init("C_EncryptInit", 7, AES_GCM, 100));
    harness.observe_semantic(caller, &key, op("C_Encrypt", 7, 110));
    harness.observe_semantic(caller, &key, init("C_SignInit", 8, RSA_PSS, 120));
    harness.observe_semantic(caller, &key, op("C_Sign", 8, 130));
    harness.observe_semantic(caller, &key, init("C_SignInit", 9, ECDSA, 140));
    harness.observe_semantic(caller, &key, op("C_Sign", 9, 150));
    harness.observe_semantic(caller, &key, init("C_DecryptInit", 10, VENDOR, 160));
    harness.observe_semantic(caller, &key, op("C_Decrypt", 10, 170));
    let document = render(&mut harness);
    let edge = edge_json(&document, "c0", "m0");
    let names: Vec<&str> = edge["mechanisms"]
        .as_array()
        .unwrap()
        .iter()
        .map(|mech| mech["name"].as_str().unwrap_or("null"))
        .collect();
    assert_eq!(
        names,
        vec!["CKM_RSA_PKCS_PSS", "CKM_ECDSA", "CKM_AES_GCM", "null"]
    );
    // The vendor id survives verbatim, unnamed.
    let vendor = edge["mechanisms"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mech| mech["mechanism"] == VENDOR)
        .unwrap();
    assert_eq!(vendor["mechanism_hex"], "0x80001042");
    assert!(vendor["name"].is_null());
    // Exact key sets: nothing may creep in unreviewed.
    for mech in edge["mechanisms"].as_array().unwrap() {
        let keys: BTreeSet<&str> = mech
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "mechanism",
                "mechanism_hex",
                "name",
                "operations",
                "calls",
                "errors",
                "last_seen_ns",
                "evidence"
            ])
        );
        let evidence: BTreeSet<&str> = mech["evidence"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            evidence,
            BTreeSet::from(["functions", "returns", "truncated"])
        );
    }
    let ops_keys: BTreeSet<&str> = edge["operations"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        ops_keys,
        BTreeSet::from([
            "calls",
            "started",
            "completed",
            "cancelled",
            "failed",
            "unknown",
            "orphans",
            "dropped",
            "last_seen_ns",
            "active",
            "evidence"
        ])
    );
    // The over-claim pin: no size/curve/parameter key anywhere.
    let mut forbidden = Vec::new();
    collect_keys(&document, &mut forbidden);
    assert!(forbidden.is_empty(), "over-claim keys: {forbidden:?}");
}

/// Every object key in the document containing a forbidden
/// over-claim substring (case-insensitive).
fn collect_keys(value: &serde_json::Value, forbidden: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                let lower = key.to_lowercase();
                if lower.contains("size") || lower.contains("curve") || lower.contains("param") {
                    forbidden.push(key.clone());
                }
                collect_keys(child, forbidden);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_keys(item, forbidden);
            }
        }
        _ => {}
    }
}

#[test]
fn d1_right_now_trichotomy_stays_three_distinct_facts() {
    // Edge m0: risen entries, no operation. Edge m1: an initialized
    // operation, quiet entries. Edge m2: an API call in flight. Three
    // distinct states, never merged (B3).
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "s1-trichotomy",
        callers: 1,
        modules: 3,
        edges_per_caller: 3,
        endpoints_per_module: 1,
        first_pid: 9200,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let caller = caller_of(&harness, 9200);
    let now = harness.now_ns();
    harness
        .coordinator_mut()
        .registry_mut()
        .note_counted_use(None, caller, &scale_key(0), 2, now, now, 0);
    harness.observe_semantic(caller, &scale_key(1), init("C_SignInit", 7, RSA_PSS, 100));
    harness
        .coordinator_mut()
        .registry_mut()
        .force_in_flight(caller, &scale_key(2));
    harness.commit();
    let document = harness.render();
    let recent = edge_json(&document, "c0", "m0");
    let initialized = edge_json(&document, "c0", "m1");
    let in_flight = edge_json(&document, "c0", "m2");
    // Risen call: a per-pass rise, no operation.
    assert_eq!(recent["entries"]["count"], 2);
    assert!(recent["operations"].is_null());
    assert!(!recent["entries"]["in_flight"].as_bool().unwrap());
    // Operation initialized: live machine, quiet entries.
    assert_eq!(initialized["entries"]["count"], 0);
    assert!(!initialized["entries"]["in_flight"].as_bool().unwrap());
    assert_eq!(
        initialized["operations"]["active"],
        serde_json::json!([{"category": "sign", "state": "initialized", "count": 1}])
    );
    // API call in flight: the usage flag, nothing else.
    assert!(in_flight["entries"]["in_flight"].as_bool().unwrap());
    assert_eq!(in_flight["entries"]["count"], 0);
    assert!(in_flight["operations"].is_null());
    // The dashboard activity wires genuine operation state (B4):
    // initialized-op and in-flight edges read in-flight; the risen
    // edge reads recently observed.
    let presentation = presentation_for(&harness, &document);
    let activity = |module: &str| {
        presentation
            .edges
            .iter()
            .find(|edge| edge.module.label() == module)
            .unwrap()
            .activity
    };
    use crate::inventory_present::Activity;
    assert_eq!(activity("m0"), Activity::RecentlyObserved);
    assert_eq!(activity("m1"), Activity::InFlight);
    assert_eq!(activity("m2"), Activity::InFlight);
}

/// Re-capture the document's exact observation window (the
/// `inventory_events_tests` pattern): one capture for every renderer.
fn presentation_for(harness: &Harness, document: &serde_json::Value) -> Presentation {
    let started = document["observation"]["started_ns"].as_u64().unwrap();
    let ended = document["observation"]["ended_ns"].as_u64().unwrap();
    let passes = document["observation"]["passes"].as_u64().unwrap();
    Presentation::capture(harness.coordinator(), "workload", started, ended, passes)
}

// ---------------------------------------------------------------------------
// D2: false-join matrix.
// ---------------------------------------------------------------------------

#[test]
fn d2_identical_handles_across_callers_never_merge() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "s1-handles-callers",
        callers: 2,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 9300,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let c0 = caller_of(&harness, 9300);
    let c1 = caller_of(&harness, 9301);
    // Same numeric handle 7 on both edges, different mechanisms.
    harness.observe_semantic(c0, &scale_key(0), init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(c0, &scale_key(0), op("C_Sign", 7, 110));
    harness.observe_semantic(c1, &scale_key(0), init("C_EncryptInit", 7, AES_GCM, 120));
    harness.observe_semantic(c1, &scale_key(0), op("C_Encrypt", 7, 130));
    let document = render(&mut harness);
    let first = edge_json(&document, "c0", "m0");
    let second = edge_json(&document, "c1", "m0");
    assert_eq!(first["mechanisms"][0]["name"], "CKM_RSA_PKCS_PSS");
    assert_eq!(first["operations"]["completed"], 1);
    assert_eq!(second["mechanisms"][0]["name"], "CKM_AES_GCM");
    assert_eq!(second["operations"]["completed"], 1);
    // Neither edge saw the other's mechanism.
    assert_eq!(first["mechanisms"].as_array().unwrap().len(), 1);
    assert_eq!(second["mechanisms"].as_array().unwrap().len(), 1);
}

#[test]
fn d2_identical_handles_across_modules_never_merge() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "s1-handles-modules",
        callers: 1,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 1,
        first_pid: 9400,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let caller = caller_of(&harness, 9400);
    harness.observe_semantic(caller, &scale_key(0), init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &scale_key(1), init("C_SignInit", 7, ECDSA, 110));
    let document = render(&mut harness);
    let first = edge_json(&document, "c0", "m0");
    let second = edge_json(&document, "c0", "m1");
    assert_eq!(first["mechanisms"][0]["mechanism"], RSA_PSS);
    assert_eq!(second["mechanisms"][0]["mechanism"], ECDSA);
    assert_eq!(first["operations"]["started"], 1);
    assert_eq!(second["operations"]["started"], 1);
}

#[test]
fn d2_same_inode_distinct_instances_never_join() {
    // F7b companion: two module INSTANCES sharing one inode (same
    // device + inode, distinct content hashes — in-place replacement
    // generations, distinct ModuleKeys per the file-identity
    // contract) in ONE process, using overlapping numeric session
    // handles: their operations never join. (The same-FILE case —
    // identical key — merges; see
    // d2_same_file_double_load_merges_boundary_for_s2.)
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "s1-same-inode",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 9900,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let caller = caller_of(&harness, 9900);
    let first = scale_key(0);
    let info_for = |key: ModuleKey, path: &str| ModuleInfo {
        path: path.into(),
        key,
        double_loaded: false,
        build_id: None,
        identity_source: Some("workload".into()),
        admission: crate::discovery::caller_registry::AdmissionState::Admitted,
        admission_class: Some("exact".into()),
        admission_endpoints: Some(1),
        admission_reasons: Vec::new(),
    };
    // Contrast anchor: re-mapping the IDENTICAL key merges — one
    // object, one module, one edge, one session namespace.
    let now = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_mapping(
        caller,
        9900,
        info_for(first.clone(), "/scale/m0.so"),
        now,
    );
    harness.commit();
    assert_eq!(harness.render()["modules"].as_array().unwrap().len(), 1);
    // The replacement generation: same device + inode, different
    // bytes — a distinct instance with its own edge.
    let second = ModuleKey::physical(
        8,
        1,
        100_000,
        Some("sha9ffff9".into()),
        "/scale/m0-replacement.so",
    );
    assert_ne!(first, second);
    let now = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_mapping(
        caller,
        9900,
        info_for(second.clone(), "/scale/m0-replacement.so"),
        now,
    );
    // Overlapping numeric handle 7 on both instances, different
    // mechanisms and categories.
    harness.observe_semantic(caller, &first, init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &first, op("C_Sign", 7, 110));
    harness.observe_semantic(caller, &second, init("C_EncryptInit", 7, AES_GCM, 120));
    harness.observe_semantic(caller, &second, op("C_Encrypt", 7, 130));
    let document = render(&mut harness);
    assert_eq!(document["modules"].as_array().unwrap().len(), 2);
    assert_eq!(document["edges"].as_array().unwrap().len(), 2);
    let mut mechs: Vec<u64> = Vec::new();
    for edge in document["edges"].as_array().unwrap() {
        let rows = edge["mechanisms"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "no foreign mechanism joins this edge");
        mechs.push(rows[0]["mechanism"].as_u64().unwrap());
        assert_eq!(edge["operations"]["started"], 1);
        assert_eq!(edge["operations"]["completed"], 1);
        assert_eq!(edge["operations"]["orphans"], 0);
    }
    mechs.sort_unstable();
    assert_eq!(mechs, vec![RSA_PSS, AES_GCM]);
}

#[test]
fn d2_same_file_double_load_merges_boundary_for_s2() {
    // F7b BOUNDARY PIN (merge WITHOUT scan evidence): two same-key
    // notes whose mapping evidence carries no double-load verdict —
    // the `dlopen` re-scan shape, a second loader spelling — merge
    // into ONE module and ONE edge, and overlapping numeric session
    // handles join in that edge's single session namespace with no
    // gap. The merge-by-construction stands (for `dlopen` in one
    // namespace it is CORRECT: same file → same loaded object → one
    // PKCS#11 session namespace); detection rides the scan verdict,
    // not note multiplicity (see the owned-`dlmopen` regression
    // below, which stages a flagged note and fails closed). S2's
    // instance authority MUST replace this pin with a separation
    // regression (see docs/notes/s2-instance-authority.md).
    //
    // Where the merge happens below S1, and what each layer can see:
    // - scan: `candidate_groups` (discovery/scan.rs) groups every
    //   mapping by ObjectKey (device, inode); one ScannedModule per
    //   group — but the group keeps full MapEntry refs, so duplicate
    //   executable file-offset coverage IS visible here and rides
    //   `ScannedModule::double_loaded` (fix round 3 corrected the
    //   round-2 claim that addresses never survive grouping).
    // - identity: `insert_entry_with_aliases` (discovery/identity.rs)
    //   pins same-file observations to one pinned object.
    // - observation: uprobes attach by (path, absolute file offset)
    //   (attach.rs `slot_attach_point`), so one probe fires for every
    //   same-file mapping; `Event` carries no mapping discriminator.
    // - feed: `SemanticCall` carries no instance field, and
    //   `observe_semantic` routes by (caller, ModuleKey).
    // - registry: `apply_mapping` merges same-key notes into one
    //   module/edge; a FLAGGED note latches that edge closed instead
    //   (unknown semantics + the named gap), an unflagged one merges
    //   silently, as pinned here.
    // R0 doctrine binds the framing: a pathname/hash alone cannot
    // prove a semantic module instance.
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "s1-double-load",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 9950,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let caller = caller_of(&harness, 9950);
    let key = scale_key(0);
    // The second load of the SAME file: identical key (same device,
    // inode, bytes), a distinct loader mapping the scan evidence
    // cannot distinguish from a re-scan of the first.
    let now = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_mapping(
        caller,
        9950,
        ModuleInfo {
            path: "/scale/m0-second-load.so".into(),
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
    harness.commit();
    // The merge: one module, one edge — separation would mint two of
    // each (asserting 2 fails with left 1; see the fix-round-2
    // report for the retained RED run).
    assert_eq!(harness.render()["modules"].as_array().unwrap().len(), 1);
    assert_eq!(harness.render()["edges"].as_array().unwrap().len(), 1);
    // Overlapping numeric handle 7 on BOTH instances, different
    // mechanisms and categories: every call joins the one edge's
    // single session namespace.
    harness.observe_semantic(caller, &key, init("C_SignInit", 7, RSA_PSS, 100));
    harness.observe_semantic(caller, &key, op("C_Sign", 7, 110));
    harness.observe_semantic(caller, &key, init("C_EncryptInit", 7, AES_GCM, 120));
    harness.observe_semantic(caller, &key, op("C_Encrypt", 7, 130));
    let document = render(&mut harness);
    assert_eq!(document["modules"].as_array().unwrap().len(), 1);
    let edges = document["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    // The join is silent AND total: the merged edge is
    // indistinguishable from one instance doing sign-then-encrypt —
    // both mechanisms attributed, both operations completed, zero
    // orphans.
    assert_eq!(edges[0]["mechanisms"].as_array().unwrap().len(), 2);
    assert_eq!(edges[0]["operations"]["started"], 2);
    assert_eq!(edges[0]["operations"]["completed"], 2);
    assert_eq!(edges[0]["operations"]["orphans"], 0);
    // No scan verdict rides these notes, so no detection fires: the
    // merge leaves no gap at all. (A flagged note fails closed
    // instead — see the owned-`dlmopen` regression below.)
    assert_eq!(document["gaps"].as_array().unwrap().len(), 0);
}

/// The owned double-loader: compiled from C, killed on drop.
struct DoubleLoadChild {
    child: std::process::Child,
}

impl Drop for DoubleLoadChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
