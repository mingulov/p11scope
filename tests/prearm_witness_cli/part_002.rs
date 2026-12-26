
#[test]
fn ki46_other_end_causes_stay_unmatched() {
    let (observed, ledger) = ki46_exact_counts();
    for ended_by in ["scope_end", "object_changed", "health_losses"] {
        let record = ki46_exact_record_with_end(ended_by);
        assert_eq!(
            ki46_keep_signature(&record, &observed, &ledger),
            None,
            "{ended_by} must stay outside the widened shape"
        );
    }
}

/// The real serializer's prearm-only record reaches the committed
/// signature: `None` windows serialize as an omitted key, never an
/// explicit JSON null, and the matcher must read the omission as
/// the withheld proof. No BPF, provider or workload runs here.
#[test]
fn ki46_native_wire_shape_reaches_the_committed_signature() {
    use p11scope::plan::ModuleId;
    use p11scope::render::{DiscoveredModule, PrearmWatch, PrearmWatchEnd, PrearmWatchState};

    let module = DiscoveredModule {
        id: ModuleId(0),
        admission_class: None,
        mapped_at_start: false,
        replaced: false,
        used_before_hooks: false,
        dev: (8, 1),
        ino: 11,
        sha256: Some("11".repeat(32)),
        path: "/opt/p11.so".into(),
        build_id: None,
        layer: None,
        objects: vec![],
        sources: vec!["prearm"],
        corroborated: false,
        corroboration: vec!["single_source"],
        tables: vec![],
        interfaces: 0,
        skipped: vec![],
        watch: Some(PrearmWatch {
            since_ns: Some(1000),
            state: PrearmWatchState::Ended,
            until_ns: Some(1000),
            ended_by: Some(PrearmWatchEnd::HealthLoss),
            changed: None,
        }),
        attached_at_ns: Some(Some(1000)),
        unobserved_windows: None,
        coverage_retired_folded: None,
        first_attached_at_ns: Some(1000),
        first_attach_points: None,
        first_loaded_by: None,
    };
    let wire = serde_json::to_value(module).expect("module serialization");
    assert!(wire.get("unobserved_windows").is_none());
    let control = ki46_exact_record();
    for field in ["watch", "sources"] {
        assert_eq!(wire.get(field), control.get(field), "field {field}");
    }
    let (observed, ledger) = ki46_exact_counts();
    let expected = Some(committed_ki46_signature());
    assert_eq!(ki46_keep_signature(&control, &observed, &ledger), expected);
    assert_eq!(
        ki46_keep_signature(&wire, &observed, &ledger),
        expected,
        "an omitted window is not the ledger's explicit JSON null"
    );
}

#[test]
fn ki46_non_keep_shapes_stay_unmatched() {
    let (observed, ledger) = ki46_exact_counts();
    let mut windows_list = ki46_exact_record();
    windows_list["unobserved_windows"] =
        serde_json::json!([{"start_ns": 1, "end_ns": 2, "reason": "health_loss"}]);
    let mut windows_empty = ki46_exact_record();
    windows_empty["unobserved_windows"] = serde_json::json!([]);
    let mut scope_end = ki46_exact_record();
    scope_end["watch"]["ended_by"] = serde_json::json!("scope_end");
    let mut end_missing = ki46_exact_record();
    end_missing["watch"]
        .as_object_mut()
        .expect("watch object")
        .remove("ended_by");
    let mut armed = ki46_exact_record();
    armed["watch"]["state"] = serde_json::json!("armed");
    let mut long_watch = ki46_exact_record();
    long_watch["watch"]["until_ns"] = serde_json::json!(1001);
    let mut backwards_watch = ki46_exact_record();
    backwards_watch["watch"]["until_ns"] = serde_json::json!(999);
    let mut unarmed_watch = ki46_exact_record();
    unarmed_watch["watch"]["since_ns"] = serde_json::Value::Null;
    let mut scan_sources = ki46_exact_record();
    scan_sources["sources"] = serde_json::json!(["scan"]);
    let mut joint_sources = ki46_exact_record();
    joint_sources["sources"] = serde_json::json!(["prearm", "scan"]);
    let mut watch_missing = ki46_exact_record();
    watch_missing
        .as_object_mut()
        .expect("record object")
        .remove("watch");
    let mut watch_scalar = ki46_exact_record();
    watch_scalar["watch"] = serde_json::json!("ended");
    for (label, record) in [
        ("populated windows", windows_list),
        ("empty windows", windows_empty),
        ("scope_end", scope_end),
        ("missing ended_by", end_missing),
        ("armed state", armed),
        ("nonzero length", long_watch),
        ("backwards watch", backwards_watch),
        ("null since", unarmed_watch),
        ("scan sources", scan_sources),
        ("joint sources", joint_sources),
        ("missing watch", watch_missing),
        ("scalar watch", watch_scalar),
    ] {
        assert_eq!(
            ki46_keep_signature(&record, &observed, &ledger),
            None,
            "{label} must stay unmatched"
        );
    }
}

/// An omitted `unobserved_windows` key matches like an explicit null:
/// the serializer drops the unset field, so absence is the withheld
/// proof on the wire. Only absent or null match; populated and empty
/// lists stay unmatched above.
#[test]
fn ki46_omitted_windows_match_the_committed_signature() {
    let mut record = ki46_exact_record();
    record
        .as_object_mut()
        .expect("record object")
        .remove("unobserved_windows");
    let (observed, ledger) = ki46_exact_counts();
    assert_eq!(
        ki46_keep_signature(&record, &observed, &ledger),
        Some(committed_ki46_signature())
    );
}

#[test]
fn ki46_inexact_counts_stay_unmatched() {
    let record = ki46_exact_record();
    let (observed, ledger) = ki46_exact_counts();
    let mut short = observed.clone();
    short.insert("C_GetSlotList".to_string(), 9);
    assert_eq!(ki46_keep_signature(&record, &short, &ledger), None);
    let mut spurious = observed.clone();
    spurious.insert("C_Login".to_string(), 1);
    assert_eq!(ki46_keep_signature(&record, &spurious, &ledger), None);
    let mut missing = observed.clone();
    missing.remove("C_Initialize");
    assert_eq!(ki46_keep_signature(&record, &missing, &ledger), None);
}

/// Finds the module record for `module` in a profile/metrics JSON
/// document: the full `DiscoveredModule` lives at `evidence.discovery[]`
/// (`capture.modules[]` is an identity-only projection).
fn module_record<'a>(profile: &'a serde_json::Value, module: &Path) -> &'a serde_json::Value {
    let want = module.to_str().expect("utf8 module path");
    let modules = profile
        .get("evidence")
        .and_then(|evidence| evidence.get("discovery"))
        .and_then(|discovery| discovery.as_array())
        .unwrap_or_else(|| {
            panic!(
                "no evidence.discovery; top-level keys: {:?}",
                profile
                    .as_object()
                    .map(|object| object.keys().collect::<Vec<_>>())
            )
        });
    modules
        .iter()
        .find(|record| record.get("path").and_then(|p| p.as_str()) == Some(want))
        .unwrap_or_else(|| {
            panic!(
                "no module record for {want}; modules present: {:?}",
                modules
                    .iter()
                    .map(|record| record.get("path"))
                    .collect::<Vec<_>>()
            )
        })
}

/// Per-function completed-call counts for the module with `sha256` from
/// the profile's `functions` rows. Rows name functions via `names[]` and
/// carry the module as an identity object; the match is on `sha256`,
/// which is stable across the fd/maps device domains (btrfs splits
/// `st_dev` from the maps device for the same file).
fn function_calls(profile: &serde_json::Value, sha256: &str) -> BTreeMap<String, u64> {
    let rows = profile
        .get("functions")
        .and_then(|functions| functions.as_array())
        .unwrap_or_else(|| {
            panic!(
                "no functions array; top-level keys: {:?}",
                profile
                    .as_object()
                    .map(|object| object.keys().collect::<Vec<_>>())
            )
        });
    let mut counts = BTreeMap::new();
    for row in rows {
        let row_sha = row
            .get("module")
            .and_then(|module| module.get("sha256"))
            .and_then(|sha| sha.as_str());
        if row_sha != Some(sha256) {
            continue;
        }
        let names = row
            .get("names")
            .and_then(|names| names.as_array())
            .expect("function names");
        let calls = row.get("calls").and_then(|c| c.as_u64()).unwrap_or(0);
        for name in names {
            let name = name.as_str().expect("function name");
            *counts.entry(name.to_string()).or_insert(0) += calls;
        }
    }
    counts
}

/// The record's `sha256` (row-join key).
fn record_sha256(record: &serde_json::Value) -> &str {
    record
        .get("sha256")
        .and_then(|sha| sha.as_str())
        .expect("record sha256")
}

/// Exact counts in both directions: every ledger function observed
/// exactly its count, and no calls outside the ledger at all.
fn assert_exact_counts(observed: &BTreeMap<String, u64>, ledger: &BTreeMap<String, u64>) {
    for (name, want) in ledger {
        assert_eq!(
            observed.get(name).copied().unwrap_or(0),
            *want,
            "exact count for {name}"
        );
    }
    let spurious: u64 = observed
        .iter()
        .filter(|(name, _)| !ledger.contains_key(*name))
        .map(|(_, calls)| calls)
        .sum();
    assert_eq!(spurious, 0, "no calls outside the ledger: {observed:?}");
}

/// Runs one positive: the workload starts on the ready line, so the
/// module shows `unobserved_windows: []` and exact ledger counts.
/// `scope_args` selects `--pid`/`--cgroup`/`--system`; `extra` carries
/// mode flags (`--mode metrics`) or stays empty. Returns the ledger,
/// the profile, and the driven module path (a unique copy for
/// `Isolated`, for the record lookup).
fn run_positive(
    scope: &str,
    extra: &[&str],
    source: ModuleSource,
) -> (BTreeMap<String, u64>, serde_json::Value, PathBuf) {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = match source {
        ModuleSource::Shared => softhsm_path(),
        ModuleSource::Isolated => unique_provider_copy(dir.path()),
    };
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    let go = dir.path().join("go");
    let ledger = dir.path().join("ledger.txt");
    let out = dir.path().join("out.json");
    let (mut workload, pid) = spawn_workload(&workload, &module, &go, &ledger, &conf, false, false);
    // Held to the end of the capture (dropped after the output is read).
    let mut _cgroup: Option<CellCgroup> = None;
    let mut args = vec!["profile".to_string(), format!("--{scope}")];
    if scope == "pid" {
        args.push(pid.to_string());
    } else if scope == "cgroup" {
        let cgroup = CellCgroup::create(&format!("p11pw-p28-{pid}"));
        cgroup.place(pid);
        args.push(cgroup.path.to_str().expect("utf8 cgroup").to_string());
        _cgroup = Some(cgroup);
    }
    args.extend([
        "--module".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "--prearm-module".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "--duration".to_string(),
        "8".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
    ]);
    for flag in extra {
        args.push(flag.to_string());
    }
    let mut capture = spawn_capture(&args);
    wait_ready(&mut capture);
    std::fs::write(&go, b"go\n").expect("release the workload");
    let ledger_counts = read_ledger_file(&ledger);
    wait_workload_success(&mut workload);
    let status = capture.wait_expect("capture");
    assert!(status.success(), "capture exits clean");
    let text = std::fs::read_to_string(&out).expect("read profile");
    let profile: serde_json::Value = serde_json::from_str(&text).expect("profile is JSON");
    (ledger_counts, profile, module)
}

/// The KI-46 intermittent cell: under heavy host load the prearm witness
/// rarely keeps its verdict and withholds the no-unobserved-windows proof
/// after a zero-length watch while call counts stay exact.
const KI46_CELL: &str = "privileged_profile_pid_prearm_clean_exact_counts";

/// The typed KI-46 signature for the exact Keep/withheld-proof shape, else None.
///
/// Every condition below must hold; any other shape returns None so the
/// caller keeps its strict assertions. Conditions: the record's pre-arm
/// watch ended by `health_loss` or `scope_uncertain` after a zero-length
/// armed interval (`until_ns == since_ns`, both present); `unobserved_windows`
/// is absent or null (the proof is withheld, not an empty or populated
/// list: the serializer omits the unset field, so absence is the
/// wire shape and null is the ledger spelling); `sources` is exactly
/// `["prearm"]`; and the observed per-function counts equal the
/// ledger exactly in both directions (every ledger function exact, no
/// calls outside the ledger). Fields outside the pinned signature are
/// not gated, like the KI-47 oracle arms.
fn ki46_keep_signature(
    record: &serde_json::Value,
    observed: &BTreeMap<String, u64>,
    ledger: &BTreeMap<String, u64>,
) -> Option<serde_json::Value> {
    let watch = record.get("watch")?.as_object()?;
    if watch.get("state")?.as_str()? != "ended" {
        return None;
    }
    if !matches!(
        watch.get("ended_by")?.as_str()?,
        "health_loss" | "scope_uncertain"
    ) {
        return None;
    }
    let since = watch.get("since_ns")?.as_u64()?;
    let until = watch.get("until_ns")?.as_u64()?;
    if until != since {
        return None;
    }
    if !matches!(
        record.get("unobserved_windows"),
        None | Some(serde_json::Value::Null)
    ) {
        return None;
    }
    if record.get("sources") != Some(&serde_json::json!(["prearm"])) {
        return None;
    }
    for (name, want) in ledger {
        if observed.get(name).copied().unwrap_or(0) != *want {
            return None;
        }
    }
    let spurious: u64 = observed
        .iter()
        .filter(|(name, _)| !ledger.contains_key(*name))
        .map(|(_, calls)| calls)
        .sum();
    if spurious != 0 {
        return None;
    }
    Some(serde_json::json!({
        "branch": "witness_keep_proof_withheld",
        "cell": KI46_CELL,
        "counts": "exact",
        "ended_by_one_of": ["health_loss", "scope_uncertain"],
        "sources": ["prearm"],
        "state": "ended",
        "unobserved_windows": null,
        "watch_length_ns": 0,
    }))
}

#[test]
#[ignore = "privileged: witness P2-8 profile --pid positive cell"]
fn privileged_profile_pid_prearm_clean_exact_counts() {
    let (ledger, profile, module) = run_positive("pid", &[], ModuleSource::Shared);
    let record = module_record(&profile, &module);
    let observed = function_calls(&profile, record_sha256(record));
    if let Some(signature) = ki46_keep_signature(record, &observed, &ledger)
        && p11scope::test_support::typed_failure::runner_present()
    {
        p11scope::test_support::typed_failure::fail_bound(KI46_CELL, signature);
    }
    assert_eq!(
        record.get("unobserved_windows"),
        Some(&serde_json::Value::Array(vec![])),
        "windows empty: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_exact_counts(&observed, &ledger);
}

#[test]
#[ignore = "privileged: witness P2-8 profile --cgroup positive cell"]
fn privileged_profile_cgroup_prearm_clean_exact_counts() {
    let (ledger, profile, module) = run_positive("cgroup", &[], ModuleSource::Shared);
    let record = module_record(&profile, &module);
    assert_eq!(
        record.get("unobserved_windows"),
        Some(&serde_json::Value::Array(vec![])),
        "windows empty: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_exact_counts(&function_calls(&profile, record_sha256(record)), &ledger);
}

#[test]
#[ignore = "privileged: witness P2-8 profile --system positive cell"]
fn privileged_profile_system_prearm_clean_exact_counts() {
    let (ledger, profile, module) = run_positive("system", &[], ModuleSource::Isolated);
    let record = module_record(&profile, &module);
    assert_eq!(
        record.get("unobserved_windows"),
        Some(&serde_json::Value::Array(vec![])),
        "windows empty: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_exact_counts(&function_calls(&profile, record_sha256(record)), &ledger);
}

#[test]
#[ignore = "privileged: witness P2-8 profile --mode metrics positive cell"]
fn privileged_profile_metrics_system_prearm_clean_exact_counts() {
    let (ledger, profile, module) =
        run_positive("system", &["--mode", "metrics"], ModuleSource::Isolated);
    let record = module_record(&profile, &module);
    assert_eq!(
        record.get("unobserved_windows"),
        Some(&serde_json::Value::Array(vec![])),
        "windows empty: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_exact_counts(&function_calls(&profile, record_sha256(record)), &ledger);
}

/// Twin: the workload maps and calls SoftHSM *before* the capture
/// starts (and holds the mapping), so the module keeps the exact
/// `pre_attach` window over `[scope_start, attached_at]` and observes
/// zero calls.
#[test]
#[ignore = "privileged: witness P2-8 profile --pid early-workload twin cell"]
fn privileged_profile_pid_prearm_twin_exact_window() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    let go = dir.path().join("go");
    let ledger = dir.path().join("ledger.txt");
    let out = dir.path().join("out.json");
    // GO pre-created: the workload runs to completion (and holds F)
    // before the capture exists.
    let (_workload, pid) = spawn_workload(&workload, &module, &go, &ledger, &conf, true, true);
    // Hold workload: killed on drop by design, so no exit gate (its
    // ledger proves its pre-attach calls).
    let ledger_counts = read_ledger_file(&ledger);
    assert!(
        ledger_counts.values().sum::<u64>() > 0,
        "twin workload made calls"
    );
    let args = vec![
        "profile".to_string(),
        "--pid".to_string(),
        pid.to_string(),
        "--module".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "--prearm-module".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "--duration".to_string(),
        "6".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
    ];
    let mut capture = spawn_capture(&args);
    wait_ready(&mut capture);
    let status = capture.wait_expect("capture");
    assert!(status.success(), "capture exits clean");
    let text = std::fs::read_to_string(&out).expect("read profile");
    let profile: serde_json::Value = serde_json::from_str(&text).expect("profile is JSON");
    let record = module_record(&profile, &module);
    let windows = record.get("unobserved_windows").unwrap_or_else(|| {
        panic!(
            "twin module has no windows: {}",
            serde_json::to_string_pretty(record).unwrap_or_default()
        )
    });
    let windows = windows.as_array().expect("windows is a list");
    assert_eq!(windows.len(), 1, "exactly one window: {windows:?}");
    let window = &windows[0];
    assert_eq!(
        window.get("reason").and_then(|r| r.as_str()),
        Some("pre_attach"),
        "twin window reason: {window:?}"
    );
    // Exact end: the record's own attach instant. (The scope start that
    // opens the window is not rendered anywhere in the profile, so the
    // start asserts ordering only; exact `[50, 900]` arithmetic is pinned
    // by the engine twins. Rendering `scope_start_ns` is a product RFE,
    // not this task.)
    let attached_at = record.get("attached_at_ns").unwrap_or_else(|| {
        panic!(
            "no attached_at_ns on twin record: {}",
            serde_json::to_string_pretty(record).unwrap_or_default()
        )
    });
    let start_ns = window
        .get("start_ns")
        .and_then(|s| s.as_u64())
        .expect("window start_ns");
    let end_ns = window
        .get("end_ns")
        .and_then(|e| e.as_u64())
        .expect("window end_ns");
    assert_eq!(window.get("end_ns"), Some(attached_at));
    assert!(
        0 < start_ns && start_ns < end_ns,
        "window opens before attach: {window:?}"
    );
    // Every twin call predates attach: zero observed.
    let observed = function_calls(&profile, record_sha256(record));
    assert_eq!(
        observed.values().sum::<u64>(),
        0,
        "twin observes no calls: {observed:?}"
    );
}

/// Trace positive: `trace --system` with the workload on the ready
/// line shows `[]` and per-function event counts equal to the LEDGER.
#[test]
#[ignore = "privileged: witness P2-8 trace --system positive cell"]
fn privileged_trace_system_prearm_clean_exact_counts() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = unique_provider_copy(dir.path());
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    let go = dir.path().join("go");
    let ledger = dir.path().join("ledger.txt");
    let out = dir.path().join("out.jsonl");
    let (mut workload, _pid) =
        spawn_workload(&workload, &module, &go, &ledger, &conf, false, false);
    let args = vec![
        "trace".to_string(),
        "--system".to_string(),
        "--module".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "--prearm-module".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "--duration".to_string(),
        "8".to_string(),
        "--max-events".to_string(),
        "100000".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
    ];
    let mut capture = spawn_capture(&args);
    wait_ready(&mut capture);
    std::fs::write(&go, b"go\n").expect("release the workload");
    let ledger_counts = read_ledger_file(&ledger);
    wait_workload_success(&mut workload);
    let status = capture.wait_expect("capture");
    assert!(status.success(), "capture exits clean");
    let text = std::fs::read_to_string(&out).expect("read trace");
    // Trace shape: a text preamble, one text event line per completed
    // call (`... (PID n, TID m) FUNC [...] → ...`), then a
    // `COUNT_EVIDENCE {...}` line and an `EVIDENCE {...}` terminal
    // object carrying the module records.
    let mut events: BTreeMap<String, u64> = BTreeMap::new();
    let mut count_evidence: Option<serde_json::Value> = None;
    let mut evidence: Option<serde_json::Value> = None;
    for line in text.lines() {
        if let Some(body) = line.strip_prefix("COUNT_EVIDENCE ") {
            count_evidence = Some(serde_json::from_str(body).expect("count evidence JSON"));
            continue;
        }
        if let Some(body) = line.strip_prefix("EVIDENCE ") {
            evidence = Some(serde_json::from_str(body).expect("terminal evidence JSON"));
            continue;
        }
        // Event line: the token after `(PID n, TID m)` is the function.
        let Some(paren) = line.find("(PID ") else {
            continue;
        };
        let Some(close) = line[paren..].find(") ") else {
            continue;
        };
        let name = line[paren + close + 2..]
            .split_whitespace()
            .next()
            .expect("event function");
        assert!(
            name.starts_with("C_"),
            "event names a PKCS#11 function: {line:?}"
        );
        *events.entry(name.to_string()).or_insert(0) += 1;
    }
    // Per-function event counts are exactly the ledger.
    for (name, want) in &ledger_counts {
        assert_eq!(
            events.get(name).copied().unwrap_or(0),
            *want,
            "exact trace count for {name}"
        );
    }
    let ledger_total: u64 = ledger_counts.values().sum();
    let event_total: u64 = events.values().sum();
    assert_eq!(event_total, ledger_total, "trace event total");
    // The counter evidence agrees too.
    let count_evidence = count_evidence.expect("COUNT_EVIDENCE line");
    assert_eq!(
        count_evidence.get("stats_entered").and_then(|v| v.as_u64()),
        Some(ledger_total),
        "count evidence entered"
    );
    assert_eq!(
        count_evidence
            .get("stats_returned")
            .and_then(|v| v.as_u64()),
        Some(ledger_total),
        "count evidence returned"
    );
    // The terminal evidence carries the module windows: empty.
    let evidence = evidence.expect("EVIDENCE line");
    let modules = evidence
        .get("discovery")
        .and_then(|discovery| discovery.as_array())
        .expect("terminal discovery records");
    let want = module.to_str().expect("utf8 module path");
    let record = modules
        .iter()
        .find(|record| record.get("path").and_then(|p| p.as_str()) == Some(want))
        .expect("trace module record");
    assert_eq!(
        record.get("unobserved_windows"),
        Some(&serde_json::Value::Array(vec![])),
        "trace windows empty: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
}

/// Parses one trace event line into (pid, function), across both
/// executable-label shapes: `Unknown executable (PID n, TID m) FUNC`
/// and `"base" (PID n, TID m) exe="..." [sess#k] FUNC`. Returns None
/// for non-event lines (preamble, COUNT_EVIDENCE, EVIDENCE, and the
/// per-process `(PID n)` summary lines, which carry no TID).
fn parse_trace_event(line: &str) -> Option<(u32, String)> {
    let after_pid = line.find("(PID ")? + "(PID ".len();
    let rest = &line[after_pid..];
    let comma = rest.find(", TID ")?;
    let pid: u32 = rest[..comma].parse().ok()?;
    let after_tid = &rest[comma + ", TID ".len()..];
    let close = after_tid.find(") ")?;
    let _: u32 = after_tid[..close].parse().ok()?;
    let tail = &after_tid[close + ") ".len()..];
    tail.split_whitespace().find_map(|token| {
        let name = token.strip_prefix("C_")?;
        if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            Some((pid, token.to_string()))
        } else {
            None
        }
    })
}

/// Shared-twin verdict (factored out so its accept/reject table runs
/// unprivileged): the main workload's per-pid event counts are exactly
/// its ledger, the pre-attach holder contributed zero counted calls,
/// and the module carries at least one well-formed named window with
/// a `pre_attach` window ending exactly at attach.
fn shared_twin_accepts(
    main_exact: bool,
    holder_counted: u64,
    window_count: usize,
    windows_wellformed_named: bool,
    pre_attach_ends_at_attach: bool,
) -> bool {
    main_exact
        && holder_counted == 0
        && window_count >= 1
        && windows_wellformed_named
        && pre_attach_ends_at_attach
}

/// The parser reads both event shapes and rejects every non-event
/// line, including the TID-less per-process summary lines.
#[test]
fn shared_twin_parser_reads_both_event_shapes() {
    assert_eq!(
        parse_trace_event(
            "00:00:00.000000 Unknown executable (PID 123, TID 456) C_GetInfo -> CKR_OK 3.0us"
        ),
        Some((123, "C_GetInfo".to_string()))
    );
    assert_eq!(
        parse_trace_event(
            "12:00:01.123456 \"p28-workload\" (PID 12345, TID 12401) exe=\"/tmp/x/p28-workload\" sess#7 C_SignInit -> CKR_OK 3.0us"
        ),
        Some((12345, "C_SignInit".to_string()))
    );
    assert_eq!(
        parse_trace_event(
            "00:00:00.000000 \"pkcs11-tool\" (PID 100, TID 1) exe=\"/usr/bin/pkcs11-tool\" C_Initialize -> CKR_OK 1.0us"
        ),
        Some((100, "C_Initialize".to_string()))
    );
    assert_eq!(
        parse_trace_event("COUNT_EVIDENCE {\"stats_entered\": 3}"),
        None
    );
    assert_eq!(parse_trace_event("EVIDENCE {\"discovery\": []}"), None);
    assert_eq!(
        parse_trace_event(
            "\"firefox\" (PID 100) exe=\"/usr/bin/firefox\": C_OpenSession: CKR_OK x2"
        ),
        None
    );
    assert_eq!(parse_trace_event("p11scope: capturing: system"), None);
}

/// Negative controls for the verdict above: only complete honest
/// accounting may pass. Each term is load-bearing on its own.
#[test]
fn shared_twin_oracle_requires_every_honest_accounting_term() {
    assert!(shared_twin_accepts(true, 0, 1, true, true));
    assert!(
        !shared_twin_accepts(false, 0, 1, true, true),
        "main counts must be exact"
    );
    assert!(
        !shared_twin_accepts(true, 1, 1, true, true),
        "holder calls stay in the gap"
    );
    assert!(
        !shared_twin_accepts(true, 0, 0, true, true),
        "a window must exist"
    );
    assert!(
        !shared_twin_accepts(true, 0, 2, false, true),
        "every window well-formed and named"
    );
    assert!(
        !shared_twin_accepts(true, 0, 1, true, false),
        "pre_attach ends at attach"
    );
}

/// Nonce control for the isolated provider copies: two copies made in
/// one process (separate cell dirs, as the cells use) must carry
/// distinct trailing bytes, so their sha256 differ even under parallel
/// test execution, where the pid alone repeats within one process.
#[test]
fn unique_provider_copies_carry_distinct_trailing_bytes() {
    let left_dir = tempfile::tempdir().expect("left cell dir");
    let right_dir = tempfile::tempdir().expect("right cell dir");
    let left = unique_provider_copy(left_dir.path());
    let right = unique_provider_copy(right_dir.path());
    let tail = |path: &Path| {
        let bytes = std::fs::read(path).expect("read provider copy");
        bytes[bytes.len() - 256..].to_vec()
    };
    assert_ne!(tail(&left), tail(&right));
}
