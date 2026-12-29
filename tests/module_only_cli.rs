//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! `--module-only` CLI cells: profile pins exactly the listed provider
//! file and scans nothing, yet a workload that loads the listed file
//! is counted exactly (ledger-equal counts, `unobserved_windows: []`,
//! `scan_ms == 0`). The verdict reads an honest `PARTIAL`: scan-
//! dependent causes are carved only behind a real attach proof,
//! while semantic-unverified slots and interface selection (which no
//! scan-less mode can establish) stay named — the cells pin the exact
//! remaining cause set per scope. The `--system` positive cell starts
//! the capture first and spawns the workload process after it; under
//! `--system` only the named host causes may remain beside them.
//! Twins: an unlisted copy the workload calls under `--system` leaves
//! zero records for its file, and an owned `run` releases its command
//! only after the listed file is pinned and attached. The workload C
//! is runtime-generated (the `prearm_witness_cli` GO-gated pattern),
//! so no committed fixture and no license row.

#[path = "module_only/harness.rs"]
mod harness;
#[path = "module_only/matrix.rs"]
mod matrix;
use matrix::{Library, Naming};

use harness::{
    ITERS, assert_exact_counts, assert_exact_verdict_causes, assert_loader_discovery_clean,
    assert_module_only_evidence, build_workload, function_calls, init_token, module_record,
    read_expected_ledger, record_sha256, spawn_capture, spawn_workload, unique_provider_copy,
    verdict_causes, wait_ready,
};

#[test]
#[ignore = "privileged: module-only profile --pid positive cell"]
fn privileged_profile_pid_module_only_exact_counts() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = unique_provider_copy(dir.path());
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    let go = dir.path().join("go");
    let ledger_path = dir.path().join("ledger.txt");
    let out = dir.path().join("out.json");
    // HOLD: the workload stays mapped until the capture ends, so the
    // named generation never exits mid-capture.
    let (_workload, pid) = spawn_workload(&workload, &module, &go, &ledger_path, &conf, true);
    let module_text = module.to_str().expect("utf8 module").to_string();
    let args = vec![
        "profile".to_string(),
        "--pid".to_string(),
        pid.to_string(),
        "--module-only".to_string(),
        module_text,
        "--duration".to_string(),
        "8".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
    ];
    let mut capture = spawn_capture(&args, None);
    let saw_mode = wait_ready(&mut capture);
    assert!(saw_mode, "startup stderr names the module-only mode");
    std::fs::write(&go, b"go\n").expect("release the workload");
    let ledger = read_expected_ledger(&ledger_path);
    let status = capture.wait_expect("capture");
    assert!(status.success(), "capture exits clean");
    let profile: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read profile"))
            .expect("profile is JSON");
    assert_module_only_evidence(&profile, "PARTIAL");
    assert_exact_verdict_causes(
        &profile,
        &["semantic_unverified_slots", "interface_selection"],
    );
    assert_loader_discovery_clean(&profile);
    let record = module_record(&profile, &module);
    assert_eq!(
        record.get("sources"),
        Some(&serde_json::json!(["prearm"])),
        "pinned-only record: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_eq!(
        record.get("unobserved_windows"),
        Some(&serde_json::Value::Array(vec![])),
        "windows empty: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_exact_counts(&function_calls(&profile, record_sha256(record)), &ledger);
}

/// `--pid` target-exit termination: with no `--duration`, the capture
/// must end by itself when the named workload exits (every discovery
/// record is dropped in this mode, so exit detection polls the
/// retained view pin). The harness timeout turns a stall into a loud
/// failure. Exact counts and the honest remaining causes still hold.
#[test]
#[ignore = "privileged: module-only profile --pid target-exit cell"]
fn privileged_profile_pid_module_only_target_exit_ends_capture() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = unique_provider_copy(dir.path());
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    let go = dir.path().join("go");
    let ledger_path = dir.path().join("ledger.txt");
    let out = dir.path().join("out.json");
    let (mut workload, pid) = spawn_workload(&workload, &module, &go, &ledger_path, &conf, false);
    let args = vec![
        "profile".to_string(),
        "--pid".to_string(),
        pid.to_string(),
        "--module-only".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
    ];
    let mut capture = spawn_capture(&args, None);
    let saw_mode = wait_ready(&mut capture);
    assert!(saw_mode, "startup stderr names the module-only mode");
    std::fs::write(&go, b"go\n").expect("release the workload");
    let ledger = read_expected_ledger(&ledger_path);
    let status = workload.wait_expect("workload");
    assert!(status.success(), "workload exits clean");
    // No --duration: only target-exit detection can end this capture.
    let status = capture.wait_expect("capture");
    assert!(status.success(), "capture exits clean");
    let profile: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read profile"))
            .expect("profile is JSON");
    assert_module_only_evidence(&profile, "PARTIAL");
    assert_loader_discovery_clean(&profile);
    let causes = verdict_causes(&profile);
    assert!(
        causes.contains("semantic_unverified_slots"),
        "honest partial: {causes:?}"
    );
    for cause in &causes {
        assert!(
            cause == "semantic_unverified_slots" || cause == "interface_selection",
            "only the honest causes may remain: {causes:?}"
        );
    }
    let record = module_record(&profile, &module);
    assert_eq!(
        record.get("unobserved_windows"),
        Some(&serde_json::Value::Array(vec![])),
        "windows empty: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_exact_counts(&function_calls(&profile, record_sha256(record)), &ledger);
}

/// The `--system` positive cell: the capture starts FIRST, then a new
/// workload process loads the listed copy. Exact counts for the listed
/// module, mode disclosure, zero scan time and exactly one (listed)
/// module record hold on every attempt. The proved branch is REQUIRED
/// for a pass: `unobserved_windows` empty, no `modules_skipped` gap,
/// `discovery_uncorroborated == 0`, `pid_descendant_gaps == 0`, and
/// only the named non-scan causes (`semantic_unverified_slots`,
/// `interface_selection`) remain — no `skipped` cause: the only skip
/// rows that may file are `null pointer` rows, which never produce
/// that cause. On a busy host the system-wide
/// witness walk can end `Pending` instead of `Clear`; that attempt's
/// honest shape (windows absent, named gap, restored count) is still
/// asserted exactly, but it never passes: the witness is retried
/// boundedly and exhausting the attempts fails the cell loud.
#[test]
#[ignore = "privileged: module-only profile --system positive cell"]
fn privileged_profile_system_module_only_exact_counts() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = unique_provider_copy(dir.path());
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    let go = dir.path().join("go");
    let ledger_path = dir.path().join("ledger.txt");
    let out = dir.path().join("out.json");
    const PROOF_ATTEMPTS: usize = 4;
    for attempt in 1..=PROOF_ATTEMPTS {
        let _ = std::fs::remove_file(&go);
        let _ = std::fs::remove_file(&ledger_path);
        let args = vec![
            "profile".to_string(),
            "--system".to_string(),
            "--module-only".to_string(),
            module.to_str().expect("utf8 module").to_string(),
            "--duration".to_string(),
            "10".to_string(),
            "-o".to_string(),
            out.to_str().expect("utf8 out").to_string(),
        ];
        let mut capture = spawn_capture(&args, None);
        let saw_mode = wait_ready(&mut capture);
        assert!(saw_mode, "startup stderr names the module-only mode");
        // The workload process is born after p11scope is capturing.
        let (mut workload, _pid) =
            spawn_workload(&workload, &module, &go, &ledger_path, &conf, false);
        std::fs::write(&go, b"go\n").expect("release the workload");
        let ledger = read_expected_ledger(&ledger_path);
        let status = workload.wait_expect("workload");
        assert!(status.success(), "workload exits clean");
        let status = capture.wait_expect("capture");
        assert!(status.success(), "capture exits clean");
        let profile: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).expect("read profile"))
                .expect("profile is JSON");
        assert_module_only_evidence(&profile, "PARTIAL");
        assert_loader_discovery_clean(&profile);
        let record = module_record(&profile, &module);
        assert_eq!(
            record.get("sources"),
            Some(&serde_json::json!(["prearm"])),
            "pinned-only record: {}",
            serde_json::to_string_pretty(record).unwrap_or_default()
        );
        let modules = profile
            .get("evidence")
            .and_then(|evidence| evidence.get("discovery"))
            .and_then(|discovery| discovery.as_array())
            .expect("evidence.discovery array");
        assert_eq!(modules.len(), 1, "only the listed module is recorded");
        assert_exact_counts(&function_calls(&profile, record_sha256(record)), &ledger);
        let causes = verdict_causes(&profile);
        assert!(
            causes.contains("semantic_unverified_slots"),
            "honest partial names the unverified slots: {causes:?}"
        );
        let evidence = profile.get("evidence").expect("evidence object");
        // The row pin is effective, not decorative: every skip row
        // must be a `null pointer` row. Those never produce the
        // `skipped` verdict cause (the renderer gates that cause on
        // `reason != "null pointer"`), while any other row — the
        // generic `discovery unavailable` collapse of an internal
        // loss, exit-order overflow included — files that cause and
        // fails both this pin and the exact cause sets below. No
        // scan runs in this mode, so no scan-dependent row can file.
        let skip_rows = evidence
            .get("skipped")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        assert!(
            skip_rows
                .iter()
                .all(|row| { row.get("reason").and_then(|r| r.as_str()) == Some("null pointer") }),
            "only null-pointer skip rows may file: {skip_rows:?}"
        );
        assert_eq!(
            evidence.get("pid_descendant_gaps").and_then(|v| v.as_u64()),
            Some(0),
            "module-only makes no admission, so no descendant gap can file: {evidence:?}"
        );
        if record.get("unobserved_windows") == Some(&serde_json::Value::Array(vec![])) {
            // Proved branch (required for a pass): scan-dependent causes
            // are carved behind the ordering proof; only the named
            // non-scan causes may remain.
            let allowed: std::collections::BTreeSet<&str> =
                ["semantic_unverified_slots", "interface_selection"]
                    .into_iter()
                    .collect();
            assert!(
                causes.iter().all(|cause| allowed.contains(cause.as_str())),
                "only named non-scan host causes may remain: {causes:?}"
            );
            assert_eq!(
                evidence
                    .get("discovery_uncorroborated")
                    .and_then(|v| v.as_u64()),
                Some(0),
                "proved module stays carved"
            );
            let module_text = module.to_str().expect("utf8 module");
            let unproven_row = evidence
                .get("modules_skipped")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .any(|row| {
                    row.get("name").and_then(|n| n.as_str()) == Some(module_text)
                        && row
                            .get("reason")
                            .and_then(|r| r.as_str())
                            .is_some_and(|r| r.contains("unproven"))
                });
            assert!(!unproven_row, "proved module files no unproven gap");
            return;
        } else {
            // Unproved branch (witness Pending under load): windows are
            // absent, never a non-empty list, and the verdict names the
            // missing proof exactly — gap plus restored count.
            assert_eq!(
                record.get("unobserved_windows"),
                None,
                "unproved windows absent: {}",
                serde_json::to_string_pretty(record).unwrap_or_default()
            );
            let allowed: std::collections::BTreeSet<&str> = [
                "semantic_unverified_slots",
                "interface_selection",
                "modules_skipped",
                "discovery_uncorroborated",
            ]
            .into_iter()
            .collect();
            assert!(
                causes.iter().all(|cause| allowed.contains(cause.as_str())),
                "only the named causes may remain: {causes:?}"
            );
            assert!(causes.contains("modules_skipped"), "{causes:?}");
            assert!(causes.contains("discovery_uncorroborated"), "{causes:?}");
            assert_eq!(
                evidence
                    .get("discovery_uncorroborated")
                    .and_then(|v| v.as_u64()),
                Some(1),
                "unproved module restores its count"
            );
            let skipped = evidence
                .get("modules_skipped")
                .and_then(|v| v.as_array())
                .expect("modules_skipped array");
            let module_text = module.to_str().expect("utf8 module");
            assert!(
                skipped.iter().any(|row| {
                    row.get("name").and_then(|n| n.as_str()) == Some(module_text)
                        && row
                            .get("reason")
                            .and_then(|r| r.as_str())
                            .is_some_and(|r| r.contains("unproven"))
                }),
                "named gap for the listed path: {skipped:?}"
            );
            assert!(
                attempt < PROOF_ATTEMPTS,
                "system witness proof never landed in {PROOF_ATTEMPTS} attempts; \
             proof-failure causes must never pass this cell"
            );
        }
    }
}

#[test]
#[ignore = "privileged: module-only profile --system unlisted-provider twin"]
fn privileged_profile_system_module_only_unlisted_zero_records() {
    let dir = tempfile::tempdir().expect("cell dir");
    let listed = unique_provider_copy(dir.path());
    let unlisted = unique_provider_copy(dir.path());
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    let go = dir.path().join("go");
    let ledger_path = dir.path().join("ledger.txt");
    let listed_ledger_path = dir.path().join("listed-ledger.txt");
    let out = dir.path().join("out.json");
    let args = vec![
        "profile".to_string(),
        "--system".to_string(),
        "--module-only".to_string(),
        listed.to_str().expect("utf8 listed").to_string(),
        "--duration".to_string(),
        "8".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
    ];
    let mut capture = spawn_capture(&args, None);
    let saw_mode = wait_ready(&mut capture);
    assert!(saw_mode, "startup stderr names the module-only mode");
    // Both workload processes are born after p11scope is capturing: one
    // calls the unlisted copy, its control calls the listed one.
    let (mut listed_workload, _pid) =
        spawn_workload(&workload, &listed, &go, &listed_ledger_path, &conf, false);
    let (mut workload, _pid) =
        spawn_workload(&workload, &unlisted, &go, &ledger_path, &conf, false);
    std::fs::write(&go, b"go\n").expect("release the workloads");
    let ledger = read_expected_ledger(&ledger_path);
    assert!(
        ledger.values().sum::<u64>() > 0,
        "the workload really called the unlisted copy"
    );
    let listed_ledger = read_expected_ledger(&listed_ledger_path);
    let status = workload.wait_expect("workload");
    assert!(status.success(), "workload exits clean");
    let status = listed_workload.wait_expect("listed workload");
    assert!(status.success(), "listed workload exits clean");
    let status = capture.wait_expect("capture");
    assert!(status.success(), "capture exits clean");
    let profile: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read profile"))
            .expect("profile is JSON");
    let evidence = profile.get("evidence").expect("evidence object");
    assert_eq!(
        evidence
            .get("discovery_mode")
            .and_then(|mode| mode.as_str()),
        Some("module-only")
    );
    assert_eq!(evidence.get("scan_ms").and_then(|ms| ms.as_u64()), Some(0));
    let modules = evidence
        .get("discovery")
        .and_then(|discovery| discovery.as_array())
        .expect("evidence.discovery array");
    let unlisted_text = unlisted.to_str().expect("utf8 unlisted");
    assert!(
        modules
            .iter()
            .all(|record| record.get("path").and_then(|p| p.as_str()) != Some(unlisted_text)),
        "zero records for the unlisted copy: {:?}",
        modules
            .iter()
            .map(|record| record.get("path"))
            .collect::<Vec<_>>()
    );
    let listed_record = module_record(&profile, &listed);
    assert_eq!(
        listed_record.get("sources"),
        Some(&serde_json::json!(["prearm"])),
        "pinned-only record: {}",
        serde_json::to_string_pretty(listed_record).unwrap_or_default()
    );
    assert_exact_counts(
        &function_calls(&profile, record_sha256(listed_record)),
        &listed_ledger,
    );
}

#[test]
#[ignore = "privileged: module-only run positive cell"]
fn privileged_run_module_only_exact_counts() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = unique_provider_copy(dir.path());
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    // The owned child runs as the invoker, not as root: its ledger and
    // token files live in a world-accessible work dir (the report
    // itself stays in the trusted cell dir). The cell root itself
    // allows traversal (never listing) so the demoted child reaches
    // the workload, module, config and work dir under a private
    // TMPDIR (the CI cell runner points TMPDIR at a root-only dir).
    let work = dir.path().join("work");
    std::fs::create_dir(&work).expect("work dir");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o711))
            .expect("traverse cell dir");
        std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o777))
            .expect("open work dir");
        let mut stack = vec![dir.path().join("tokens")];
        while let Some(current) = stack.pop() {
            let is_dir = current.is_dir();
            std::fs::set_permissions(
                &current,
                std::fs::Permissions::from_mode(if is_dir { 0o777 } else { 0o666 }),
            )
            .expect("open token path");
            if is_dir {
                for entry in std::fs::read_dir(&current).expect("read token dir") {
                    stack.push(entry.expect("token entry").path());
                }
            }
        }
    }
    let go = work.join("go");
    let ledger_path = work.join("ledger.txt");
    let out = dir.path().join("out.json");
    // GO pre-created: the owned workload runs the moment the barrier
    // releases it, after the listed file pinned and attached.
    std::fs::write(&go, b"go\n").expect("pre-create GO");
    let args = vec![
        "run".to_string(),
        "--module-only".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
        workload.to_str().expect("utf8 workload").to_string(),
        module.to_str().expect("utf8 module").to_string(),
        go.to_str().expect("utf8 go").to_string(),
        ledger_path.to_str().expect("utf8 ledger").to_string(),
        ITERS.to_string(),
    ];
    let mut capture = spawn_capture(&args, Some(&conf));
    let status = capture.wait_expect("run capture");
    assert!(
        status.success(),
        "run exits clean: {status:?}; stderr: {}",
        capture.read_available()
    );
    let ledger = read_expected_ledger(&ledger_path);
    let profile: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read profile"))
            .expect("profile is JSON");
    assert_module_only_evidence(&profile, "PARTIAL");
    assert_exact_verdict_causes(
        &profile,
        &["semantic_unverified_slots", "interface_selection"],
    );
    assert_loader_discovery_clean(&profile);
    let record = module_record(&profile, &module);
    assert_eq!(
        record.get("sources"),
        Some(&serde_json::json!(["prearm"])),
        "pinned-only record: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_eq!(
        record.get("unobserved_windows"),
        Some(&serde_json::Value::Array(vec![])),
        "windows empty: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_exact_counts(&function_calls(&profile, record_sha256(record)), &ledger);
}

// "Every call of the library you name is counted", one cell per library and
// way of naming it: see `module_only/matrix.rs`.

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_only_getfunctionlist_module_only() {
    matrix::cell(
        "privileged_every_call_only_getfunctionlist_module_only",
        Library::OnlyGetFunctionList,
        Naming::ModuleOnly,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_only_getfunctionlist_module() {
    matrix::cell(
        "privileged_every_call_only_getfunctionlist_module",
        Library::OnlyGetFunctionList,
        Naming::Module,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_only_getfunctionlist_module_prearm() {
    matrix::cell(
        "privileged_every_call_only_getfunctionlist_module_prearm",
        Library::OnlyGetFunctionList,
        Naming::ModulePrearm,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_only_getinterface_module_only() {
    matrix::cell(
        "privileged_every_call_only_getinterface_module_only",
        Library::OnlyGetInterface,
        Naming::ModuleOnly,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_only_getinterface_module() {
    matrix::cell(
        "privileged_every_call_only_getinterface_module",
        Library::OnlyGetInterface,
        Naming::Module,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_only_getinterface_module_prearm() {
    matrix::cell(
        "privileged_every_call_only_getinterface_module_prearm",
        Library::OnlyGetInterface,
        Naming::ModulePrearm,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_only_getinterfacelist_module_only() {
    matrix::cell(
        "privileged_every_call_only_getinterfacelist_module_only",
        Library::OnlyGetInterfaceList,
        Naming::ModuleOnly,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_only_getinterfacelist_module() {
    matrix::cell(
        "privileged_every_call_only_getinterfacelist_module",
        Library::OnlyGetInterfaceList,
        Naming::Module,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_only_getinterfacelist_module_prearm() {
    matrix::cell(
        "privileged_every_call_only_getinterfacelist_module_prearm",
        Library::OnlyGetInterfaceList,
        Naming::ModulePrearm,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_only_nss_names_module_only() {
    matrix::cell(
        "privileged_every_call_only_nss_names_module_only",
        Library::OnlyNssNames,
        Naming::ModuleOnly,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_only_nss_names_module() {
    matrix::cell(
        "privileged_every_call_only_nss_names_module",
        Library::OnlyNssNames,
        Naming::Module,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_only_nss_names_module_prearm() {
    matrix::cell(
        "privileged_every_call_only_nss_names_module_prearm",
        Library::OnlyNssNames,
        Naming::ModulePrearm,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_exports_all_module_only() {
    matrix::cell(
        "privileged_every_call_exports_all_module_only",
        Library::ExportsAll,
        Naming::ModuleOnly,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_exports_all_module() {
    matrix::cell(
        "privileged_every_call_exports_all_module",
        Library::ExportsAll,
        Naming::Module,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_exports_all_module_prearm() {
    matrix::cell(
        "privileged_every_call_exports_all_module_prearm",
        Library::ExportsAll,
        Naming::ModulePrearm,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_heap_table_module_only() {
    matrix::cell(
        "privileged_every_call_heap_table_module_only",
        Library::HeapTable,
        Naming::ModuleOnly,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_heap_table_module() {
    matrix::cell(
        "privileged_every_call_heap_table_module",
        Library::HeapTable,
        Naming::Module,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_heap_table_module_prearm() {
    matrix::cell(
        "privileged_every_call_heap_table_module_prearm",
        Library::HeapTable,
        Naming::ModulePrearm,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_table_into_unlisted_module_only() {
    matrix::cell(
        "privileged_every_call_table_into_unlisted_module_only",
        Library::TableIntoUnlisted,
        Naming::ModuleOnly,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_table_into_unlisted_module() {
    matrix::cell(
        "privileged_every_call_table_into_unlisted_module",
        Library::TableIntoUnlisted,
        Naming::Module,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_table_into_unlisted_module_prearm() {
    matrix::cell(
        "privileged_every_call_table_into_unlisted_module_prearm",
        Library::TableIntoUnlisted,
        Naming::ModulePrearm,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_softhsm_module_only() {
    matrix::cell(
        "privileged_every_call_softhsm_module_only",
        Library::SoftHsm,
        Naming::ModuleOnly,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_softhsm_module() {
    matrix::cell(
        "privileged_every_call_softhsm_module",
        Library::SoftHsm,
        Naming::Module,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_softhsm_module_prearm() {
    matrix::cell(
        "privileged_every_call_softhsm_module_prearm",
        Library::SoftHsm,
        Naming::ModulePrearm,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_nss_softokn_module_only() {
    matrix::cell(
        "privileged_every_call_nss_softokn_module_only",
        Library::NssSoftokn,
        Naming::ModuleOnly,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_nss_softokn_module() {
    matrix::cell(
        "privileged_every_call_nss_softokn_module",
        Library::NssSoftokn,
        Naming::Module,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_nss_softokn_module_prearm() {
    matrix::cell(
        "privileged_every_call_nss_softokn_module_prearm",
        Library::NssSoftokn,
        Naming::ModulePrearm,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_opensc_module_only() {
    matrix::cell(
        "privileged_every_call_opensc_module_only",
        Library::OpenSc,
        Naming::ModuleOnly,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_opensc_module() {
    matrix::cell(
        "privileged_every_call_opensc_module",
        Library::OpenSc,
        Naming::Module,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_opensc_module_prearm() {
    matrix::cell(
        "privileged_every_call_opensc_module_prearm",
        Library::OpenSc,
        Naming::ModulePrearm,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_p11_kit_proxy_module_only() {
    matrix::cell(
        "privileged_every_call_p11_kit_proxy_module_only",
        Library::P11KitProxy,
        Naming::ModuleOnly,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_p11_kit_proxy_module() {
    matrix::cell(
        "privileged_every_call_p11_kit_proxy_module",
        Library::P11KitProxy,
        Naming::Module,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_p11_kit_proxy_module_prearm() {
    matrix::cell(
        "privileged_every_call_p11_kit_proxy_module_prearm",
        Library::P11KitProxy,
        Naming::ModulePrearm,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_kryoptic_module_only() {
    matrix::cell(
        "privileged_every_call_kryoptic_module_only",
        Library::Kryoptic,
        Naming::ModuleOnly,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_kryoptic_module() {
    matrix::cell(
        "privileged_every_call_kryoptic_module",
        Library::Kryoptic,
        Naming::Module,
    );
}

#[test]
#[ignore = "privileged: every call of the named library is counted"]
fn privileged_every_call_kryoptic_module_prearm() {
    matrix::cell(
        "privileged_every_call_kryoptic_module_prearm",
        Library::Kryoptic,
        Naming::ModulePrearm,
    );
}
