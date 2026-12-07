//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Reader contract tests use complete producer-shaped inputs and real files.

use super::input::*;
use crate::fixture_guard::DieWithParent as _;
use serde_json::{Value, json};
use std::sync::LazyLock;
use std::{fs, os::unix::fs::MetadataExt};

// Runtime reads, not `include_bytes!` (depcheck cannot map manifest-concat
// data includes; same bytes, read once).
static FIXTURE: LazyLock<Vec<u8>> = LazyLock::new(|| {
    read_fixture(
        "tests/fixtures/inventory-diff/scan-current.json",
        "scan-current.json",
    )
});

fn read_fixture(rel: &str, what: &str) -> Vec<u8> {
    std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|error| panic!("read {what} fixture: {error}"))
}

fn fixture() -> Value {
    serde_json::from_slice(&FIXTURE).unwrap()
}
fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}
fn rejected(value: &Value, field: &str) {
    let error = parse_snapshot(&bytes(value)).unwrap_err().to_string();
    assert!(error.contains(field), "expected {field:?}, got {error:?}");
}

#[test]
fn current_fixture_resolves_nonempty_evidence() {
    let snapshot = parse_snapshot(&FIXTURE).unwrap();
    assert_eq!(snapshot.scope, "pid:4242");
    assert_eq!(
        (
            snapshot.callers.len(),
            snapshot.modules.len(),
            snapshot.edges.len(),
            snapshot.gaps.len()
        ),
        (1, 1, 1, 1)
    );
    assert_eq!((snapshot.edges[0].caller, snapshot.edges[0].module), (0, 0));
    assert_eq!(snapshot.callers[0].start_time, Some(1000));
    assert_eq!(
        snapshot.modules[0].sha256.as_deref(),
        Some("d392738570eaab6fcc9aa561001275faf4c774e2bba7f47745b15a388f17f0a2")
    );
}

#[test]
fn actual_current_producer_is_accepted() {
    use crate::discovery::{
        caller_registry::RegistryLimits,
        inventory_workload::{Harness, ScaleSpec},
    };
    let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
    harness.stage_scale(&ScaleSpec {
        name: "reader",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 4242,
    });
    harness.commit();
    let mut document = harness.render();
    document["modules"][0]["identity"]["sha256"] =
        fixture()["modules"][0]["identity"]["sha256"].clone();
    let snapshot = parse_snapshot(&bytes(&document)).unwrap();
    assert_eq!(
        (
            snapshot.callers.len(),
            snapshot.modules.len(),
            snapshot.edges.len()
        ),
        (1, 1, 1)
    );
}

fn semantic_document() -> Value {
    let mut v = fixture();
    v["edges"][0]["semantics"] = json!("observed");
    v["edges"][0]["mechanisms"] = json!([{"mechanism":2147483664u64,"mechanism_hex":"0x80000010","name":null,"operations":["sign"],"calls":3,"errors":1,"last_seen_ns":190,"evidence":{"functions":["C_SignInit","C_Sign"],"returns":[{"rv":2147483651u64,"rv_hex":"0x80000003","name":null}],"truncated":false}}]);
    v["edges"][0]["operations"] = json!({"calls":3,"started":1,"completed":0,"cancelled":0,"failed":1,"unknown":0,"orphans":0,"dropped":0,"last_seen_ns":190,"active":[{"category":"sign","state":"in_progress","count":1}],"evidence":{"state_reconciliations":0,"session_cancel_ambiguities":0,"session_cancel_unknown_flags":0,"operation_state_imports":0,"auth_state_ambiguities":0,"semantic_capture_failures":0,"async_duplicates":0,"async_evictions":0,"unmatched_closes":0}});
    v
}

#[test]
fn present_semantic_details_retain_availability_and_validate_fields() {
    let v = semantic_document();
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    assert_eq!(snapshot.edges[0].semantics.raw, "observed");
    assert!(snapshot.edges[0].mechanisms.is_some());
    assert!(snapshot.edges[0].operations.is_some());
    for path in [
        "/edges/0/mechanisms/0/mechanism",
        "/edges/0/mechanisms/0/errors",
        "/edges/0/mechanisms/0/evidence/returns/0/rv",
        "/edges/0/operations/completed",
        "/edges/0/operations/active/0/count",
        "/edges/0/operations/evidence/unmatched_closes",
    ] {
        let mut bad = v.clone();
        *bad.pointer_mut(path).unwrap() = json!("bad");
        rejected(&bad, path.rsplit('/').next().unwrap());
    }
    let mut unknown = v;
    unknown["edges"][0]["operations"]["active"][0]["state"] = json!("future_state");
    assert!(
        !parse_snapshot(&bytes(&unknown)).unwrap().edges[0]
            .operations
            .as_ref()
            .unwrap()
            .active[0]
            .state
            .known
    );
}

#[test]
fn unknown_additive_payloads_are_bounded_and_discarded() {
    let mut v = fixture();
    v["extra_secret"] = json!({"payload":"must not leave reader"});
    v["callers"][0]["extra_secret"] = json!(["must not leave reader"]);
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    let retained = serde_json::to_string(&snapshot).unwrap();
    assert!(!retained.contains("extra_secret"));
    assert!(!retained.contains("must not leave reader"));
}

#[test]
fn legacy_additions_are_optional() {
    for path in [
        "/pid_namespace",
        "/observation/native_witnesses",
        "/modules/0/admission/history",
        "/edges/0/mapping/evidence",
        "/edges/0/entries/coverage",
        "/gaps/0/repeats",
        "/budgets/inventory_endpoints",
        "/budgets/inventory_attach_modules",
        "/budgets/native_preadmission",
        "/edges/0/mechanisms",
        "/edges/0/operations",
        "/budgets/inventory_endpoints/refused",
    ] {
        let mut v = fixture();
        let (parent, key) = path.rsplit_once('/').unwrap();
        v.pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(key);
        let snapshot = parse_snapshot(&bytes(&v)).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!((snapshot.edges[0].caller, snapshot.edges[0].module), (0, 0));
        assert_eq!(snapshot.gaps[0].repeats, 1);
        if path.ends_with("coverage") {
            assert!(snapshot.edges[0].coverage.is_none());
        }
    }
}

#[test]
fn unknown_labels_stay_unknown() {
    let mut v = fixture();
    v["modules"][0]["admission"]["state"] = json!("future_admission");
    v["edges"][0]["entries"]["coverage"]["state"] = json!("future_coverage");
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    assert_eq!(snapshot.modules[0].admission.state.raw, "future_admission");
    assert!(!snapshot.modules[0].admission.state.known);
    let coverage = snapshot.edges[0].coverage.as_ref().unwrap();
    assert_eq!(coverage.state.raw, "future_coverage");
    assert!(!coverage.state.known);
}

#[test]
fn unknown_clock_and_start_time_units_are_not_reinterpreted() {
    let mut v = fixture();
    v["clock"]["basis"] = json!("future_clock");
    v["clock"]["unit"] = json!("future_unit");
    v["callers"][0]["start_time_unit"] = json!("future_start_unit");
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    assert_eq!(snapshot.callers[0].start_time, Some(1000));
    assert!(
        snapshot
            .limitations
            .contains(&"unknown_clock_basis".to_owned())
    );
    assert!(
        snapshot
            .limitations
            .contains(&"unknown_clock_unit".to_owned())
    );
    assert!(
        snapshot
            .limitations
            .contains(&"unknown_start_time_unit".to_owned())
    );
}

#[test]
fn native_additions_are_validated_when_present() {
    let mut v = fixture();
    v["observation"]["lane"] = json!("native");
    v["observation"]["settlement"] = json!("unsettled");
    v["observation"]["retirement"] = json!("closed");
    v["observation"]["attach"] =
        json!({"selection":"auto","mechanism":"uprobe-multi","fallback":null,"scope_filter":null});
    v["observation"]["lifecycle"] =
        json!({"records":2,"ring_loss":1,"malformed":0,"failed_quanta":0,"recovery_rescans":1});
    v["modules"][0]["unbound_use"] =
        json!({"first_ns":123,"rows":1,"reasons":{"no_live_caller":1},"entries":5});
    v["budgets"]["native_preadmission"] = json!({"limit":4096,"occupied":1,"refused":0,"pruned":0});
    assert!(parse_snapshot(&bytes(&v)).is_ok());
    for path in [
        "/observation/lane",
        "/observation/settlement",
        "/observation/retirement",
        "/observation/attach",
        "/observation/lifecycle",
        "/modules/0/unbound_use",
    ] {
        let mut absent = v.clone();
        let (parent, key) = path.rsplit_once('/').unwrap();
        absent
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(key);
        assert!(parse_snapshot(&bytes(&absent)).is_ok(), "{path}");
        let mut wrong = v.clone();
        *wrong.pointer_mut(path).unwrap() = json!(false);
        rejected(&wrong, path.rsplit('/').next().unwrap());
    }
    for path in [
        "/observation/lifecycle/ring_loss",
        "/observation/native_witnesses/rows",
        "/modules/0/unbound_use/rows",
        "/modules/0/unbound_use/entries",
        "/budgets/native_preadmission/pruned",
    ] {
        let mut wrong = v.clone();
        *wrong.pointer_mut(path).unwrap() = json!("bad");
        rejected(&wrong, path.rsplit('/').next().unwrap());
    }
}

fn departed_fixture() -> serde_json::Value {
    json!({
        "first_ns": 100, "callers": 2, "edges": 3,
        "entries": {
            "count": 144, "saturated": 1, "first_min_ns": 101, "last_max_ns": 202,
            "in_flight": 0, "logical": 100, "forwarding": 44,
            "observation": {"observed": 3},
            "coverage": {
                "counted": 2, "witnessed": 1, "watched_no_use": 0,
                "lossy": 0, "pid_exit": 0, "unknown": {},
                "since_min_ns": 101, "until_max_ns": null, "first_min_ns": 150,
            },
        },
        "mapping": {
            "state": {"mapped": 0, "ended": 3, "uncertain": 0},
            "evidence": {"deep_scan": 3, "maps_match": 0},
            "interruptions": 1, "first_min_ns": 101, "last_max_ns": 202,
            "reasons": {"process exited (pid names no live process)": 3},
            "reasons_overflow": 0,
        },
        "semantics": {"labels": {"observed": 2, "unknown (count-only slot)": 1}},
        "mechanisms": [{
            "mechanism": 13, "mechanism_hex": "0xd", "name": "CKM_RSA_PKCS_PSS",
            "operations": ["sign"], "calls": 10, "errors": 1, "last_seen_ns": 202,
            "evidence": {
                "functions": ["C_Sign", "C_SignInit"],
                "returns": [{"rv": 0, "rv_hex": "0x0", "name": "CKR_OK"}],
                "truncated": false,
            },
        }],
        "mechanisms_overflow": {"mechs": 0, "calls": 0, "errors": 0},
        "operations": {
            "calls": 10, "started": 5, "completed": 4, "cancelled": 0,
            "failed": 1, "unknown": 2, "orphans": 0, "dropped": 0,
            "last_seen_ns": 202, "active": [],
            "evidence": {"state_reconciliations": 1, "async_duplicates": 2},
            "settled_machines": 1, "settled_pending": 0,
            "settled_detached": 0, "settled_open": 0,
            "settled_active": [{"category": "sign", "state": "started", "count": 1}],
            "settled_active_overflow": 0,
        },
        "instances": {
            "folded": 1, "observed": 0, "uncertain": 0, "retired": 1,
            "settled_live": 0, "reasons": {"instance_retired": 1},
            "null_reasons": 0, "first_min_ns": 101, "last_max_ns": 202,
            "api_returns": 7, "api_returns_saturated_rows": 0,
            "historical_only_returns": 0, "lossy_rows": 0, "loss_reasons": {},
        },
        "identities": [{
            "caller": "c0", "pid": 4242, "start_time": 999, "incarnation": 0,
            "exe": {"dev": 37, "ino": 49669, "mtime_secs": 1, "mtime_nanos": 2, "path": "/usr/bin/x"},
            "authority": "scan_pinned", "lifecycle": "exited",
            "lifecycle_reason": "process exited (pid names no live process)",
            "first_seen_ns": 101, "last_seen_ns": 202,
            "exec_observed": true, "metadata_status": "historical",
        }],
        "identities_saturated": false, "identities_dropped": 0,
    })
}

#[test]
fn departed_use_is_carried_when_present() {
    let mut v = fixture();
    v["modules"][0]["departed_use"] = departed_fixture();
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    let departed = snapshot.modules[0].departed_use.as_ref().unwrap();
    assert_eq!((departed.callers, departed.edges), (2, 3));
    assert_eq!(departed.entries.count, 144);
    assert_eq!(departed.entries.logical, 100);
    assert_eq!(departed.mapping.ended, 3);
    assert_eq!(departed.mechanisms.len(), 1);
    assert_eq!(departed.mechanisms[0].calls, 10);
    assert_eq!(
        departed.mechanisms[0].functions,
        vec!["C_Sign".to_string(), "C_SignInit".to_string()]
    );
    let operations = departed.operations.as_ref().unwrap();
    assert_eq!(operations.completed, 4);
    assert_eq!(operations.settled_machines, 1);
    assert_eq!(departed.instances.folded, 1);
    assert_eq!(departed.instances.api_returns, 7);
    assert_eq!(departed.identities.len(), 1);
    assert_eq!(departed.identities[0].pid, 4242);
    assert_eq!(
        departed.identities[0].metadata_status.as_deref(),
        Some("historical")
    );
}

#[test]
fn departed_use_absent_for_old_captures() {
    let v = fixture();
    assert!(v.pointer("/modules/0/departed_use").is_none());
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    assert!(snapshot.modules[0].departed_use.is_none());
    let mut nulled = v.clone();
    nulled["modules"][0]["departed_use"] = json!(null);
    let snapshot = parse_snapshot(&bytes(&nulled)).unwrap();
    assert!(snapshot.modules[0].departed_use.is_none());
}

#[test]
fn pre_fold_detection_needs_both_markers_absent() {
    // Marker-less, the v0.7.1 shape: pre-fold.
    let v = fixture();
    assert!(v.pointer("/modules/0/departed_use").is_none());
    assert!(v.pointer("/budgets/callers/retired_with_calls").is_none());
    assert!(parse_snapshot(&bytes(&v)).unwrap().pre_fold_input);
    // Either marker alone declares a current writer: a null
    // `departed_use` key counts as present, and so does a zero
    // `retired_with_calls` counter.
    let mut nulled = v.clone();
    nulled["modules"][0]["departed_use"] = json!(null);
    assert!(!parse_snapshot(&bytes(&nulled)).unwrap().pre_fold_input);
    let mut retired = v.clone();
    retired["budgets"]["callers"]["retired_with_calls"] = json!(0);
    assert!(!parse_snapshot(&bytes(&retired)).unwrap().pre_fold_input);
    let mut both = nulled.clone();
    both["budgets"]["callers"]["retired_with_calls"] = json!(0);
    assert!(!parse_snapshot(&bytes(&both)).unwrap().pre_fold_input);
    // An empty module list alone is not pre-fold while the writer
    // marker survives.
    let mut emptied = both.clone();
    emptied["modules"] = json!([]);
    emptied["edges"] = json!([]);
    emptied["gaps"] = json!([]);
    assert!(!parse_snapshot(&bytes(&emptied)).unwrap().pre_fold_input);
}

#[test]
fn unbound_use_entries_are_carried_when_present() {
    let mut v = fixture();
    v["modules"][0]["unbound_use"] = json!({
        "first_ns": 123, "rows": 2,
        "reasons": {"no_live_caller": 2}, "entries": 744
    });
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    assert_eq!(
        snapshot.modules[0].unbound_use.as_ref().unwrap().entries,
        744
    );
}

#[test]
fn unbound_use_entries_default_to_zero_for_old_captures() {
    let mut v = fixture();
    v["modules"][0]["unbound_use"] = json!({
        "first_ns": 123, "rows": 2, "reasons": {"no_live_caller": 2}
    });
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    assert_eq!(snapshot.modules[0].unbound_use.as_ref().unwrap().entries, 0);
}

#[test]
fn unbound_use_images_are_carried_when_present() {
    let mut v = fixture();
    v["modules"][0]["unbound_use"] = json!({
        "first_ns": 123, "rows": 2,
        "reasons": {"no_live_caller": 2}, "entries": 744,
        "images": 2, "images_saturated": true
    });
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    let unbound = snapshot.modules[0].unbound_use.as_ref().unwrap();
    assert_eq!((unbound.images, unbound.images_saturated), (2, true));
}

#[test]
fn unbound_use_images_default_for_old_captures() {
    let mut v = fixture();
    v["modules"][0]["unbound_use"] = json!({
        "first_ns": 123, "rows": 2,
        "reasons": {"no_live_caller": 2}, "entries": 744
    });
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    let unbound = snapshot.modules[0].unbound_use.as_ref().unwrap();
    assert_eq!((unbound.images, unbound.images_saturated), (0, false));
}

#[test]
fn native_witness_images_are_carried_when_present() {
    let mut v = fixture();
    v["observation"]["native_witnesses"] = json!({
        "rows": 2, "bound": 0, "unbound": 2, "pending": 0, "integrity": 0,
        "unbound_reasons": {"no_live_caller": 2},
        "placement": {"edge": 0, "module": 2, "ambiguous": 0, "unresolved": 0},
        "unbound_images": 2, "unbound_images_saturated": false,
        "identity_unavailable": 3, "identity_budget_exhausted": true
    });
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    let witnesses = snapshot.observation.native_witnesses.as_ref().unwrap();
    assert_eq!(
        (
            witnesses.unbound_images,
            witnesses.unbound_images_saturated,
            witnesses.identity_unavailable,
            witnesses.identity_budget_exhausted
        ),
        (2, false, 3, true)
    );
}

#[test]
fn unbound_use_pids_are_carried_when_present() {
    let mut v = fixture();
    v["modules"][0]["unbound_use"] = json!({
        "first_ns": 123, "rows": 2,
        "reasons": {"no_live_caller": 2}, "entries": 2,
        "images": 2, "images_saturated": false,
        "pids": [{"pid_host": 9, "first_call_ns": 210},
                 {"pid_host": 11, "first_call_ns": 220}],
        "pids_dropped": 0
    });
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    let unbound = snapshot.modules[0].unbound_use.as_ref().unwrap();
    assert_eq!(
        unbound
            .pids
            .iter()
            .map(|p| (p.pid_host, p.first_call_ns))
            .collect::<Vec<_>>(),
        [(9, 210), (11, 220)]
    );
    assert_eq!(unbound.pids_dropped, 0);
}

#[test]
fn unbound_use_pids_default_for_old_captures() {
    let mut v = fixture();
    v["modules"][0]["unbound_use"] = json!({
        "first_ns": 123, "rows": 2,
        "reasons": {"no_live_caller": 2}, "entries": 2,
        "images": 2, "images_saturated": false
    });
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    let unbound = snapshot.modules[0].unbound_use.as_ref().unwrap();
    assert!(unbound.pids.is_empty());
    assert_eq!(unbound.pids_dropped, 0);
}

#[test]
fn unbound_use_executables_are_carried_when_present() {
    let mut v = fixture();
    v["modules"][0]["unbound_use"] = json!({
        "first_ns": 123, "rows": 2,
        "reasons": {"no_live_caller": 2}, "entries": 2,
        "images": 2, "images_saturated": false,
        "pids": [{"pid_host": 9, "first_call_ns": 210},
                 {"pid_host": 11, "first_call_ns": 220}],
        "pids_dropped": 0,
        "executables": [
            {"exe": "/usr/bin/tool", "dev": {"major": 0, "minor": 8}, "ino": 99, "resolution": "system_index",
             "pid_host": 9, "first_call_ns": 210, "calls_at_least": 2},
            {"exe": null, "dev": {"major": 0, "minor": 0}, "ino": 0, "resolution": "exec_record_lost",
             "pid_host": 11, "first_call_ns": 220, "calls_at_least": 1},
        ]
    });
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    let unbound = snapshot.modules[0].unbound_use.as_ref().unwrap();
    assert_eq!(unbound.executables.len(), 2);
    assert_eq!(
        unbound.executables[0],
        UnboundExe {
            exe: Some("/usr/bin/tool".to_string()),
            dev: 8,
            ino: 99,
            resolution: "system_index".to_string(),
            pid_host: 9,
            first_call_ns: 210,
            calls_at_least: 2,
        }
    );
    assert_eq!(unbound.executables[1].exe, None);
    assert_eq!(unbound.executables[1].resolution, "exec_record_lost");
}

#[test]
fn unbound_use_executables_ignore_additive_ambiguity_keys() {
    let mut v = fixture();
    v["modules"][0]["unbound_use"] = json!({
        "first_ns": 123, "rows": 1,
        "reasons": {"no_live_caller": 1}, "entries": 1,
        "images": 1, "images_saturated": false,
        "pids": [{"pid_host": 9, "first_call_ns": 210}],
        "pids_dropped": 0,
        "executables": [
            {"exe": "/snap/a/tool", "dev": {"major": 0, "minor": 82}, "ino": 257, "resolution": "scan_learned",
             "identity_ambiguous": true, "identity_candidates": ["/snap/a/tool", "/snap/b/tool"],
             "pid_host": 9, "first_call_ns": 210, "calls_at_least": 1},
        ]
    });
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    let unbound = snapshot.modules[0].unbound_use.as_ref().unwrap();
    assert_eq!(unbound.executables.len(), 1);
    assert_eq!(
        unbound.executables[0],
        UnboundExe {
            exe: Some("/snap/a/tool".to_string()),
            dev: 82,
            ino: 257,
            resolution: "scan_learned".to_string(),
            pid_host: 9,
            first_call_ns: 210,
            calls_at_least: 1,
        }
    );
}

#[test]
fn unbound_use_executables_default_for_old_captures() {
    let mut v = fixture();
    v["modules"][0]["unbound_use"] = json!({
        "first_ns": 123, "rows": 2,
        "reasons": {"no_live_caller": 2}, "entries": 2,
        "images": 2, "images_saturated": false,
        "pids": [{"pid_host": 9, "first_call_ns": 210}],
        "pids_dropped": 0
    });
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    let unbound = snapshot.modules[0].unbound_use.as_ref().unwrap();
    assert!(unbound.executables.is_empty());
}

#[test]
fn native_witness_images_default_for_old_captures() {
    let snapshot = parse_snapshot(&FIXTURE).unwrap();
    let witnesses = snapshot.observation.native_witnesses.as_ref().unwrap();
    assert_eq!(
        (
            witnesses.unbound_images,
            witnesses.unbound_images_saturated,
            witnesses.identity_unavailable,
            witnesses.identity_budget_exhausted
        ),
        (0, false, 0, false)
    );
}

#[test]
fn invalid_references_fail() {
    for (row, field) in [
        ("callers", "caller id"),
        ("modules", "module id"),
        ("edges", "edge pair"),
    ] {
        let mut v = fixture();
        let duplicate = v[row][0].clone();
        v[row].as_array_mut().unwrap().push(duplicate);
        rejected(&v, field);
    }
    for (row, key) in [
        ("edges", "caller"),
        ("edges", "module"),
        ("gaps", "caller"),
        ("gaps", "module"),
    ] {
        let mut v = fixture();
        v[row][0][key] = json!("absent");
        rejected(&v, key);
    }
}

#[test]
fn original_fields_are_required_and_wrong_types_are_rejected() {
    for path in [
        "/scope",
        "/clock",
        "/observation",
        "/budgets",
        "/callers",
        "/modules",
        "/edges",
        "/gaps",
        "/gaps_suppressed",
        "/callers/0/start_time",
        "/callers/0/image/exe",
        "/modules/0/identity/sha256",
        "/edges/0/semantics",
        "/edges/0/mapping/reason",
        "/gaps/0/budget",
    ] {
        let mut v = fixture();
        let (parent, key) = path.rsplit_once('/').unwrap();
        v.pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(key);
        rejected(&v, key);
    }
    for path in [
        "/pid_namespace",
        "/observation/native_witnesses",
        "/modules/0/admission/history",
        "/edges/0/mapping/evidence",
        "/edges/0/entries/coverage",
        "/gaps/0/repeats",
        "/budgets/inventory_endpoints",
        "/budgets/inventory_attach_modules",
        "/budgets/native_preadmission",
        "/edges/0/mechanisms",
        "/edges/0/operations",
        "/budgets/inventory_endpoints/refused",
    ] {
        let mut v = fixture();
        *v.pointer_mut(path).unwrap() = json!(false);
        rejected(&v, path.rsplit('/').next().unwrap());
    }
}

#[test]
fn digest_normalization_and_nullable_identities() {
    let mut v = fixture();
    v["modules"][0]["identity"]["sha256"] = json!("AB".repeat(32));
    v["callers"][0]["start_time"] = Value::Null;
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    assert_eq!(
        snapshot.modules[0].sha256.as_deref(),
        Some("abababababababababababababababababababababababababababababababab")
    );
    assert_eq!(snapshot.callers[0].start_time, None);
    for digest in [
        "abc...",
        "g000000000000000000000000000000000000000000000000000000000000000",
        "a",
    ] {
        v["modules"][0]["identity"]["sha256"] = json!(digest);
        rejected(&v, "sha256");
    }
}

#[test]
fn numeric_types_and_overflow_are_errors() {
    for bad in [json!(-1), json!(1.5), json!("1"), json!(true)] {
        let mut v = fixture();
        v["edges"][0]["entries"]["count"] = bad;
        rejected(&v, "count");
    }
    let raw = String::from_utf8(bytes(&fixture())).unwrap().replacen(
        "\"count\":0",
        "\"count\":18446744073709551616",
        1,
    );
    assert!(
        parse_snapshot(raw.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("count")
    );
    let mut v = fixture();
    v["callers"][0]["pid"] = json!(4294967296u64);
    rejected(&v, "pid");
    v = fixture();
    v["gaps"][0]["repeats"] = json!(0);
    rejected(&v, "repeats");
}

#[test]
fn wrong_schema_refusal_names_the_found_schema_and_the_cbom_command() {
    for schema in ["p11scope/observed-profile/v3", "p11scope/inventory/v9"] {
        let mut v = fixture();
        v["schema"] = json!(schema);
        let error = parse_snapshot(&bytes(&v)).unwrap_err().to_string();
        assert!(error.contains("unsupported schema"), "{error}");
        assert!(error.contains(schema), "{error}");
        assert!(error.contains("inventory cbom"), "{error}");
    }
    // A hostile-length schema id is named briefly, never in full.
    let mut v = fixture();
    v["schema"] = json!("p11scope/".to_string() + &"x".repeat(16_000));
    let error = parse_snapshot(&bytes(&v)).unwrap_err().to_string();
    assert!(error.contains("unsupported schema"), "{error}");
    assert!(error.contains("truncated"), "{error}");
    assert!(error.len() < 1024, "{error}");
    // Controls escape exactly once: no doubled backslashes.
    let mut v = fixture();
    v["schema"] = json!("p11scope/inventory/v1\ninjected");
    let error = parse_snapshot(&bytes(&v)).unwrap_err().to_string();
    assert!(error.contains("\\n"), "{error}");
    assert!(!error.contains("\\\\n"), "{error}");
}

/// A null `departed_use` key plus a zero `retired_with_calls`
/// counter declare a current writer (see
/// `pre_fold_detection_needs_both_markers_absent`).
fn current_era(value: &mut Value) {
    value["modules"][0]["departed_use"] = json!(null);
    value["budgets"]["callers"]["retired_with_calls"] = json!(0);
}

/// Real v0.7.1 captures (official release binary). See
/// `tests/fixtures/upgrade/README.md` for provenance.
static PROFILE071: LazyLock<Vec<u8>> = LazyLock::new(|| {
    read_fixture(
        "tests/fixtures/upgrade/v071-observed-profile-signer.json",
        "v071-observed-profile-signer.json",
    )
});
static METRICS071: LazyLock<Vec<u8>> = LazyLock::new(|| {
    read_fixture(
        "tests/fixtures/upgrade/v071-observed-metrics.json",
        "v071-observed-metrics.json",
    )
});

#[test]
fn real_v071_profile_and_metrics_refuse_before_section_parsing() {
    // Real non-inventory files carry no `callers`/`modules` arrays at
    // all, so a named-schema refusal proves the schema check fires
    // before section parsing (a schema-swapped inventory cannot).
    for (bytes, schema, name) in [
        (
            PROFILE071.as_slice(),
            "p11scope/observed-profile/v3",
            "profile",
        ),
        (
            METRICS071.as_slice(),
            "p11scope/observed-profile/v3-metrics",
            "metrics",
        ),
    ] {
        let document: Value = serde_json::from_slice(bytes).unwrap();
        assert!(document.get("callers").is_none(), "{name} has no callers");
        assert!(document.get("modules").is_none(), "{name} has no modules");
        let error = parse_snapshot(bytes).unwrap_err().to_string();
        assert!(error.contains("unsupported schema"), "{name}: {error}");
        assert!(error.contains(schema), "{name}: {error}");
    }
    let error = parse_snapshot(&PROFILE071).unwrap_err().to_string();
    assert!(error.contains("inventory cbom"), "{error}");
    // Metrics output converts nowhere: the remedy names captures, not cbom.
    let error = parse_snapshot(&METRICS071).unwrap_err().to_string();
    assert!(
        error.contains("capture an inventory for each side instead"),
        "{error}"
    );
    assert!(!error.contains("inventory cbom"), "{error}");
}

#[test]
fn dangling_gap_caller_links_drop_only_in_current_era() {
    // A current-era gap may name a caller id whose live row folded
    // away; the gap (with its pid, subject and reason) survives, only
    // the link drops, and the drop counts.
    let mut v = fixture();
    current_era(&mut v);
    v["gaps"][0]["caller"] = json!("c99");
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    assert!(!snapshot.pre_fold_input);
    assert!(snapshot.gaps[0].caller.is_none());
    assert_eq!(snapshot.gaps[0].module, Some(0));
    assert_eq!(snapshot.gap_links_dropped, 1);
    assert_eq!(
        snapshot.gaps[0].subject,
        v["gaps"][0]["subject"].as_str().unwrap()
    );
    // A resolved link never counts as dropped.
    let mut v = fixture();
    current_era(&mut v);
    assert_eq!(parse_snapshot(&bytes(&v)).unwrap().gap_links_dropped, 0);
    // Two dangling caller labels count twice.
    let mut v = fixture();
    current_era(&mut v);
    let mut extra = v["gaps"][0].clone();
    extra["caller"] = json!("c98");
    v["gaps"][0]["caller"] = json!("c99");
    v["gaps"].as_array_mut().unwrap().push(extra);
    let snapshot = parse_snapshot(&bytes(&v)).unwrap();
    assert_eq!(snapshot.gap_links_dropped, 2);
}

#[test]
fn dangling_gap_module_labels_stay_strict() {
    // Module rows never fold: an `m` label — on either link — in a
    // current-era file is corruption, not a folded caller.
    for (pointer, field) in [("/gaps/0/caller", "caller"), ("/gaps/0/module", "module")] {
        let mut v = fixture();
        current_era(&mut v);
        *v.pointer_mut(pointer).unwrap() = json!("m99");
        rejected(&v, field);
    }
    // Malformed links still refuse.
    let mut v = fixture();
    current_era(&mut v);
    v["gaps"][0]["caller"] = json!(42);
    rejected(&v, "caller");
}

#[test]
fn pre_fold_dangling_gap_links_stay_strict() {
    // The marker-less pre-fold shape never folded, so even a
    // `c`-shaped dangling link refuses exactly as 0.7.1 refused it.
    let v = fixture();
    assert!(parse_snapshot(&bytes(&v)).unwrap().pre_fold_input);
    let mut v = v.clone();
    v["gaps"][0]["caller"] = json!("c99");
    rejected(&v, "caller");
}

#[test]
fn dangling_edge_links_stay_strict() {
    // Edges define the compared groups: their links always resolve.
    let mut v = fixture();
    v["edges"][0]["caller"] = json!("c99");
    rejected(&v, "caller");
    let mut v = fixture();
    v["edges"][0]["module"] = json!("m99");
    rejected(&v, "module");
}

#[test]
fn dispatch_and_json_syntax_are_strict() {
    rejected(&json!([]), "root");
    let mut v = fixture();
    v["schema"] = json!("p11scope/profile/v3");
    rejected(&v, "schema");
    for raw in [
        b"{} {}".as_slice(),
        b"{\"schema\":1,\"schema\":2}",
        b"{\"unknown\":{\"x\":1,\"x\":2}}",
    ] {
        assert!(parse_snapshot(raw).is_err());
    }
    assert!(parse_snapshot(b"\xff").is_err());
    let raw = String::from_utf8(bytes(&fixture())).unwrap();
    let duplicate = raw.replacen("\"scope\":", "\"scope\":\"duplicate\",\"scope\":", 1);
    assert!(
        parse_snapshot(duplicate.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("duplicate key")
    );
}

#[test]
fn byte_and_row_bounds_include_exact_boundary() {
    let raw = bytes(&fixture());
    let mut limits = InputLimits {
        bytes: raw.len(),
        rows: 4,
        ..InputLimits::default()
    };
    assert!(parse_with_limits(&raw, limits).is_ok());
    limits.bytes -= 1;
    assert!(
        parse_with_limits(&raw, limits)
            .unwrap_err()
            .to_string()
            .contains("byte limit")
    );
    limits.bytes = raw.len();
    limits.rows = 3;
    assert!(
        parse_with_limits(&raw, limits)
            .unwrap_err()
            .to_string()
            .contains("row limit")
    );
}

#[test]
fn decoded_string_and_key_bounds_cover_unknown_fields() {
    for (key, value) in [("extra", json!("éééé")), ("éééé", json!(0))] {
        let mut v = fixture();
        v[key] = value;
        // Core labels are longer, so use an independent unknown field just at
        // the fixture's largest decoded string boundary.
        let largest = 64;
        v[key] = if key == "extra" {
            json!("é".repeat(largest / 2))
        } else {
            json!(0)
        };
        if key != "extra" {
            v.as_object_mut().unwrap().remove(key);
            v["é".repeat(largest / 2)] = json!(0);
        }
        let limits = InputLimits {
            string_bytes: largest,
            ..InputLimits::default()
        };
        assert!(parse_with_limits(&bytes(&v), limits).is_ok());
        if key == "extra" {
            v[key] = json!("é".repeat(largest / 2) + "x");
        } else {
            v["é".repeat(largest / 2) + "x"] = json!(0);
        }
        assert!(
            parse_with_limits(&bytes(&v), limits)
                .unwrap_err()
                .to_string()
                .contains("string limit")
        );
    }
}

fn nodes(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(nodes).sum::<usize>(),
        Value::Object(m) => 1 + m.iter().map(|(_, v)| 1 + nodes(v)).sum::<usize>(),
        _ => 1,
    }
}

#[test]
fn total_values_and_keys_are_bounded_in_unknown_subtrees() {
    let mut v = fixture();
    v["extra"] = json!({"a":[null,true,1,{"b":"x"}]});
    let total = nodes(&v);
    let mut limits = InputLimits {
        nodes: total,
        ..InputLimits::default()
    };
    assert!(parse_with_limits(&bytes(&v), limits).is_ok());
    limits.nodes -= 1;
    assert!(
        parse_with_limits(&bytes(&v), limits)
            .unwrap_err()
            .to_string()
            .contains("node limit")
    );
}

#[test]
fn depth_is_bounded_for_unknown_arrays_and_objects() {
    for object in [false, true] {
        let mut value = json!(0);
        for _ in 0..7 {
            value = if object {
                json!({"x":value})
            } else {
                json!([value])
            };
        }
        let mut v = fixture();
        v["extra"] = value;
        let mut limits = InputLimits {
            depth: 9,
            ..InputLimits::default()
        };
        assert!(parse_with_limits(&bytes(&v), limits).is_ok());
        limits.depth = 8;
        assert!(
            parse_with_limits(&bytes(&v), limits)
                .unwrap_err()
                .to_string()
                .contains("depth limit")
        );
    }
}

#[test]
fn rustsec_2026_0650_probe_is_a_typed_refusal() {
    // The advisory's nested-RawValue shape must not crash the offline
    // reader: the shared bounds refuse it before any deep tree exists.
    let probe = rustsec_2026_0650_probe(400);
    let error = parse_snapshot(probe.as_bytes()).unwrap_err().to_string();
    assert!(
        error.contains("inventory") && error.contains("limit"),
        "typed inventory refusal, got {error:?}"
    );
    // Plain deep brackets hit the default depth bound the same way.
    let brackets = format!("{}1{}", "[".repeat(10_000), "]".repeat(10_000));
    let error = parse_snapshot(brackets.as_bytes()).unwrap_err().to_string();
    assert!(error.contains("depth limit"), "{error:?}");
}

#[test]
fn regular_symlink_preserves_open_descriptor() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input");
    fs::write(&path, FIXTURE.as_slice()).unwrap();
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&path, &alias).unwrap();
    let loaded = read_snapshot(&alias).unwrap();
    let original = loaded.source.metadata().unwrap();
    assert_eq!(loaded.snapshot.scope, "pid:4242");
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"replacement").unwrap();
    assert_ne!((original.dev(), original.ino()), {
        let m = fs::metadata(&path).unwrap();
        (m.dev(), m.ino())
    });
    assert_eq!(loaded.source.metadata().unwrap().ino(), original.ino());
}

#[test]
fn fifo_without_writer_is_rejected_promptly() {
    use std::{
        ffi::CString,
        os::unix::ffi::OsStrExt,
        time::{Duration, Instant},
    };
    const CHILD: &str = "P11SCOPE_DIFF_FIFO_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        struct Owned(std::process::Child);
        impl Drop for Owned {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = Owned(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "inventory_diff::input_tests::fifo_without_writer_is_rejected_promptly",
                    "--nocapture",
                ])
                .env(CHILD, &path)
                .die_with_parent()
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert!(status.success(), "FIFO child failed: {status}");
                return;
            }
            assert!(Instant::now() < deadline, "FIFO open hung without a writer");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let path = std::path::PathBuf::from(std::env::var_os(CHILD).unwrap());
    let start = Instant::now();
    let error = read_snapshot(&path).unwrap_err().to_string();
    assert!(error.contains("regular file"), "{error}");
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn bytes_read_bound_ignores_a_readers_original_size() {
    use std::io::{Cursor, Read};
    // The second source becomes available only after the first is exhausted;
    // no cached metadata length can decide whether it fits.
    let source = Cursor::new(b"first").chain(Cursor::new(b"grown"));
    assert_eq!(read_bounded(source, 10).unwrap(), b"firstgrown");
    let source = Cursor::new(b"first").chain(Cursor::new(b"grown!"));
    assert!(
        read_bounded(source, 10)
            .unwrap_err()
            .to_string()
            .contains("byte limit")
    );
    assert!(
        read_bounded(Cursor::new(b""), usize::MAX)
            .unwrap_err()
            .to_string()
            .contains("byte limit overflow")
    );
}

#[test]
fn oversized_regular_file_and_directory_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large");
    fs::write(&path, FIXTURE.as_slice()).unwrap();
    let limits = InputLimits {
        bytes: FIXTURE.len() - 1,
        ..InputLimits::default()
    };
    assert!(
        read_with_limits(&path, limits)
            .unwrap_err()
            .to_string()
            .contains("byte limit")
    );
    assert!(
        read_snapshot(dir.path())
            .unwrap_err()
            .to_string()
            .contains("regular file")
    );
}

#[test]
fn cgroup_native_filter_is_a_known_label_with_nonempty_evidence() {
    let mut document = fixture();
    document["scope"] = json!("cgroup:/sys/fs/cgroup/owned.scope");
    document["observation"]["lane"] = json!("native");
    document["observation"]["attach"] = json!({
        "selection": "auto", "mechanism": "uprobe-multi",
        "fallback": null, "scope_filter": "bpf-cgroup"
    });
    let snapshot = parse_snapshot(&bytes(&document)).unwrap();
    assert_eq!(
        (
            snapshot.callers.len(),
            snapshot.modules.len(),
            snapshot.edges.len()
        ),
        (1, 1, 1)
    );
    let filter = snapshot
        .observation
        .attach
        .as_ref()
        .unwrap()
        .scope_filter
        .as_ref()
        .unwrap();
    assert_eq!(filter.raw, "bpf-cgroup");
    assert!(
        filter.known,
        "the current producer's cgroup filter must be recognized"
    );
}

#[test]
fn cgroup_membership_uncertainty_is_a_known_label_with_nonempty_evidence() {
    let mut document = fixture();
    document["scope"] = json!("cgroup:/sys/fs/cgroup/owned.scope");
    document["edges"][0]["entries"]["coverage"]["state"] = json!("unknown");
    document["edges"][0]["entries"]["coverage"]["reason"] = json!("scope_membership_unproven");
    let snapshot = parse_snapshot(&bytes(&document)).unwrap();
    assert_eq!(
        (
            snapshot.callers.len(),
            snapshot.modules.len(),
            snapshot.edges.len()
        ),
        (1, 1, 1)
    );
    let coverage = snapshot.edges[0].coverage.as_ref().unwrap();
    let reason = coverage.reason.as_ref().unwrap();
    assert_eq!(coverage.state.raw, "unknown");
    assert_eq!(reason.raw, "scope_membership_unproven");
    assert!(
        reason.known,
        "the current producer's finite cgroup uncertainty must be recognized"
    );
}

#[test]
fn instance_s1_additive_arrays_still_obey_parser_limits() {
    let mut v = fixture();
    v["instances"] = json!([{"id":"i0"}]);
    v["semantic_edges"] = json!([{"instance":"i0","extra":[null,true,1]}]);
    let raw = bytes(&v);
    let mut limits = InputLimits {
        bytes: raw.len(),
        nodes: nodes(&v),
        ..InputLimits::default()
    };
    assert!(parse_with_limits(&raw, limits).is_ok());
    limits.nodes -= 1;
    assert!(
        parse_with_limits(&raw, limits)
            .unwrap_err()
            .to_string()
            .contains("node limit")
    );
    limits.nodes = nodes(&v);
    limits.bytes -= 1;
    assert!(
        parse_with_limits(&raw, limits)
            .unwrap_err()
            .to_string()
            .contains("byte limit")
    );
    let mut deep = json!(0);
    for _ in 0..12 {
        deep = json!([deep]);
    }
    v["semantic_edges"] = deep;
    assert!(
        parse_with_limits(
            &bytes(&v),
            InputLimits {
                depth: 9,
                ..InputLimits::default()
            }
        )
        .unwrap_err()
        .to_string()
        .contains("depth limit")
    );
}

#[test]
fn native_semantic_resource_additive_budget_limits_and_refusal() {
    let mut v = fixture();
    v["budgets"]["instance_semantic_resources"] = json!({
        "limit_bytes": 67108864, "charged_bytes": 1074691,
        "peak_charged_bytes": 1079000, "refused": 1,
        "occupancy": {
            "open_bindings": 1, "active_machines": 1, "pending_calls": 0, "detached_calls": 1,
            "mechanisms": 1, "operation_categories": 1, "provenance_functions": 2,
            "provenance_function_bytes": 16, "provenance_function_capacity_bytes": 16,
            "provenance_returns": 1, "async_function_bytes": 19, "async_function_capacity_bytes": 19,
            "origin_vectors": 1, "origin_elements": 2, "origin_capacity_elements": 4,
        }
    });
    v["gaps"][0]["budget"] = json!({
        "resource": "semantic_resource", "limit": 67108864, "requested": 67109376
    });
    let raw = bytes(&v);
    let mut limits = InputLimits {
        bytes: raw.len(),
        nodes: nodes(&v),
        ..InputLimits::default()
    };
    let parsed = parse_with_limits(&raw, limits).unwrap();
    assert_eq!(
        (
            parsed.callers.len(),
            parsed.modules.len(),
            parsed.edges.len()
        ),
        (1, 1, 1)
    );
    let refusal = parsed.gaps[0].budget.as_ref().unwrap();
    assert_eq!(
        (&*refusal.resource, refusal.limit, refusal.requested),
        ("semantic_resource", 67108864, 67109376)
    );
    limits.nodes -= 1;
    assert!(
        parse_with_limits(&raw, limits)
            .unwrap_err()
            .to_string()
            .contains("node limit")
    );
    limits.nodes = nodes(&v);
    limits.bytes -= 1;
    assert!(
        parse_with_limits(&raw, limits)
            .unwrap_err()
            .to_string()
            .contains("byte limit")
    );
    let mut deep = json!(0);
    for _ in 0..12 {
        deep = json!([deep]);
    }
    v["budgets"]["instance_semantic_resources"]["occupancy"]["future"] = deep;
    assert!(
        parse_with_limits(
            &bytes(&v),
            InputLimits {
                depth: 9,
                ..InputLimits::default()
            }
        )
        .unwrap_err()
        .to_string()
        .contains("depth limit")
    );
}

// Hostile-input regressions: truncated, mutated and non-UTF-8 documents must
// be refused or parse to internally consistent snapshots. Fixed seed recorded
// so a failure reproduces.
const HOSTILE_MUTATION_SEED: u64 = 0xC2E1_F00D_0000_0008;
const HOSTILE_MUTATIONS: usize = 2000;

fn hostile_xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn assert_snapshot_consistent(snapshot: &Snapshot, context: &str) {
    assert!(!snapshot.scope.is_empty(), "{context}: empty scope");
    for edge in &snapshot.edges {
        assert!(
            edge.caller < snapshot.callers.len() && edge.module < snapshot.modules.len(),
            "{context}: edge ({}, {}) outside {} callers x {} modules",
            edge.caller,
            edge.module,
            snapshot.callers.len(),
            snapshot.modules.len()
        );
    }
    for gap in &snapshot.gaps {
        assert!(
            gap.caller
                .is_none_or(|caller| caller < snapshot.callers.len())
                && gap
                    .module
                    .is_none_or(|module| module < snapshot.modules.len()),
            "{context}: gap references outside the snapshot"
        );
    }
}

#[test]
fn hostile_truncation_at_every_byte_boundary_is_refused_or_consistent() {
    let mut refused = 0usize;
    let mut accepted = 0usize;
    for len in 0..FIXTURE.len() {
        match parse_snapshot(&FIXTURE[..len]) {
            Ok(snapshot) => {
                accepted += 1;
                assert_snapshot_consistent(&snapshot, &format!("prefix {len}"));
            }
            Err(_) => refused += 1,
        }
    }
    assert_snapshot_consistent(&parse_snapshot(&FIXTURE).unwrap(), "full fixture");
    assert!(refused > 0, "truncations must usually refuse");
    assert_eq!(refused + accepted, FIXTURE.len());
}

#[test]
fn hostile_seeded_mutations_are_refused_or_consistent() {
    // Small limits keep the loop fast and exercise every bound path.
    let limits = InputLimits {
        bytes: 65_536,
        rows: 5_000,
        string_bytes: 512,
        depth: 16,
        nodes: 50_000,
    };
    assert_snapshot_consistent(
        &parse_with_limits(&FIXTURE, limits).expect("fixture must fit the small limits"),
        "small-limit fixture",
    );
    let mut rng = HOSTILE_MUTATION_SEED;
    let mut refused = 0usize;
    let mut accepted = 0usize;
    for iteration in 0..HOSTILE_MUTATIONS {
        let flips = 1 + (hostile_xorshift(&mut rng) % 8) as usize;
        let mut candidate = FIXTURE.to_vec();
        for _ in 0..flips {
            let offset = (hostile_xorshift(&mut rng) % candidate.len() as u64) as usize;
            candidate[offset] = (hostile_xorshift(&mut rng) % 256) as u8;
        }
        match parse_with_limits(&candidate, limits) {
            Ok(snapshot) => {
                accepted += 1;
                assert_snapshot_consistent(&snapshot, &format!("mutation {iteration}"));
            }
            Err(error) => {
                refused += 1;
                assert!(!error.to_string().is_empty(), "mutation {iteration}");
            }
        }
    }
    assert_eq!(refused + accepted, HOSTILE_MUTATIONS);
    assert!(
        refused > accepted,
        "mutations must usually break the document (refused {refused}, accepted {accepted})"
    );
}

#[test]
fn hostile_non_utf8_and_control_paths_are_refused_or_exact() {
    for bytes in [
        b"\xff\xfe\x00\x01".as_slice(),
        b"{\xff\xfe}",
        &FIXTURE
            .iter()
            .chain(b"\xff".iter())
            .copied()
            .collect::<Vec<u8>>(),
    ] {
        assert!(parse_snapshot(bytes).is_err(), "non-UTF-8 must be refused");
    }
    // Control bytes in path-ish fields parse only when the value survives
    // byte-exact (modulo JSON string escaping, which is lossless).
    let hostile = "/tmp/\u{1}esc\u{1b}[2J\u{7f}.so";
    let encoded = serde_json::to_string(hostile).unwrap();
    let escaped = encoded.trim_matches('"');
    for pointer in ["/modules/0/paths/0", "/gaps/0/subject", "/gaps/0/reason"] {
        let mut value = fixture();
        if value.pointer(pointer).is_none() {
            continue;
        }
        *value.pointer_mut(pointer).unwrap() = json!(hostile);
        if let Ok(snapshot) = parse_snapshot(&bytes(&value)) {
            assert_snapshot_consistent(&snapshot, pointer);
            let rendered = serde_json::to_string(&snapshot).unwrap();
            assert!(
                rendered.contains(escaped),
                "{pointer}: hostile path must round-trip exactly"
            );
        }
    }
}
