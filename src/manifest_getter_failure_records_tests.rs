//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tests for `manifest_getter_failure_records` (split for the size
//! ratchet; wired via `#[path]`).

use super::*;
use serde_json::json;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-getter-records-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn judged<'a>(
    report: &'a Value,
    done: &'a str,
    manifest: &'a Path,
    log: &'a Path,
    keep_dir: &'a Path,
) -> JudgedCell<'a> {
    JudgedCell {
        tag: "cgroup",
        report,
        done,
        manifest,
        log,
        keep_dir,
        reads: None,
    }
}

fn mismatch(check: &'static str, want: Value, got: Value) -> Mismatch {
    Mismatch {
        check,
        want,
        got,
        rules: None,
        message: format!("{check} mismatch"),
    }
}

/// An owned staged cell: manifest/log files plus the judged
/// report and ledger, cleaned up on drop.
struct StagedCell {
    scratch: PathBuf,
    tag: &'static str,
    report: Value,
    done: String,
    manifest: PathBuf,
    log: PathBuf,
    keep: PathBuf,
}

impl StagedCell {
    fn stage(name: &str, tag: &'static str, report: Value, done: &str) -> Self {
        let scratch = scratch(name);
        let manifest = scratch.join("getters.json");
        let log = scratch.join("observer.log");
        std::fs::write(&manifest, "manifest-bytes").expect("manifest");
        std::fs::write(&log, "log-bytes").expect("log");
        let keep = scratch.join("keep");
        Self {
            scratch,
            tag,
            report,
            done: done.to_string(),
            manifest,
            log,
            keep,
        }
    }

    fn judged(&self) -> JudgedCell<'_> {
        JudgedCell {
            tag: self.tag,
            report: &self.report,
            done: &self.done,
            manifest: &self.manifest,
            log: &self.log,
            keep_dir: &self.keep,
            reads: None,
        }
    }
}

impl Drop for StagedCell {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.scratch);
    }
}

#[test]
fn failure_record_counts_mismatch_carries_want_got_and_rules() {
    let report = json!({
        "functions": [
            {"names": ["C_Initialize"], "calls": 49},
            {"names": ["C_GetSlotList"], "calls": 25},
        ],
        "evidence": {"completeness": "PARTIAL"},
    });
    let cell = judged(
        &report,
        "DONE C_Initialize=50 C_GetSlotList=25",
        Path::new("/m"),
        Path::new("/l"),
        Path::new("/k"),
    );
    let mismatch = Mismatch {
        check: "counts",
        want: json!({"C_GetSlotList": 25, "C_Initialize": 50}),
        got: json!({"C_GetSlotList": 25, "C_Initialize": 49}),
        rules: Some(json!({
            "C_GetSlotList": {"exact": true, "uncounted": false},
            "C_Initialize": {"exact": true, "uncounted": false},
        })),
        message: "C_Initialize: the report counted 49, the program made 50".into(),
    };
    assert_eq!(
        failure_record(&cell, &mismatch),
        json!({
            "cell": "manifest_getter",
            "tag": "cgroup",
            "check": "counts",
            "want": {"C_GetSlotList": 25, "C_Initialize": 50},
            "got": {"C_GetSlotList": 25, "C_Initialize": 49},
            "rules": {
                "C_GetSlotList": {"exact": true, "uncounted": false},
                "C_Initialize": {"exact": true, "uncounted": false},
            },
            "ledger": "DONE C_Initialize=50 C_GetSlotList=25",
            "judged": {
                "functions": [
                    {"names": ["C_Initialize"], "calls": 49},
                    {"names": ["C_GetSlotList"], "calls": 25},
                ],
                "evidence": {"completeness": "PARTIAL"},
            },
        })
    );
}

#[test]
fn failure_record_tolerates_a_malformed_report() {
    let report = json!({"nope": 1});
    let cell = judged(
        &report,
        "DONE C_A=1",
        Path::new("/m"),
        Path::new("/l"),
        Path::new("/k"),
    );
    let record = failure_record(
        &cell,
        &mismatch("counts-malformed", Value::Null, Value::Null),
    );
    assert_eq!(record["check"], json!("counts-malformed"));
    assert_eq!(record["want"], Value::Null);
    assert_eq!(record["got"], Value::Null);
    assert_eq!(record["rules"], Value::Null);
    assert_eq!(
        record["judged"],
        json!({"functions": Value::Null, "evidence": Value::Null})
    );
}

#[test]
fn keep_dir_from_uses_the_runner_evidence_dir() {
    let dir = keep_dir_from("cgroup", |name| match name {
        "P11SCOPE_TYPED_FAILURE_PATH" => {
            Some(OsString::from("/out/evidence/7-cgroup/typed-failure.json"))
        }
        _ => None,
    });
    assert_eq!(dir, PathBuf::from("/out/evidence/7-cgroup"));
}

#[test]
fn keep_dir_from_falls_back_without_a_runner() {
    let dir = keep_dir_from("keep-probe", |_| None);
    assert_eq!(
        dir,
        std::env::temp_dir().join(format!(
            "p11scope-getter-cell-keep-probe-{}",
            std::process::id()
        ))
    );
    assert!(!dir.exists(), "resolution must not touch the filesystem");
}

#[test]
fn keep_dir_from_ignores_a_parentless_sidecar() {
    let dir = keep_dir_from("cgroup", |_| Some(OsString::from("typed-failure.json")));
    assert_eq!(
        dir,
        std::env::temp_dir().join(format!(
            "p11scope-getter-cell-cgroup-{}",
            std::process::id()
        ))
    );
}

#[test]
fn keep_dir_from_ignores_an_empty_sidecar() {
    let dir = keep_dir_from("cgroup", |_| Some(OsString::from("")));
    assert_eq!(
        dir,
        std::env::temp_dir().join(format!(
            "p11scope-getter-cell-cgroup-{}",
            std::process::id()
        ))
    );
}

#[test]
fn write_kept_files_lands_four_artifacts() {
    let scratch = scratch("write");
    let manifest = scratch.join("getters.json");
    let log = scratch.join("observer.log");
    std::fs::write(&manifest, "manifest-bytes").expect("manifest");
    std::fs::write(&log, "log-bytes").expect("log");
    let keep = scratch.join("keep");
    let record = json!({"check": "counts"});
    let report = json!({"functions": [], "evidence": {}});
    let files =
        write_kept_files(&keep, "cgroup", &record, &report, &manifest, &log).expect("write");
    assert_eq!(
        files,
        vec![
            keep.join("getter-cgroup-failure.json"),
            keep.join("getter-cgroup-profile.json"),
            keep.join("getter-cgroup-manifest.json"),
            keep.join("getter-cgroup-observer.log"),
        ]
    );
    assert_eq!(
        std::fs::read_to_string(&files[0]).expect("failure"),
        serde_json::to_string_pretty(&record).expect("pretty") + "\n"
    );
    assert_eq!(
        std::fs::read_to_string(&files[1]).expect("profile"),
        serde_json::to_string_pretty(&report).expect("pretty") + "\n"
    );
    assert_eq!(
        std::fs::read(&files[2]).expect("manifest"),
        b"manifest-bytes"
    );
    assert_eq!(std::fs::read(&files[3]).expect("log"), b"log-bytes");
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn write_kept_files_refuses_without_a_writable_dir() {
    let scratch = scratch("write-err");
    let blocker = scratch.join("blocker");
    std::fs::write(&blocker, "x").expect("blocker");
    let out = write_kept_files(
        &blocker,
        "cgroup",
        &json!({}),
        &json!({}),
        &blocker,
        &blocker,
    );
    assert!(out.is_err(), "a file is not a keep dir");
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn failure_print_block_names_check_kept_and_record() {
    let record = json!({"check": "counts", "want": 2});
    let outcome = KeptOutcome {
        dir: PathBuf::from("/k"),
        files: vec![PathBuf::from("/k/a"), PathBuf::from("/k/b")],
        error: None,
    };
    assert_eq!(
        failure_print_block(
            "cgroup",
            &mismatch("counts", Value::Null, Value::Null),
            &outcome,
            &record
        ),
        format!(
            "GETTER_CELL cgroup FAILURE check=counts\n\
                 GETTER_CELL cgroup KEPT /k/a /k/b\n\
                 {}",
            serde_json::to_string_pretty(&record).expect("pretty")
        )
    );
}

#[test]
fn failure_print_block_names_a_failed_keep() {
    let record = json!({"check": "counts"});
    let outcome = KeptOutcome {
        dir: PathBuf::from("/k"),
        files: Vec::new(),
        error: Some("disk is full".into()),
    };
    let block = failure_print_block(
        "cgroup",
        &mismatch("counts", Value::Null, Value::Null),
        &outcome,
        &record,
    );
    assert!(
        block.starts_with("GETTER_CELL cgroup FAILURE check=counts\n"),
        "{block}"
    );
    assert!(
        block.contains("GETTER_CELL cgroup KEEP_FAILED disk is full\n"),
        "{block}"
    );
    assert!(
        block.ends_with(&serde_json::to_string_pretty(&record).expect("pretty")),
        "{block}"
    );
}

#[test]
fn kept_summary_names_the_dir_or_the_error() {
    let kept = KeptOutcome {
        dir: PathBuf::from("/k"),
        files: Vec::new(),
        error: None,
    };
    assert_eq!(kept_summary(&kept), "kept /k");
    let failed = KeptOutcome {
        dir: PathBuf::from("/k"),
        files: Vec::new(),
        error: Some("disk is full".into()),
    };
    assert_eq!(kept_summary(&failed), "keep failed: disk is full");
}

#[test]
fn check_counts_pass_writes_nothing() {
    let staged = StagedCell::stage(
        "counts-pass",
        "cgroup",
        json!({
            "functions": [
                {"names": ["C_Initialize"], "calls": 50},
                {"names": ["C_GetSlotList"], "calls": 25},
            ],
            "evidence": {},
        }),
        "DONE C_Initialize=50 C_GetSlotList=25",
    );
    check_counts(&staged.judged(), |_| (true, false)).expect("pass");
    assert!(!staged.keep.exists(), "a pass keeps nothing");
}

#[test]
fn check_counts_mismatch_keeps_typed_records() {
    let staged = StagedCell::stage(
        "counts-fail",
        "cgroup",
        json!({
            "functions": [
                {"names": ["C_Initialize"], "calls": 49},
                {"names": ["C_GetSlotList"], "calls": 25},
            ],
            "evidence": {"completeness": "PARTIAL"},
        }),
        "DONE C_Initialize=50 C_GetSlotList=25",
    );
    let error = check_counts(&staged.judged(), |_| (true, false)).expect_err("49 != 50");
    let message = format!("{error:#}");
    assert!(message.contains("C_Initialize"), "{message}");
    assert!(message.contains("49"), "{message}");
    assert!(message.contains("50"), "{message}");
    assert!(
        message.contains(&staged.keep.display().to_string()),
        "{message}"
    );
    let record: Value = serde_json::from_str(
        &std::fs::read_to_string(staged.keep.join("getter-cgroup-failure.json")).expect("kept"),
    )
    .expect("json");
    assert_eq!(record["check"], json!("counts"));
    assert_eq!(
        record["want"],
        json!({"C_GetSlotList": 25, "C_Initialize": 50})
    );
    assert_eq!(
        record["got"],
        json!({"C_GetSlotList": 25, "C_Initialize": 49})
    );
    assert_eq!(
        record["rules"],
        json!({
            "C_GetSlotList": {"exact": true, "uncounted": false},
            "C_Initialize": {"exact": true, "uncounted": false},
        })
    );
    assert_eq!(
        record["ledger"],
        json!("DONE C_Initialize=50 C_GetSlotList=25")
    );
    assert_eq!(record["judged"]["functions"], staged.report["functions"]);
}

#[test]
fn check_counts_window_shortfall_passes_and_prefetch_zero_is_exact() {
    // A table call inside the attach window may fall short, and a
    // prefetching program's getters ran before the capture: both
    // pass without keeping anything.
    let staged = StagedCell::stage(
        "counts-window",
        "window",
        json!({
            "functions": [{"names": ["C_Initialize"], "calls": 40}],
            "evidence": {},
        }),
        "DONE C_Initialize=50",
    );
    check_counts(&staged.judged(), |_| (false, false)).expect("a window shortfall passes");
    assert!(!staged.keep.exists(), "a pass keeps nothing");
    // A prefetching program called its getters before the
    // capture: the report must hold none of those calls.
    let report = json!({"functions": [], "evidence": {}});
    let cell = JudgedCell {
        tag: "prefetch",
        report: &report,
        done: "DONE C_GetFunctionList=5",
        manifest: &staged.manifest,
        log: &staged.log,
        keep_dir: &staged.keep,
        reads: None,
    };
    check_counts(&cell, |_| (true, true)).expect("prefetch getters read zero");
    assert!(!staged.keep.exists(), "a pass keeps nothing");
}

#[test]
fn check_counts_malformed_report_keeps_raw_records() {
    let staged = StagedCell::stage(
        "counts-malformed",
        "cgroup",
        json!({"functions": "nope"}),
        "DONE C_A=1",
    );
    let error = check_counts(&staged.judged(), |_| (true, false)).expect_err("malformed");
    assert!(format!("{error:#}").contains("functions"), "{error:#}");
    let record: Value = serde_json::from_str(
        &std::fs::read_to_string(staged.keep.join("getter-cgroup-failure.json")).expect("kept"),
    )
    .expect("json");
    assert_eq!(record["check"], json!("counts-malformed"));
    assert_eq!(record["judged"]["functions"], json!("nope"));
}

fn pinned_cgroup_evidence() -> Value {
    json!({
        "completeness": "PARTIAL",
        "verdict_detail": "concrete_gap",
        "unprotected_live_windows": 1,
        "gap_classes": {
            "observation": {
                "causes": ["skipped", "unprotected_live_windows", "multi_rebuild_gaps"],
                "status": "lossy",
            },
        },
        "skipped": [
            {"name": "discovery subject", "reason": "discovery unavailable"},
            {"name": "discovery subject", "reason": "static probes detached and exact pairs reattached"},
        ],
    })
}

fn check_cgroup_evidence(cell: &JudgedCell) -> Result<()> {
    check_evidence(
        cell,
        &["skipped", "multi_rebuild_gaps"],
        &[
            "discovery unavailable",
            "static probes detached and exact pairs reattached",
        ],
    )
}

#[test]
fn check_evidence_pass_writes_nothing() {
    let staged = StagedCell::stage(
        "evidence-pass",
        "cgroup",
        json!({"functions": [], "evidence": pinned_cgroup_evidence()}),
        "DONE C_A=1",
    );
    check_cgroup_evidence(&staged.judged()).expect("pass");
    assert!(!staged.keep.exists(), "a pass keeps nothing");
}

#[test]
fn check_evidence_duplicate_skip_keeps_typed_records() {
    // The 0.8.0 main-push shape: a duplicate discovery-unavailable
    // skip, 3 rows vs the pinned 2.
    let mut evidence = pinned_cgroup_evidence();
    evidence["skipped"]
        .as_array_mut()
        .expect("skipped")
        .push(json!({
            "name": "discovery subject",
            "reason": "discovery unavailable",
        }));
    let staged = StagedCell::stage(
        "evidence-skip",
        "cgroup",
        json!({"functions": [], "evidence": evidence}),
        "DONE C_A=1",
    );
    let error = check_cgroup_evidence(&staged.judged()).expect_err("3 skips vs 2");
    assert!(format!("{error:#}").contains("not exactly"), "{error:#}");
    let record: Value = serde_json::from_str(
        &std::fs::read_to_string(staged.keep.join("getter-cgroup-failure.json")).expect("kept"),
    )
    .expect("json");
    assert_eq!(record["check"], json!("evidence-skipped"));
    assert_eq!(
        record["want"],
        json!([
            "discovery unavailable",
            "static probes detached and exact pairs reattached",
        ])
    );
    assert_eq!(
        record["got"],
        json!([
            "discovery unavailable",
            "discovery unavailable",
            "static probes detached and exact pairs reattached",
        ])
    );
}

#[test]
fn check_evidence_extra_cause_keeps_typed_records() {
    let mut evidence = pinned_cgroup_evidence();
    evidence["gap_classes"]["observation"]["causes"]
        .as_array_mut()
        .expect("causes")
        .push(json!("zzz_new_cause"));
    let staged = StagedCell::stage(
        "evidence-cause",
        "cgroup",
        json!({"functions": [], "evidence": evidence}),
        "DONE C_A=1",
    );
    let error = check_cgroup_evidence(&staged.judged()).expect_err("extra cause");
    assert!(format!("{error:#}").contains("zzz_new_cause"), "{error:#}");
    let record: Value = serde_json::from_str(
        &std::fs::read_to_string(staged.keep.join("getter-cgroup-failure.json")).expect("kept"),
    )
    .expect("json");
    assert_eq!(record["check"], json!("evidence-observation-causes"));
    assert_eq!(
        record["got"],
        json!([
            "multi_rebuild_gaps",
            "skipped",
            "unprotected_live_windows",
            "zzz_new_cause",
        ])
    );
}

#[test]
fn check_evidence_malformed_keeps_raw_records() {
    let staged = StagedCell::stage(
        "evidence-malformed",
        "cgroup",
        json!({"functions": [], "evidence": "nope"}),
        "DONE C_A=1",
    );
    check_evidence(&staged.judged(), &[], &[]).expect_err("malformed");
    let record: Value = serde_json::from_str(
        &std::fs::read_to_string(staged.keep.join("getter-cgroup-failure.json")).expect("kept"),
    )
    .expect("json");
    assert_eq!(record["check"], json!("evidence-malformed"));
    assert_eq!(record["judged"]["evidence"], json!("nope"));
}

fn retire_shape_fixture() -> serde_json::Map<String, Value> {
    json!({
        "completeness": "PARTIAL",
        "verdict_detail": "concrete_gap",
        "gap_classes": {
            "observation": {
                "causes": ["skipped", "multi_rebuild_gaps", "unprotected_live_windows"],
                "status": "lossy",
            },
            "open_calls": 0,
        },
        "unprotected_live_windows": 1,
        "skipped": [
            {"name": "discovery subject", "reason": "discovery unavailable"},
            {"name": "discovery subject", "reason": "static probes detached and exact pairs reattached"},
        ],
        "coverage_retired_slots": 0,
    })
    .as_object()
    .cloned()
    .expect("object")
}

fn retire_shape_full_retire() -> serde_json::Map<String, Value> {
    let mut evidence = retire_shape_fixture();
    evidence["gap_classes"]["observation"]["causes"] = json!([
        "skipped",
        "coverage_retired_slots",
        "multi_rebuild_gaps",
        "unprotected_live_windows",
    ]);
    evidence["skipped"] = json!([
        {"name": "counting coverage", "reason": crate::records::skip::COVERAGE_RETIRED_REASON},
        {"name": "discovery subject", "reason": "discovery unavailable"},
        {"name": "discovery subject", "reason": "static probes detached and exact pairs reattached"},
    ]);
    evidence["coverage_retired_slots"] = json!(2);
    evidence
}

const CGROUP_CAUSES: &[&str] = &["skipped", "multi_rebuild_gaps"];
const CGROUP_SKIPS: &[&str] = &[
    "discovery unavailable",
    "static probes detached and exact pairs reattached",
];

#[test]
fn retire_shape_pinned() {
    assert_eq!(
        retire_shape(&retire_shape_fixture(), CGROUP_CAUSES, CGROUP_SKIPS),
        RetireShape::Pinned
    );
}

#[test]
fn retire_shape_vacuous_retire() {
    assert_eq!(
        retire_shape(&retire_shape_full_retire(), CGROUP_CAUSES, CGROUP_SKIPS),
        RetireShape::VacuousRetire
    );
}

#[test]
fn retire_shape_counter_not_two_is_other() {
    for counter in [json!(1), json!(3), Value::Null] {
        let mut evidence = retire_shape_full_retire();
        if counter.is_null() {
            evidence.remove("coverage_retired_slots");
        } else {
            evidence["coverage_retired_slots"] = counter;
        }
        assert_eq!(
            retire_shape(&evidence, CGROUP_CAUSES, CGROUP_SKIPS),
            RetireShape::Other,
            "counter must be exactly two, got {}",
            evidence
                .get("coverage_retired_slots")
                .cloned()
                .unwrap_or(Value::Null)
        );
    }
}

#[test]
fn retire_shape_open_call_is_other() {
    let mut evidence = retire_shape_full_retire();
    evidence["gap_classes"]["open_calls"] = json!(1);
    assert_eq!(
        retire_shape(&evidence, CGROUP_CAUSES, CGROUP_SKIPS),
        RetireShape::Other
    );
    let mut evidence = retire_shape_full_retire();
    evidence["gap_classes"]
        .as_object_mut()
        .expect("classes")
        .remove("open_calls");
    assert_eq!(
        retire_shape(&evidence, CGROUP_CAUSES, CGROUP_SKIPS),
        RetireShape::Other
    );
}

#[test]
fn retire_shape_live_windows_not_one_is_other() {
    let mut evidence = retire_shape_full_retire();
    evidence["unprotected_live_windows"] = json!(2);
    assert_eq!(
        retire_shape(&evidence, CGROUP_CAUSES, CGROUP_SKIPS),
        RetireShape::Other
    );
}

#[test]
fn retire_shape_complete_or_other_detail_is_other() {
    let mut evidence = retire_shape_full_retire();
    evidence["completeness"] = json!("COMPLETE");
    assert_eq!(
        retire_shape(&evidence, CGROUP_CAUSES, CGROUP_SKIPS),
        RetireShape::Other
    );
    let mut evidence = retire_shape_full_retire();
    evidence["verdict_detail"] = json!("unverified");
    assert_eq!(
        retire_shape(&evidence, CGROUP_CAUSES, CGROUP_SKIPS),
        RetireShape::Other
    );
}

#[test]
fn retire_shape_second_drift_is_other() {
    let mut evidence = retire_shape_full_retire();
    evidence["gap_classes"]["observation"]["causes"] = json!([
        "skipped",
        "coverage_retired_slots",
        "multi_rebuild_gaps",
        "semantic_capture_failures",
        "unprotected_live_windows",
    ]);
    assert_eq!(
        retire_shape(&evidence, CGROUP_CAUSES, CGROUP_SKIPS),
        RetireShape::Other
    );
    let mut evidence = retire_shape_full_retire();
    evidence["skipped"] = json!([
        {"name": "counting coverage", "reason": crate::records::skip::COVERAGE_RETIRED_REASON},
        {"name": "discovery subject", "reason": "discovery unavailable"},
        {"name": "discovery subject", "reason": "static probes detached and exact pairs reattached"},
        {"name": "discovery subject", "reason": "discovery unavailable"},
    ]);
    assert_eq!(
        retire_shape(&evidence, CGROUP_CAUSES, CGROUP_SKIPS),
        RetireShape::Other
    );
}

#[test]
fn retire_shape_truncated_row_is_other() {
    let mut evidence = retire_shape_full_retire();
    evidence["skipped"][0]["reason"] = json!("counting probes were retired mid-capture");
    assert_eq!(
        retire_shape(&evidence, CGROUP_CAUSES, CGROUP_SKIPS),
        RetireShape::Other
    );
}

#[test]
fn retire_shape_cause_without_row_is_other() {
    let mut evidence = retire_shape_full_retire();
    evidence["skipped"] = json!([
        {"name": "discovery subject", "reason": "discovery unavailable"},
        {"name": "discovery subject", "reason": "static probes detached and exact pairs reattached"},
    ]);
    assert_eq!(
        retire_shape(&evidence, CGROUP_CAUSES, CGROUP_SKIPS),
        RetireShape::Other
    );
}

#[test]
fn retire_shape_row_without_cause_is_other() {
    let mut evidence = retire_shape_full_retire();
    evidence["gap_classes"]["observation"]["causes"] =
        json!(["skipped", "multi_rebuild_gaps", "unprotected_live_windows",]);
    assert_eq!(
        retire_shape(&evidence, CGROUP_CAUSES, CGROUP_SKIPS),
        RetireShape::Other
    );
}

fn retire_staged(name: &str, evidence: serde_json::Map<String, Value>) -> StagedCell {
    StagedCell::stage(
        name,
        "cgroup",
        json!({"functions": [], "evidence": Value::Object(evidence)}),
        "DONE C_Initialize=50",
    )
}

#[test]
fn check_evidence_with_retire_pinned_passes() {
    let staged = retire_staged("retire-pinned", retire_shape_fixture());
    check_evidence_with_retire(&staged.judged(), CGROUP_CAUSES, CGROUP_SKIPS).expect("pinned");
}

#[test]
fn check_evidence_with_retire_pinned_counter_drift_fails() {
    let mut evidence = retire_shape_fixture();
    evidence["coverage_retired_slots"] = json!(2);
    let staged = retire_staged("retire-pinned-drift", evidence);
    let error = check_evidence_with_retire(&staged.judged(), CGROUP_CAUSES, CGROUP_SKIPS)
        .expect_err("pinned shape with a nonzero counter must fail");
    let message = format!("{error:#}");
    assert!(message.contains("nonzero retire counter"), "{message}");
    let record: Value = serde_json::from_str(
        &std::fs::read_to_string(staged.keep.join("getter-cgroup-failure.json")).expect("kept"),
    )
    .expect("json");
    assert_eq!(record["check"], json!("evidence-retired-counter"));
    assert_eq!(record["want"], json!(0));
    assert_eq!(record["got"], json!(2));
}

#[test]
fn check_evidence_with_retire_vacuous_retire_passes() {
    let staged = retire_staged("retire-accept", retire_shape_full_retire());
    check_evidence_with_retire(&staged.judged(), CGROUP_CAUSES, CGROUP_SKIPS).expect("accept");
    assert!(
        !staged.keep.join("getter-cgroup-failure.json").exists(),
        "an accept keeps no failure records"
    );
}

#[test]
fn check_evidence_with_retire_open_call_fails() {
    let mut evidence = retire_shape_full_retire();
    evidence["gap_classes"]["open_calls"] = json!(1);
    let staged = retire_staged("retire-open", evidence);
    let error = check_evidence_with_retire(&staged.judged(), CGROUP_CAUSES, CGROUP_SKIPS)
        .expect_err("a retire with an open call must fail");
    let message = format!("{error:#}");
    assert!(
        message.contains("observation causes are not exactly"),
        "{message}"
    );
    let record: Value = serde_json::from_str(
        &std::fs::read_to_string(staged.keep.join("getter-cgroup-failure.json")).expect("kept"),
    )
    .expect("json");
    assert_eq!(record["check"], json!("evidence-observation-causes"));
}

#[test]
fn check_evidence_with_retire_wrong_counter_fails() {
    let mut evidence = retire_shape_full_retire();
    evidence["coverage_retired_slots"] = json!(1);
    let staged = retire_staged("retire-counter", evidence);
    check_evidence_with_retire(&staged.judged(), CGROUP_CAUSES, CGROUP_SKIPS)
        .expect_err("a retire with counter 1 must fail");
    let record: Value = serde_json::from_str(
        &std::fs::read_to_string(staged.keep.join("getter-cgroup-failure.json")).expect("kept"),
    )
    .expect("json");
    assert_eq!(record["check"], json!("evidence-observation-causes"));
}

#[test]
fn report_check_failure_is_best_effort_on_an_unwritable_dir() {
    let scratch = scratch("report-err");
    let blocker = scratch.join("blocker");
    std::fs::write(&blocker, "x").expect("blocker");
    let report = json!({"functions": [], "evidence": {}});
    let cell = JudgedCell {
        tag: "cgroup",
        report: &report,
        done: "DONE C_A=1",
        manifest: &blocker,
        log: &blocker,
        keep_dir: &blocker,
        reads: None,
    };
    let outcome = report_check_failure(&cell, &mismatch("counts", Value::Null, Value::Null));
    assert!(outcome.files.is_empty(), "nothing landed");
    assert!(outcome.error.is_some(), "the failure names the keep error");
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn strict_loss_keeps_read_sites_outside_the_unchanged_profile() {
    let staged = StagedCell::stage(
        "read-sites",
        "default",
        json!({
            "functions": [],
            "evidence": {
                "gap_classes": {"observation": {"causes": [
                    "unprotected_live_windows", "discovery_read_failures", "skipped"
                ]}},
                "discovery_read_failures": 2,
                "unprotected_live_windows": 1,
                "skipped": [{"name": "discovery subject", "reason": "discovery unavailable"}]
            }
        }),
        "DONE C_GetFunctionList=1 C_GetInterface=1 C_GetInterfaceList=0",
    );
    let reads = Ok(vec![
        ReadFailure {
            getter: "C_GetInterface",
            read: "request_name",
            slot: None,
            count: 1,
        },
        ReadFailure {
            getter: "C_GetFunctionList",
            read: "table_slot",
            slot: Some(67),
            count: 1,
        },
    ]);
    let cell = JudgedCell {
        reads: Some(&reads),
        ..staged.judged()
    };
    check_evidence(&cell, &[], &[]).expect_err("a discovery loss must still fail");
    let kept = |kind| {
        let path = staged.keep.join(format!("getter-default-{kind}.json"));
        serde_json::from_slice::<Value>(&std::fs::read(path).unwrap()).unwrap()
    };
    let record = kept("failure");
    assert_eq!(record["check"], "evidence-observation-causes");
    assert_eq!(kept("profile"), staged.report);
    assert_eq!(
        record["discovery_reads"],
        json!([
            {"getter": "C_GetInterface", "read": "request_name", "slot": null, "count": 1},
            {"getter": "C_GetFunctionList", "read": "table_slot", "slot": 67, "count": 1},
        ])
    );
}

#[test]
fn read_site_map_is_private_to_the_diagnostic_detailed_build() {
    let detailed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    assert_eq!(
        std::mem::size_of::<p11scope_ebpf_common::DiscoveryRecord>(),
        920
    );
    assert_eq!(detailed.maps["COUNTERS"].max_entries(), 5);
    let map = detailed.maps.get("GETTER_READS");
    assert_eq!(map.is_some(), cfg!(feature = "getter-read-sites"));
    if let Some(map) = map {
        assert_eq!(
            (
                map.map_type(),
                map.key_size(),
                map.value_size(),
                map.max_entries(),
                map.map_flags()
            ),
            (2, 4, 8, 369, 0)
        );
    }
    for object in [
        crate::EBPF_INVENTORY_OBJECT,
        crate::EBPF_INVENTORY_CALLERS_OBJECT,
        crate::EBPF_JOURNAL_OBJECT,
        crate::EBPF_COUNTER_COUNTS_OBJECT,
        crate::EBPF_COUNTER_LATENCY_OBJECT,
        crate::EBPF_COUNTER_TIMESTAMPS_OBJECT,
    ]
    .into_iter()
    .filter(|object| !object.is_empty())
    {
        assert!(
            !aya_obj::Object::parse(object)
                .unwrap()
                .maps
                .contains_key("GETTER_READS")
        );
    }
}

#[cfg(not(feature = "getter-read-sites"))]
#[test]
fn unwatched_publication_uses_the_public_verdict() {
    let report = json!({"evidence": {
        "gap_classes": {"observation": {"causes": ["unprotected_live_windows"]}},
        "skipped": [], "discovery_read_failures": 0, "unprotected_live_windows": 1
    }});
    let path = Path::new("unused");
    let snapshot = ReadSnapshot::default();
    let cell = snapshot.judged("default", &report, "DONE", path, path, path);
    assert!(cell.reads.is_none());
    assert!(snapshot.judge(&cell, &[], &[]).is_ok());
    let bad = json!({});
    let cell = snapshot.judged("default", &bad, "DONE", path, path, path);
    assert_eq!(
        snapshot.judge(&cell, &[], &[]).unwrap_err().check,
        "evidence-malformed"
    );
}
