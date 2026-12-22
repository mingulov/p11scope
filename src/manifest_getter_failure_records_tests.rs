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
        }
    }
}

impl Drop for StagedCell {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.scratch);
    }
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
