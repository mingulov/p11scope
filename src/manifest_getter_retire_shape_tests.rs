//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Evidence-shape tests for the getter cells' retire classifier and
//! pinned oracle: non-string causes/skips are malformed, never
//! silently dropped, and the pinned oracle refuses the full retire
//! shape. Split beside `manifest_getter_failure_records_tests.rs`
//! for the size ratchet; wired via `#[path]`.

use super::*;
use serde_json::json;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-getter-shape-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// An owned staged cell: manifest/log files plus the judged report,
/// cleaned up on drop.
struct StagedCell {
    scratch: PathBuf,
    report: Value,
    manifest: PathBuf,
    log: PathBuf,
    keep: PathBuf,
}

impl StagedCell {
    fn stage(name: &str, report: Value) -> Self {
        let scratch = scratch(name);
        let manifest = scratch.join("getters.json");
        let log = scratch.join("observer.log");
        std::fs::write(&manifest, "manifest-bytes").expect("manifest");
        std::fs::write(&log, "log-bytes").expect("log");
        let keep = scratch.join("keep");
        Self {
            scratch,
            report,
            manifest,
            log,
            keep,
        }
    }

    fn judged(&self) -> JudgedCell<'_> {
        JudgedCell {
            tag: "cgroup",
            report: &self.report,
            done: "DONE C_A=1",
            manifest: &self.manifest,
            log: &self.log,
            keep_dir: &self.keep,
            reads: None,
        }
    }

    fn kept_check(&self) -> Value {
        let record: Value = serde_json::from_str(
            &std::fs::read_to_string(self.keep.join("getter-cgroup-failure.json")).expect("kept"),
        )
        .expect("json");
        record["check"].clone()
    }
}

impl Drop for StagedCell {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.scratch);
    }
}

fn report_with(evidence: Value) -> Value {
    json!({"functions": [], "evidence": evidence})
}

fn pinned_evidence() -> serde_json::Map<String, Value> {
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

fn full_retire_evidence() -> serde_json::Map<String, Value> {
    let mut evidence = pinned_evidence();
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

const CAUSES: &[&str] = &["skipped", "multi_rebuild_gaps"];
const SKIPS: &[&str] = &[
    "discovery unavailable",
    "static probes detached and exact pairs reattached",
];

#[test]
fn retire_shape_non_string_cause_is_other() {
    let mut evidence = full_retire_evidence();
    evidence["gap_classes"]["observation"]["causes"]
        .as_array_mut()
        .expect("causes")
        .push(json!(7));
    assert_eq!(
        retire_shape(&evidence, CAUSES, SKIPS),
        RetireShape::Other,
        "a non-string cause is malformed, never dropped into the accept"
    );
}

#[test]
fn retire_shape_non_string_skip_reason_is_other() {
    let mut evidence = full_retire_evidence();
    evidence["skipped"]
        .as_array_mut()
        .expect("skipped")
        .push(json!({"name": "discovery subject", "reason": 7}));
    assert_eq!(
        retire_shape(&evidence, CAUSES, SKIPS),
        RetireShape::Other,
        "a non-string skip reason is malformed, never dropped into the accept"
    );
}

#[test]
fn check_evidence_non_string_cause_is_malformed() {
    let mut evidence = pinned_evidence();
    evidence["gap_classes"]["observation"]["causes"]
        .as_array_mut()
        .expect("causes")
        .push(json!(7));
    let staged = StagedCell::stage("shape-cause-type", report_with(Value::Object(evidence)));
    check_evidence(&staged.judged(), CAUSES, SKIPS).expect_err("non-string cause is malformed");
    assert_eq!(staged.kept_check(), json!("evidence-malformed"));
}

#[test]
fn check_evidence_non_string_skip_reason_is_malformed() {
    let mut evidence = pinned_evidence();
    evidence["skipped"]
        .as_array_mut()
        .expect("skipped")
        .push(json!({"name": "discovery subject", "reason": 7}));
    let staged = StagedCell::stage("shape-skip-type", report_with(Value::Object(evidence)));
    check_evidence(&staged.judged(), CAUSES, SKIPS)
        .expect_err("non-string skip reason is malformed");
    assert_eq!(staged.kept_check(), json!("evidence-malformed"));
}

#[test]
fn check_evidence_with_retire_missing_evidence_fails_malformed() {
    let staged = StagedCell::stage("shape-missing", json!({"functions": []}));
    check_evidence_with_retire(&staged.judged(), CAUSES, SKIPS)
        .expect_err("missing evidence delegates to the pinned oracle and fails malformed");
    assert_eq!(staged.kept_check(), json!("evidence-malformed"));
}

#[test]
fn check_evidence_on_full_retire_shape_fails_through_pinned_oracle() {
    let staged = StagedCell::stage(
        "shape-full-retire-pinned",
        report_with(Value::Object(full_retire_evidence())),
    );
    check_evidence(&staged.judged(), CAUSES, SKIPS)
        .expect_err("the pinned oracle refuses the retire shape (non-cgroup cells)");
    assert_eq!(staged.kept_check(), json!("evidence-observation-causes"));
}
