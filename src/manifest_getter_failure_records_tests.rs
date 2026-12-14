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
    };
    let outcome = report_check_failure(&cell, &mismatch("counts", Value::Null, Value::Null));
    assert!(outcome.files.is_empty(), "nothing landed");
    assert!(outcome.error.is_some(), "the failure names the keep error");
    let _ = std::fs::remove_dir_all(&scratch);
}
