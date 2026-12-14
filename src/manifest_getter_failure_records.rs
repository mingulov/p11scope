//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed failure records for the getter-only privileged cells.
//!
//! A getter cell judges the observer's profile report: per-function
//! counts against the fixture program's DONE ledger, gap causes and
//! named skips against the cell's pin. On a mismatch the report lived
//! in a per-test tempdir that vanished with the failure, so an
//! intermittent kept no detail. These checks keep the judged report
//! plus the manifest and the observer log, and print the full typed
//! record: the next failure explains itself from typed records, never
//! from log-text matching.
//!
//! Kept files land in the runner's per-test evidence dir (the parent
//! of `P11SCOPE_TYPED_FAILURE_PATH`, uploaded with the shard) or, for
//! local runs without the runner, in a kept dir under the temp dir
//! whose path the cell prints.

use crate::manifest_getter_privileged_tests::parse_fields;
use crate::test_support::typed_failure::TYPED_FAILURE_PATH_ENV;
use anyhow::{Context as _, Result};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The cell artifacts one check judged.
pub(crate) struct JudgedCell<'a> {
    pub tag: &'a str,
    pub report: &'a Value,
    pub done: &'a str,
    pub manifest: &'a Path,
    pub log: &'a Path,
    pub keep_dir: &'a Path,
}

/// One comparison failure: the typed want/got plus the human line.
pub(crate) struct Mismatch {
    check: &'static str,
    want: Value,
    got: Value,
    rules: Option<Value>,
    message: String,
}

/// What a failure report kept.
pub(crate) struct KeptOutcome {
    pub dir: PathBuf,
    pub files: Vec<PathBuf>,
    pub error: Option<String>,
}

/// The dir a failing cell keeps its judged artifacts in: the
/// runner's per-test evidence dir when the runner supplied a typed
/// sidecar path, else a kept dir under the temp dir. Resolution is
/// pure; the write step creates the dir.
pub(crate) fn keep_dir(tag: &str) -> PathBuf {
    keep_dir_from(tag, |name| std::env::var_os(name))
}

/// [`keep_dir`] with an injected environment lookup, so tests never
/// touch the process environment.
pub(crate) fn keep_dir_from(tag: &str, lookup: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    if let Some(path) = lookup(TYPED_FAILURE_PATH_ENV) {
        let path = PathBuf::from(path);
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            return parent.to_path_buf();
        }
    }
    std::env::temp_dir().join(format!("p11scope-getter-cell-{tag}-{}", std::process::id()))
}

/// The typed failure record: what the check compared and the report
/// slices it judged. Total over malformed reports (missing slices
/// read null) so a malformed failure still keeps its raw input.
pub(crate) fn failure_record(cell: &JudgedCell, mismatch: &Mismatch) -> Value {
    json!({
        "cell": "manifest_getter",
        "tag": cell.tag,
        "check": mismatch.check,
        "want": mismatch.want,
        "got": mismatch.got,
        "rules": mismatch.rules.clone().unwrap_or(Value::Null),
        "ledger": cell.done,
        "judged": {
            "functions": cell.report.get("functions").cloned().unwrap_or(Value::Null),
            "evidence": cell.report.get("evidence").cloned().unwrap_or(Value::Null),
        },
    })
}

/// The stdout block for a failure: the check, what landed, and the
/// full typed record.
pub(crate) fn failure_print_block(
    tag: &str,
    mismatch: &Mismatch,
    outcome: &KeptOutcome,
    record: &Value,
) -> String {
    let mut block = format!("GETTER_CELL {tag} FAILURE check={}\n", mismatch.check);
    if let Some(error) = &outcome.error {
        block.push_str(&format!("GETTER_CELL {tag} KEEP_FAILED {error}\n"));
    } else {
        let kept = outcome
            .files
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(" ");
        block.push_str(&format!("GETTER_CELL {tag} KEPT {kept}\n"));
    }
    block.push_str(&serde_json::to_string_pretty(record).expect("record serializes"));
    block
}

/// The kept/failed suffix for the returned error line.
fn kept_summary(outcome: &KeptOutcome) -> String {
    match &outcome.error {
        Some(error) => format!("keep failed: {error}"),
        None => format!("kept {}", outcome.dir.display()),
    }
}

/// Writes the failure record, the judged report, the manifest and the
/// observer log under `keep_dir`, creating it. Returns the landed
/// paths in write order.
pub(crate) fn write_kept_files(
    keep_dir: &Path,
    tag: &str,
    record: &Value,
    report: &Value,
    manifest: &Path,
    log: &Path,
) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(keep_dir)
        .with_context(|| format!("creating the keep dir {}", keep_dir.display()))?;
    let failure = keep_dir.join(format!("getter-{tag}-failure.json"));
    let profile = keep_dir.join(format!("getter-{tag}-profile.json"));
    let kept_manifest = keep_dir.join(format!("getter-{tag}-manifest.json"));
    let kept_log = keep_dir.join(format!("getter-{tag}-observer.log"));
    std::fs::write(&failure, serde_json::to_string_pretty(record)? + "\n")?;
    std::fs::write(&profile, serde_json::to_string_pretty(report)? + "\n")?;
    std::fs::copy(manifest, &kept_manifest)?;
    std::fs::copy(log, &kept_log)?;
    Ok(vec![failure, profile, kept_manifest, kept_log])
}

/// Prints the full typed record and keeps the judged artifacts.
/// File writes are best-effort (a crowded disk must not hide the
/// failure); the outcome names what landed.
pub(crate) fn report_check_failure(cell: &JudgedCell, mismatch: &Mismatch) -> KeptOutcome {
    let record = failure_record(cell, mismatch);
    let outcome = match write_kept_files(
        cell.keep_dir,
        cell.tag,
        &record,
        cell.report,
        cell.manifest,
        cell.log,
    ) {
        Ok(files) => KeptOutcome {
            dir: cell.keep_dir.to_path_buf(),
            files,
            error: None,
        },
        Err(error) => KeptOutcome {
            dir: cell.keep_dir.to_path_buf(),
            files: Vec::new(),
            error: Some(format!("{error:#}")),
        },
    };
    println!(
        "{}",
        failure_print_block(cell.tag, mismatch, &outcome, &record)
    );
    outcome
}

/// Compares the report's per-function totals with the program's DONE
/// ledger. `rule(name)` gives `(exact, uncounted)`: an exact name must
/// match, any other may only fall short; an uncounted name ran before
/// the capture, so the report must hold none of its calls.
pub(crate) fn check_counts(cell: &JudgedCell, rule: impl Fn(&str) -> (bool, bool)) -> Result<()> {
    match check_counts_inner(cell, rule) {
        Ok(()) => Ok(()),
        Err(mismatch) => {
            let outcome = report_check_failure(cell, &mismatch);
            Err(anyhow::anyhow!(
                "{}; {}",
                mismatch.message,
                kept_summary(&outcome)
            ))
        }
    }
}

fn malformed(check: &'static str, message: String) -> Mismatch {
    Mismatch {
        check,
        want: Value::Null,
        got: Value::Null,
        rules: None,
        message,
    }
}

fn check_counts_inner(
    cell: &JudgedCell,
    rule: impl Fn(&str) -> (bool, bool),
) -> Result<(), Mismatch> {
    let report = cell.report;
    let ledger = parse_fields(cell.done);
    let mut observed: BTreeMap<String, u64> = BTreeMap::new();
    let rows = report
        .get("functions")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("counts-malformed", "functions is not an array".into()))?;
    for row in rows {
        let calls = row
            .get("calls")
            .and_then(Value::as_u64)
            .ok_or_else(|| malformed("counts-malformed", "calls is not a count".into()))?;
        let names = row
            .get("names")
            .and_then(Value::as_array)
            .ok_or_else(|| malformed("counts-malformed", "names is not an array".into()))?;
        let names: Vec<&str> = names.iter().filter_map(Value::as_str).collect();
        if calls != 0 {
            println!("GETTER_CELL {} row names={names:?} calls={calls}", cell.tag);
        }
        for name in names {
            *observed.entry(name.to_string()).or_default() += calls;
        }
    }
    let mut want = BTreeMap::new();
    let mut rules = BTreeMap::new();
    for (name, text) in &ledger {
        let ledger_count: u64 = text.parse().map_err(|_| {
            malformed(
                "counts-malformed",
                format!("ledger {name} is not a count: {text:?}"),
            )
        })?;
        let (exact, uncounted) = rule(name);
        want.insert(name.clone(), if uncounted { 0 } else { ledger_count });
        rules.insert(
            name.clone(),
            json!({"exact": exact, "uncounted": uncounted}),
        );
    }
    for (name, count) in &want {
        let got = observed.get(name).copied().unwrap_or(0);
        let (exact, _) = rule(name);
        if exact && got != *count || !exact && got > *count {
            return Err(Mismatch {
                check: "counts",
                want: json!(want),
                got: json!(observed),
                rules: Some(json!(rules)),
                message: format!("{name}: the report counted {got}, the program made {count}"),
            });
        }
    }
    Ok(())
}

/// The evidence every getter cell must show: no loss but the always-named
/// attach window, and no named skip (an unreturned-getter cause would be
/// one).
pub(crate) fn check_evidence(
    cell: &JudgedCell,
    extra_causes: &[&str],
    extra_skips: &[&str],
) -> Result<()> {
    match check_evidence_inner(cell, extra_causes, extra_skips) {
        Ok(()) => Ok(()),
        Err(mismatch) => {
            let outcome = report_check_failure(cell, &mismatch);
            Err(anyhow::anyhow!(
                "{}; {}",
                mismatch.message,
                kept_summary(&outcome)
            ))
        }
    }
}

fn check_evidence_inner(
    cell: &JudgedCell,
    extra_causes: &[&str],
    extra_skips: &[&str],
) -> Result<(), Mismatch> {
    let report = cell.report;
    let evidence = report
        .get("evidence")
        .and_then(Value::as_object)
        .ok_or_else(|| malformed("evidence-malformed", "evidence is not an object".into()))?;
    println!(
        "GETTER_CELL {} completeness={} verdict_detail={} gap_classes={} skipped={}",
        cell.tag,
        evidence.get("completeness").cloned().unwrap_or(Value::Null),
        evidence
            .get("verdict_detail")
            .cloned()
            .unwrap_or(Value::Null),
        evidence.get("gap_classes").cloned().unwrap_or(Value::Null),
        evidence.get("skipped").cloned().unwrap_or(Value::Null)
    );
    // The only observation cause is the attach window: a table a getter
    // returns attaches after the return, and calls made before that may
    // be missing. It is named in every getter-only capture (the observer
    // cannot know the program waited, nor that the scan already held the
    // table); no other loss, real or phantom, is reported beyond the
    // cell's own named `extra_causes`/`extra_skips`. Attribution stays
    // withheld (tables reached through a getter-only manifest carry no
    // layout proof).
    let mut causes: Vec<&str> = evidence
        .get("gap_classes")
        .and_then(|classes| classes.get("observation"))
        .and_then(|observation| observation.get("causes"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            malformed(
                "evidence-malformed",
                "observation causes is not an array".into(),
            )
        })?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    causes.sort_unstable();
    let mut want: Vec<&str> = ["unprotected_live_windows"]
        .into_iter()
        .chain(extra_causes.iter().copied())
        .collect();
    want.sort_unstable();
    if causes != want {
        return Err(Mismatch {
            check: "evidence-observation-causes",
            want: json!(want),
            got: json!(causes),
            rules: None,
            message: format!("observation causes are not exactly {want:?}, got {causes:?}"),
        });
    }
    if evidence.get("unprotected_live_windows") != Some(&json!(1)) {
        return Err(Mismatch {
            check: "evidence-live-windows",
            want: json!(1),
            got: evidence
                .get("unprotected_live_windows")
                .cloned()
                .unwrap_or(Value::Null),
            rules: None,
            message: format!(
                "unprotected_live_windows is not 1: {}",
                evidence
                    .get("unprotected_live_windows")
                    .cloned()
                    .unwrap_or(Value::Null)
            ),
        });
    }
    let mut skips: Vec<&str> = evidence
        .get("skipped")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("evidence-malformed", "skipped is not an array".into()))?
        .iter()
        .filter_map(|skip| skip.get("reason").and_then(Value::as_str))
        .collect();
    skips.sort_unstable();
    let mut want_skips = extra_skips.to_vec();
    want_skips.sort_unstable();
    if skips != want_skips {
        return Err(Mismatch {
            check: "evidence-skipped",
            want: json!(want_skips),
            got: json!(skips),
            rules: None,
            message: format!("named skips are not exactly {want_skips:?}, got {skips:?}"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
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
        let scratch = scratch("counts-pass");
        let report = json!({
            "functions": [
                {"names": ["C_Initialize"], "calls": 50},
                {"names": ["C_GetSlotList"], "calls": 25},
            ],
            "evidence": {},
        });
        let manifest = scratch.join("getters.json");
        let log = scratch.join("observer.log");
        std::fs::write(&manifest, "m").expect("m");
        std::fs::write(&log, "l").expect("l");
        let keep = scratch.join("keep");
        let cell = JudgedCell {
            tag: "cgroup",
            report: &report,
            done: "DONE C_Initialize=50 C_GetSlotList=25",
            manifest: &manifest,
            log: &log,
            keep_dir: &keep,
        };
        check_counts(&cell, |_| (true, false)).expect("pass");
        assert!(!keep.exists(), "a pass keeps nothing");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn check_counts_mismatch_keeps_typed_records() {
        let scratch = scratch("counts-fail");
        let report = json!({
            "functions": [
                {"names": ["C_Initialize"], "calls": 49},
                {"names": ["C_GetSlotList"], "calls": 25},
            ],
            "evidence": {"completeness": "PARTIAL"},
        });
        let manifest = scratch.join("getters.json");
        let log = scratch.join("observer.log");
        std::fs::write(&manifest, "m").expect("m");
        std::fs::write(&log, "l").expect("l");
        let keep = scratch.join("keep");
        let cell = JudgedCell {
            tag: "cgroup",
            report: &report,
            done: "DONE C_Initialize=50 C_GetSlotList=25",
            manifest: &manifest,
            log: &log,
            keep_dir: &keep,
        };
        let error = check_counts(&cell, |_| (true, false)).expect_err("49 != 50");
        let message = format!("{error:#}");
        assert!(message.contains("C_Initialize"), "{message}");
        assert!(message.contains("49"), "{message}");
        assert!(message.contains("50"), "{message}");
        assert!(message.contains(&keep.display().to_string()), "{message}");
        let record: Value = serde_json::from_str(
            &std::fs::read_to_string(keep.join("getter-cgroup-failure.json")).expect("kept"),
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
        assert_eq!(record["judged"]["functions"], report["functions"]);
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn check_counts_window_shortfall_passes_and_prefetch_zero_is_exact() {
        // A table call inside the attach window may fall short, and a
        // prefetching program's getters ran before the capture: both
        // pass without keeping anything.
        let scratch = scratch("counts-window");
        let report = json!({
            "functions": [{"names": ["C_Initialize"], "calls": 40}],
            "evidence": {},
        });
        let manifest = scratch.join("getters.json");
        let log = scratch.join("observer.log");
        std::fs::write(&manifest, "m").expect("m");
        std::fs::write(&log, "l").expect("l");
        let keep = scratch.join("keep");
        let cell = JudgedCell {
            tag: "window",
            report: &report,
            done: "DONE C_Initialize=50",
            manifest: &manifest,
            log: &log,
            keep_dir: &keep,
        };
        check_counts(&cell, |_| (false, false)).expect("a window shortfall passes");
        assert!(!keep.exists(), "a pass keeps nothing");
        // A prefetching program called its getters before the
        // capture: the report must hold none of those calls.
        let report = json!({"functions": [], "evidence": {}});
        let cell = JudgedCell {
            tag: "prefetch",
            report: &report,
            done: "DONE C_GetFunctionList=5",
            manifest: &manifest,
            log: &log,
            keep_dir: &keep,
        };
        check_counts(&cell, |_| (true, true)).expect("prefetch getters read zero");
        assert!(!keep.exists(), "a pass keeps nothing");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn check_counts_malformed_report_keeps_raw_records() {
        let scratch = scratch("counts-malformed");
        let report = json!({"functions": "nope"});
        let manifest = scratch.join("getters.json");
        let log = scratch.join("observer.log");
        std::fs::write(&manifest, "m").expect("m");
        std::fs::write(&log, "l").expect("l");
        let keep = scratch.join("keep");
        let cell = JudgedCell {
            tag: "cgroup",
            report: &report,
            done: "DONE C_A=1",
            manifest: &manifest,
            log: &log,
            keep_dir: &keep,
        };
        let error = check_counts(&cell, |_| (true, false)).expect_err("malformed");
        assert!(format!("{error:#}").contains("functions"), "{error:#}");
        let record: Value = serde_json::from_str(
            &std::fs::read_to_string(keep.join("getter-cgroup-failure.json")).expect("kept"),
        )
        .expect("json");
        assert_eq!(record["check"], json!("counts-malformed"));
        assert_eq!(record["judged"]["functions"], json!("nope"));
        let _ = std::fs::remove_dir_all(&scratch);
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

    #[test]
    fn check_evidence_pass_writes_nothing() {
        let scratch = scratch("evidence-pass");
        let report = json!({"functions": [], "evidence": pinned_cgroup_evidence()});
        let manifest = scratch.join("getters.json");
        let log = scratch.join("observer.log");
        std::fs::write(&manifest, "m").expect("m");
        std::fs::write(&log, "l").expect("l");
        let keep = scratch.join("keep");
        let cell = JudgedCell {
            tag: "cgroup",
            report: &report,
            done: "DONE C_A=1",
            manifest: &manifest,
            log: &log,
            keep_dir: &keep,
        };
        check_evidence(
            &cell,
            &["skipped", "multi_rebuild_gaps"],
            &[
                "discovery unavailable",
                "static probes detached and exact pairs reattached",
            ],
        )
        .expect("pass");
        assert!(!keep.exists(), "a pass keeps nothing");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn check_evidence_duplicate_skip_keeps_typed_records() {
        // The 0.8.0 main-push shape: a duplicate discovery-unavailable
        // skip, 3 rows vs the pinned 2.
        let scratch = scratch("evidence-skip");
        let mut evidence = pinned_cgroup_evidence();
        evidence["skipped"]
            .as_array_mut()
            .expect("skipped")
            .push(json!({
                "name": "discovery subject",
                "reason": "discovery unavailable",
            }));
        let report = json!({"functions": [], "evidence": evidence});
        let manifest = scratch.join("getters.json");
        let log = scratch.join("observer.log");
        std::fs::write(&manifest, "m").expect("m");
        std::fs::write(&log, "l").expect("l");
        let keep = scratch.join("keep");
        let cell = JudgedCell {
            tag: "cgroup",
            report: &report,
            done: "DONE C_A=1",
            manifest: &manifest,
            log: &log,
            keep_dir: &keep,
        };
        let error = check_evidence(
            &cell,
            &["skipped", "multi_rebuild_gaps"],
            &[
                "discovery unavailable",
                "static probes detached and exact pairs reattached",
            ],
        )
        .expect_err("3 skips vs 2");
        assert!(format!("{error:#}").contains("not exactly"), "{error:#}");
        let record: Value = serde_json::from_str(
            &std::fs::read_to_string(keep.join("getter-cgroup-failure.json")).expect("kept"),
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
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn check_evidence_extra_cause_keeps_typed_records() {
        let scratch = scratch("evidence-cause");
        let mut evidence = pinned_cgroup_evidence();
        evidence["gap_classes"]["observation"]["causes"]
            .as_array_mut()
            .expect("causes")
            .push(json!("zzz_new_cause"));
        let report = json!({"functions": [], "evidence": evidence});
        let manifest = scratch.join("getters.json");
        let log = scratch.join("observer.log");
        std::fs::write(&manifest, "m").expect("m");
        std::fs::write(&log, "l").expect("l");
        let keep = scratch.join("keep");
        let cell = JudgedCell {
            tag: "cgroup",
            report: &report,
            done: "DONE C_A=1",
            manifest: &manifest,
            log: &log,
            keep_dir: &keep,
        };
        let error = check_evidence(
            &cell,
            &["skipped", "multi_rebuild_gaps"],
            &[
                "discovery unavailable",
                "static probes detached and exact pairs reattached",
            ],
        )
        .expect_err("extra cause");
        assert!(format!("{error:#}").contains("zzz_new_cause"), "{error:#}");
        let record: Value = serde_json::from_str(
            &std::fs::read_to_string(keep.join("getter-cgroup-failure.json")).expect("kept"),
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
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn check_evidence_malformed_keeps_raw_records() {
        let scratch = scratch("evidence-malformed");
        let report = json!({"functions": [], "evidence": "nope"});
        let manifest = scratch.join("getters.json");
        let log = scratch.join("observer.log");
        std::fs::write(&manifest, "m").expect("m");
        std::fs::write(&log, "l").expect("l");
        let keep = scratch.join("keep");
        let cell = JudgedCell {
            tag: "cgroup",
            report: &report,
            done: "DONE C_A=1",
            manifest: &manifest,
            log: &log,
            keep_dir: &keep,
        };
        check_evidence(&cell, &[], &[]).expect_err("malformed");
        let record: Value = serde_json::from_str(
            &std::fs::read_to_string(keep.join("getter-cgroup-failure.json")).expect("kept"),
        )
        .expect("json");
        assert_eq!(record["check"], json!("evidence-malformed"));
        assert_eq!(record["judged"]["evidence"], json!("nope"));
        let _ = std::fs::remove_dir_all(&scratch);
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
}
