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
#[path = "manifest_getter_failure_records_tests.rs"]
mod tests;
