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

#[cfg(feature = "getter-read-sites")]
#[path = "manifest_getter_read_sites_tests.rs"]
pub(crate) mod read_sites;

/// The cell artifacts one check judged.
pub(crate) struct JudgedCell<'a> {
    pub tag: &'a str,
    pub report: &'a Value,
    pub done: &'a str,
    pub manifest: &'a Path,
    pub log: &'a Path,
    pub keep_dir: &'a Path,
    /// Omitted for ordinary builds. A failed diagnostic read is unknown
    /// (null), distinct from a successful all-zero snapshot ([]).
    pub reads: Option<&'a Result<Vec<ReadFailure>>>,
}

/// Keep the obligation independent of whether the watch was handed back.
/// Both the count check and the final verdict see the same snapshot.
#[cfg_attr(not(feature = "getter-read-sites"), derive(Default))]
pub(crate) struct ReadSnapshot {
    required: bool,
    rows: Option<Result<Vec<ReadFailure>>>,
}

impl ReadSnapshot {
    pub(crate) fn judged<'a>(
        &'a self,
        tag: &'a str,
        report: &'a Value,
        done: &'a str,
        manifest: &'a Path,
        log: &'a Path,
        keep_dir: &'a Path,
    ) -> JudgedCell<'a> {
        JudgedCell {
            tag,
            report,
            done,
            manifest,
            log,
            keep_dir,
            reads: self.rows.as_ref(),
        }
    }

    fn judge(
        &self,
        cell: &JudgedCell,
        extra_causes: &[&str],
        extra_skips: &[&str],
    ) -> Result<(), Box<Mismatch>> {
        check_evidence_inner(cell, extra_causes, extra_skips)?;
        if self.required && cell.reads.is_none() {
            return Err(Box::new(Mismatch {
                check: "discovery-watch-missing",
                want: json!([]),
                got: Value::Null,
                rules: None,
                message: "required getter watch did not reach judgment".into(),
            }));
        }
        Ok(())
    }

    pub(crate) fn check(
        &self,
        cell: &JudgedCell,
        extra_causes: &[&str],
        extra_skips: &[&str],
    ) -> Result<()> {
        self.judge(cell, extra_causes, extra_skips)
            .map_err(|mismatch| with_kept_records(cell, &mismatch))
    }
}

/// One fixture counter. The only index is a zero-based table ordinal.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ReadFailure {
    getter: &'static str,
    read: &'static str,
    slot: Option<u32>,
    count: u64,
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
    let mut record = json!({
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
    });
    if let Some(reads) = cell.reads {
        record["discovery_reads"] = json!(reads.as_ref().ok());
    }
    record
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
) -> Result<(), Box<Mismatch>> {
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
            return Err(Box::new(Mismatch {
                check: "counts",
                want: json!(want),
                got: json!(observed),
                rules: Some(json!(rules)),
                message: format!("{name}: the report counted {got}, the program made {count}"),
            }));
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
        Err(mismatch) => Err(with_kept_records(cell, &mismatch)),
    }
}

/// The observation cause a lossy coverage retire files (rendered when
/// `evidence.coverage_retired_slots` is nonzero; see `render.rs`).
const RETIRED_SLOTS_CAUSE: &str = "coverage_retired_slots";
/// The fixture's two dynamic counting endpoints: every characterized
/// vacuous retire opens exactly these two and no other.
const RETIRED_SLOTS: u64 = 2;

/// Which retire shape the judged evidence carries: the pinned
/// disclosure set, exactly the characterized vacuous retire window,
/// or anything else (which fails through the pinned oracle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetireShape {
    Pinned,
    VacuousRetire,
    Other,
}

/// Sorts the pinned observation causes: the attach-window baseline
/// plus the cell's named extras.
fn want_causes<'a>(extra_causes: &[&'a str]) -> Vec<&'a str> {
    let mut want: Vec<&str> = ["unprotected_live_windows"]
        .into_iter()
        .chain(extra_causes.iter().copied())
        .collect();
    want.sort_unstable();
    want
}

/// Sorts the pinned skip reasons: exactly the cell's named extras.
fn want_skips<'a>(extra_skips: &[&'a str]) -> Vec<&'a str> {
    let mut want = extra_skips.to_vec();
    want.sort_unstable();
    want
}

/// Prints the verdict record's completeness line: the completeness,
/// detail, gap classes and skipped rows the checks below judge.
fn print_completeness(tag: &str, evidence: &serde_json::Map<String, Value>) {
    println!(
        "GETTER_CELL {} completeness={} verdict_detail={} gap_classes={} skipped={}",
        tag,
        evidence.get("completeness").cloned().unwrap_or(Value::Null),
        evidence
            .get("verdict_detail")
            .cloned()
            .unwrap_or(Value::Null),
        evidence.get("gap_classes").cloned().unwrap_or(Value::Null),
        evidence.get("skipped").cloned().unwrap_or(Value::Null)
    );
}

/// Classifies the judged evidence for the cgroup cell's retire
/// allowance: `Pinned` when causes and skips match the pin exactly,
/// `VacuousRetire` when they match the pin plus exactly the
/// characterized retire window (one counting-coverage row, the
/// retired-slots cause, counter exactly two, no open calls, one live
/// window, PARTIAL/concrete_gap), `Other` otherwise. Pure: no
/// printing, no file writes.
pub(crate) fn retire_shape(
    evidence: &serde_json::Map<String, Value>,
    extra_causes: &[&str],
    extra_skips: &[&str],
) -> RetireShape {
    // A non-string cause or skip reason is malformed evidence, never
    // silently dropped: dropping it could classify a drifted report
    // as the characterized retire window.
    let mut causes: Vec<&str> = match evidence
        .get("gap_classes")
        .and_then(|classes| classes.get("observation"))
        .and_then(|observation| observation.get("causes"))
        .and_then(Value::as_array)
    {
        Some(causes) => match causes.iter().map(Value::as_str).collect::<Option<Vec<_>>>() {
            Some(causes) => causes,
            None => return RetireShape::Other,
        },
        None => Vec::new(),
    };
    causes.sort_unstable();
    let mut skips: Vec<&str> = match evidence.get("skipped").and_then(Value::as_array) {
        Some(skips) => {
            match skips
                .iter()
                .map(|skip| skip.get("reason").and_then(Value::as_str))
                .collect::<Option<Vec<_>>>()
            {
                Some(skips) => skips,
                None => return RetireShape::Other,
            }
        }
        None => Vec::new(),
    };
    skips.sort_unstable();
    let want = want_causes(extra_causes);
    let want_skips = want_skips(extra_skips);
    if causes == want && skips == want_skips {
        return RetireShape::Pinned;
    }
    let mut want_retired = want;
    want_retired.push(RETIRED_SLOTS_CAUSE);
    want_retired.sort_unstable();
    let mut want_retired_skips = want_skips;
    want_retired_skips.push(crate::records::skip::COVERAGE_RETIRED_REASON);
    want_retired_skips.sort_unstable();
    let counter = evidence
        .get("coverage_retired_slots")
        .and_then(Value::as_u64);
    let open = evidence
        .get("gap_classes")
        .and_then(|classes| classes.get("open_calls"))
        .and_then(Value::as_u64);
    let windows = evidence
        .get("unprotected_live_windows")
        .and_then(Value::as_u64);
    let completeness = evidence.get("completeness").and_then(Value::as_str);
    let detail = evidence.get("verdict_detail").and_then(Value::as_str);
    if causes == want_retired
        && skips == want_retired_skips
        && counter == Some(RETIRED_SLOTS)
        && open == Some(0)
        && windows == Some(1)
        && completeness == Some("PARTIAL")
        && detail == Some("concrete_gap")
    {
        return RetireShape::VacuousRetire;
    }
    RetireShape::Other
}

/// The cgroup cell's evidence oracle: the pinned disclosure set, plus
/// exactly the characterized vacuous retire window. The exit-proven
/// retire usually parks silently (zero mappers at filing); when the
/// retire files before the exit settles, the product honestly opens
/// one counting-coverage window over the fixture's two dynamic slots.
/// Counts already passed exactly with ledger DONE and no open calls,
/// so the window is vacuous: the accept names it and returns `Ok`.
/// Anything else delegates to [`check_evidence`], which fails with
/// kept typed records. Other cells keep the pinned oracle.
pub(crate) fn check_evidence_with_retire(
    cell: &JudgedCell,
    extra_causes: &[&str],
    extra_skips: &[&str],
) -> Result<()> {
    let evidence = match cell.report.get("evidence").and_then(Value::as_object) {
        Some(evidence) => evidence,
        None => return check_evidence(cell, extra_causes, extra_skips),
    };
    match retire_shape(evidence, extra_causes, extra_skips) {
        RetireShape::Pinned => {
            // The row, cause and counter move together (one open
            // call files all three): the pinned shape requires a
            // zero retire counter.
            let counter = evidence
                .get("coverage_retired_slots")
                .cloned()
                .unwrap_or(Value::Null);
            if counter != json!(0) {
                let mismatch = Mismatch {
                    check: "evidence-retired-counter",
                    want: json!(0),
                    got: counter,
                    rules: None,
                    message: "pinned disclosure set carries a nonzero retire counter".into(),
                };
                return Err(with_kept_records(cell, &mismatch));
            }
            check_evidence(cell, extra_causes, extra_skips)
        }
        RetireShape::VacuousRetire => {
            print_completeness(cell.tag, evidence);
            println!(
                "GETTER_CELL {} ACCEPTED vacuous retire window (2 counting slots retired mid-capture, counts exact, open_calls 0)",
                cell.tag
            );
            Ok(())
        }
        RetireShape::Other => check_evidence(cell, extra_causes, extra_skips),
    }
}

/// Keeps the typed records behind `mismatch`, prints them, and builds
/// the failing error.
fn with_kept_records(cell: &JudgedCell, mismatch: &Mismatch) -> anyhow::Error {
    let outcome = report_check_failure(cell, mismatch);
    anyhow::anyhow!("{}; {}", mismatch.message, kept_summary(&outcome))
}

fn check_evidence_inner(
    cell: &JudgedCell,
    extra_causes: &[&str],
    extra_skips: &[&str],
) -> Result<(), Box<Mismatch>> {
    let report = cell.report;
    let evidence = report
        .get("evidence")
        .and_then(Value::as_object)
        .ok_or_else(|| malformed("evidence-malformed", "evidence is not an object".into()))?;
    print_completeness(cell.tag, evidence);
    // The only observation cause is the attach window: a table a getter
    // returns attaches after the return, and calls made before that may
    // be missing. It is named in every getter-only capture (the observer
    // cannot know the program waited, nor that the scan already held the
    // table); no other loss, real or phantom, is reported beyond the
    // cell's own named `extra_causes`/`extra_skips`. Attribution stays
    // withheld (tables reached through a getter-only manifest carry no
    // layout proof).
    let causes_array = evidence
        .get("gap_classes")
        .and_then(|classes| classes.get("observation"))
        .and_then(|observation| observation.get("causes"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            malformed(
                "evidence-malformed",
                "observation causes is not an array".into(),
            )
        })?;
    let mut causes: Vec<&str> = causes_array
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            malformed(
                "evidence-malformed",
                "an observation cause is not a string".into(),
            )
        })?;
    causes.sort_unstable();
    let want = want_causes(extra_causes);
    if causes != want {
        return Err(Box::new(Mismatch {
            check: "evidence-observation-causes",
            want: json!(want),
            got: json!(causes),
            rules: None,
            message: format!("observation causes are not exactly {want:?}, got {causes:?}"),
        }));
    }
    if evidence.get("unprotected_live_windows") != Some(&json!(1)) {
        return Err(Box::new(Mismatch {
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
        }));
    }
    let skips_array = evidence
        .get("skipped")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("evidence-malformed", "skipped is not an array".into()))?;
    let mut skips: Vec<&str> = skips_array
        .iter()
        .map(|skip| skip.get("reason").and_then(Value::as_str))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            malformed(
                "evidence-malformed",
                "a skipped reason is not a string".into(),
            )
        })?;
    skips.sort_unstable();
    let want_skips = want_skips(extra_skips);
    if skips != want_skips {
        return Err(Box::new(Mismatch {
            check: "evidence-skipped",
            want: json!(want_skips),
            got: json!(skips),
            rules: None,
            message: format!("named skips are not exactly {want_skips:?}, got {skips:?}"),
        }));
    }
    // Check the ordinary evidence first. A diagnostic error must not
    // mask a real loss, or quietly turn an unavailable read into zero.
    if let Some(reads) = cell.reads
        && !matches!(reads, Ok(rows) if rows.is_empty())
    {
        return Err(Box::new(Mismatch {
            check: "discovery-read-sites",
            want: json!([]),
            got: json!(reads.as_ref().ok()),
            rules: None,
            message: "getter read counters were nonzero or unavailable".into(),
        }));
    }
    Ok(())
}

#[cfg(test)]
#[path = "manifest_getter_failure_records_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "manifest_getter_read_producers_tests.rs"]
mod read_producers;

#[cfg(test)]
#[path = "manifest_getter_retire_shape_tests.rs"]
mod retire_shape_tests;
