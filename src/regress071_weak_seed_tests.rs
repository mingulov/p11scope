//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/regress071_privileged_tests.rs
//! The R071C weak-seed killing cell: re-execs the short-lived stream
//! with the setup attach forced inside spawn-to-seed windows, plus
//! the child-output parsers and their units. Nested (size ratchet).

use std::collections::BTreeMap;
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, ensure};
use serde_json::Value;

use crate::fixture_guard::DieWithParent as _;

use std::time::Duration;

/// Test seam: env-gated settle so a regression cell can shift the
/// stream phase against the setup-attach pass. Unset (or unparsable)
/// keeps the canonical 10 s.
pub(super) fn settle_after_publish(tag: &str) {
    let settle_s: u64 = std::env::var("P11SCOPE_R071_SETTLE_S")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);
    println!("{tag} observer pass 0 published, settle {settle_s}s");
    std::thread::sleep(Duration::from_secs(settle_s));
}

/// The exclusion subject the inner scans for (the producer's
/// `UNPROVEN_SETUP_SEED_EXCLUDED`, which is not visible outside its
/// module). One spelling site for the weak-seed scan and its units.
const EXCLUDED_SUBJECT: &str = "unproven setup seed excluded";

/// Parse one exclusion count from a gap reason: the `(N
/// exclusion(s))` clause the producer's reason formatter pins (the
/// aggregate row and the immediate row share the shape; `with_key`
/// only appends, never prepends). `None` never guesses.
fn parse_exclusion_count(reason: &str) -> Option<u64> {
    let tail = reason.split_once('(')?.1;
    let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    let count = digits.parse::<u64>().ok()?;
    if tail[digits.len()..].starts_with(" exclusion") {
        Some(count)
    } else {
        None
    }
}

/// Owned exclusion scan over the report gaps: rows whose subject is
/// the exclusion disclosure AND whose module is the owned module id.
/// Returns (rows, exclusions); `repeats` counts rows (the subjects
/// convention), and each row's exclusions parse from its reason (an
/// unparseable reason contributes 0: fail closed, the cell requires
/// a positive count).
pub(super) fn owned_exclusion_scan(doc: &Value, module_id: &str) -> (u64, u64) {
    let Some(gaps) = doc.get("gaps").and_then(Value::as_array) else {
        return (0, 0);
    };
    let mut rows = 0u64;
    let mut exclusions = 0u64;
    for gap in gaps {
        if gap.get("subject").and_then(Value::as_str) != Some(EXCLUDED_SUBJECT) {
            continue;
        }
        if gap.get("module").and_then(Value::as_str) != Some(module_id) {
            continue;
        }
        let repeats = gap.get("repeats").and_then(Value::as_u64).unwrap_or(1);
        rows = rows.saturating_add(repeats);
        let count = gap
            .get("reason")
            .and_then(Value::as_str)
            .and_then(parse_exclusion_count)
            .unwrap_or(0);
        exclusions = exclusions.saturating_add(repeats.saturating_mul(count));
    }
    (rows, exclusions)
}

/// Print the owned exclusion verdict: the exclusion rows on the owned
/// module only, with their exclusion count. One call site: the inner
/// count finish. The outer weak-seed cell matches this line against
/// the inner's owned module id, so an ambient-only gap (rows=0 here)
/// can never satisfy the cell, however the global subjects read.
pub(super) fn print_owned_exclusion_verdict(tag: &str, doc: &Value, module_id: &str) {
    let (rows, exclusions) = owned_exclusion_scan(doc, module_id);
    println!("{tag} owned_exclusion module_id=\"{module_id}\" rows={rows} exclusions={exclusions}");
}

/// Parse the child's `R071C driver_expected=N counted=M` verdict line.
fn parse_r071c_driver_counted(out: &str) -> Result<(u64, u64)> {
    out.lines()
        .filter_map(|line| line.split_once("R071C driver_expected="))
        .filter_map(|(_, rest)| {
            let (expected, counted) = rest.split_once(" counted=")?;
            let counted = counted.split_whitespace().next().unwrap_or(counted);
            Some((expected.parse::<u64>().ok()?, counted.parse::<u64>().ok()?))
        })
        .next()
        .context("no R071C driver_expected/counted verdict line")
}

/// Parse the child's `subjects={...}` gap map (quoted keys, integer
/// counts) from its single verdict line. Keys carry no embedded
/// quotes in the product format; malformed pairs are skipped, never
/// guessed.
fn parse_r071c_gap_subjects(out: &str) -> BTreeMap<String, u64> {
    let mut subjects = BTreeMap::new();
    let Some(line) = out.lines().find(|line| line.contains("subjects={")) else {
        return subjects;
    };
    let start = line.find("subjects={").expect("line selected above");
    let mut rest = &line[start + "subjects={".len()..];
    while let Some(open) = rest.find('"') {
        rest = &rest[open + 1..];
        let Some(close) = rest.find('"') else {
            break;
        };
        let key = rest[..close].to_string();
        rest = &rest[close + 1..];
        let Some(tail) = rest.strip_prefix(": ") else {
            continue;
        };
        let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
        let Ok(count) = digits.parse::<u64>() else {
            continue;
        };
        rest = &tail[digits.len()..];
        subjects.insert(key, count);
    }
    subjects
}

/// Parse the child's `owned <id>:` line (the module id behind the
/// sha256+ino match): the label between "owned " and the departed
/// counts. No line, no verdict: the owned check needs this id.
fn parse_r071c_owned_id(out: &str) -> Result<String> {
    out.lines()
        .filter_map(|line| line.split_once(" owned "))
        .filter_map(|(_, rest)| rest.split_once(": departed_entries="))
        .map(|(id, _)| id.to_string())
        .next()
        .context("no R071C owned module line")
}

/// Parse the child's `owned_exclusion` verdict line: the exclusion
/// rows on the owned module with their exclusion count. Every field
/// is required; a short line never parses.
fn parse_r071c_owned_exclusion(out: &str) -> Result<(String, u64, u64)> {
    out.lines()
        .filter_map(|line| line.split_once("owned_exclusion "))
        .filter_map(|(_, rest)| {
            let (_, rest) = rest.split_once("module_id=\"")?;
            let (module, rest) = rest.split_once('"')?;
            let (_, rest) = rest.split_once("rows=")?;
            let (rows, rest) = rest.split_once(' ')?;
            let (_, exclusions) = rest.split_once("exclusions=")?;
            let exclusions = exclusions.split_whitespace().next().unwrap_or(exclusions);
            Some((
                module.to_string(),
                rows.parse::<u64>().ok()?,
                exclusions.parse::<u64>().ok()?,
            ))
        })
        .next()
        .context("no R071C owned_exclusion verdict line")
}

/// The owned exclusion verdict: the exclusion rows must sit on the
/// child's OWNED module (exact module equality against the child's
/// owned line), exactly one row, with a positive exclusion count. An
/// ambient-only gap fails here even when the global subjects name
/// the disclosure; the returned count is the row's exclusions.
fn check_owned_exclusion(out: &str) -> Result<u64> {
    let owned = parse_r071c_owned_id(out).context("parse owned module id")?;
    let (module, rows, exclusions) =
        parse_r071c_owned_exclusion(out).context("parse owned exclusion")?;
    ensure!(
        module == owned,
        "the exclusion row sits on {module:?}, not the owned module {owned:?}"
    );
    ensure!(
        rows == 1,
        "expected exactly 1 owned exclusion row, saw {rows}"
    );
    ensure!(
        exclusions >= 1,
        "the owned exclusion row carries no exclusions"
    );
    Ok(exclusions)
}

/// Cell (c-weak): the R071C stream with the setup attach forced
/// inside spawn-to-seed windows (settle 0 + 2 s seed delay, through
/// the env-scoped seams): pre-fix the two window victims stage their
/// seeds (+2, RED run red1, 7658 vs 7656, bucket overcount);
/// post-fix the weak single calls exclude and the count is exact
/// with one aggregated `unproven setup seed excluded` disclosure row
/// on the fixture's own module. Re-execs the R071C cell in a child
/// process (knobs scoped to the child's env, no process-global
/// mutation) and asserts the child's verdict lines: exact count
/// first (the endpoint tie), then the owned exclusion verdict (the
/// disclosure sits on the child's owned module: an ambient gap can
/// never satisfy the cell), then the child status. On failure the
/// child's output tail stays with the error. Root BPF lane, serial.
#[test]
#[ignore = "privileged: inventory --system excludes weak single-call seeds exactly"]
fn privileged_inventory_system_shortlived_stream_weak_seed_exact_lp64() -> Result<()> {
    const TAG: &str = "R071C-WEAK";
    let exe = std::env::current_exe().context("own test binary")?;
    let child = Command::new(exe)
        .args([
            "--exact",
            "regress071_privileged_tests::privileged_inventory_system_shortlived_stream_exact_lp64",
            "--ignored",
            "--nocapture",
        ])
        .env("P11SCOPE_R071_SETTLE_S", "0")
        .env("P11SCOPE_R071_SEED_DELAY_MS", "2000")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .die_with_parent()
        .spawn()
        .context("spawn the R071C cell")?;
    let output = child
        .wait_with_output()
        .context("wait for the R071C cell")?;
    let out = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    println!("{TAG} child status: {}", output.status);
    if let Err(error) = verify_weak_seed_child(TAG, &out, &output.status) {
        // The child's diagnostics stay with the failure (bounded
        // tail): the pipes are dropped after this return.
        let lines: Vec<&str> = out.lines().collect();
        let skipped = lines.len().saturating_sub(120);
        println!(
            "{TAG} child output tail ({} lines, {skipped} skipped):",
            lines.len()
        );
        for line in lines.iter().skip(skipped) {
            println!("{TAG} | {line}");
        }
        return Err(error);
    }
    Ok(())
}

/// Verify one weak-seed child run: exact count first (the endpoint
/// tie: the fixture's setup calls are all counted), then the owned
/// exclusion verdict (the disclosure sits on the child's own module,
/// exactly one row, positive count), then the child status. Prints
/// the decisive values as it goes.
fn verify_weak_seed_child(tag: &str, out: &str, status: &std::process::ExitStatus) -> Result<()> {
    let (expected, counted) = parse_r071c_driver_counted(out).context("parse child verdict")?;
    println!("{tag} driver_expected={expected} counted={counted}");
    ensure!(
        expected == counted,
        "{tag}: COUNT MISMATCH: driver {expected} entries, counted {counted}"
    );
    let exclusions = check_owned_exclusion(out).context("owned exclusion verdict")?;
    println!("{tag} owned-exclusion-rows=1 exclusions={exclusions}");
    ensure!(status.success(), "{tag}: child cell exited {status}");
    Ok(())
}

#[test]
fn r071c_outcome_parses_red_verdict_and_gap_subjects() {
    // Real lines from the pre-fix RED run (settle 0 + 2 s seed
    // delay): counted exceeds the driver by exactly the two window
    // victims' seeds, and no exclusion discloses yet.
    let out = "R071C driver_expected=7656 counted=7658\n\
        R071C bucket=overcount children=164 departed_callers=165 missing=0\n\
        Error: R071C: UNNAMED LOSS: driver 7656 entries, counted 7658 (departed 7658 + live 0); gaps=411 subjects={\"caller admission failed\": 36, \"demoted count placed\": 1, \"used by an unidentified caller image\": 6}\n";
    let (expected, counted) = parse_r071c_driver_counted(out).unwrap();
    assert_eq!((expected, counted), (7656, 7658));
    let subjects = parse_r071c_gap_subjects(out);
    assert_eq!(subjects.get("demoted count placed"), Some(&1));
    assert_eq!(subjects.get("caller admission failed"), Some(&36));
    assert!(!subjects.contains_key(EXCLUDED_SUBJECT));
    // Pre-fix output carries no owned verdict at all.
    assert!(check_owned_exclusion(out).is_err());
}

#[test]
fn r071c_outcome_parses_green_verdict_and_exclusion_count() {
    // Post-fix shape: exact count with one aggregated exclusion row
    // on the owned module (the live weak-seed cell asserts this
    // shape end to end). Subjects count global gap rows per subject,
    // not exclusions: the owned verdict carries module, rows and the
    // exclusion count parsed from the row reason.
    let out = weak_seed_child_output(
        "{\"demoted count placed\": 1, \"unproven setup seed excluded\": 1}",
        7656,
        7656,
        "owned_exclusion module_id=\"m3\" rows=1 exclusions=2",
    );
    let (expected, counted) = parse_r071c_driver_counted(&out).unwrap();
    assert_eq!((expected, counted), (7656, 7656));
    let subjects = parse_r071c_gap_subjects(&out);
    assert_eq!(subjects.get(EXCLUDED_SUBJECT), Some(&1));
    assert_eq!(check_owned_exclusion(&out).unwrap(), 2);
}

#[test]
fn r071c_outcome_parsers_reject_junk() {
    assert!(parse_r071c_driver_counted("hello\n").is_err());
    assert!(parse_r071c_gap_subjects("no subjects here\n").is_empty());
    // A malformed pair never guesses: the well-formed survivor
    // still parses.
    let subjects = parse_r071c_gap_subjects("gaps=2 subjects={\"broken\": , \"kept\": 3}\n");
    assert_eq!(subjects.get("kept"), Some(&3));
    assert!(!subjects.contains_key("broken"));
    assert!(parse_r071c_owned_id("hello\n").is_err());
    assert!(parse_r071c_owned_exclusion("hello\n").is_err());
    // A short verdict line never parses.
    assert!(
        parse_r071c_owned_exclusion("R071C owned_exclusion module_id=\"m3\" rows=1\n").is_err()
    );
    assert!(check_owned_exclusion("hello\n").is_err());
}

/// One child-output fixture: the owned line, the gaps line, the
/// driver line and the owned-exclusion verdict.
fn weak_seed_child_output(subjects: &str, expected: u64, counted: u64, verdict: &str) -> String {
    format!(
        "R071C owned m3: departed_entries=7656 departed_callers=166 live_sum=0 live_states={{}}\n\
        R071C gaps=412 subjects={subjects}\n\
        R071C driver_expected={expected} counted={counted}\n\
        R071C {verdict}\n"
    )
}

#[test]
fn owned_exclusion_count_parses_both_plural_shapes() {
    assert_eq!(
        parse_exclusion_count(
            "an unproven setup seed excluded from this module's count (1 exclusion): each excluded"
        ),
        Some(1)
    );
    assert_eq!(
        parse_exclusion_count(
            "an unproven setup seed excluded from this module's count (2 exclusions): each excluded"
        ),
        Some(2)
    );
    assert_eq!(parse_exclusion_count("no count here"), None);
    assert_eq!(parse_exclusion_count("(x exclusions)"), None);
    assert_eq!(parse_exclusion_count("(2 placements)"), None);
    assert_eq!(
        parse_exclusion_count(
            "an unproven setup seed excluded with no single module resolved (1 exclusion, 2 candidate recorders): each excluded"
        ),
        Some(1)
    );
}

#[test]
fn owned_exclusion_scan_counts_owned_rows_only() {
    // The real aggregate reason shape (copied from the producer's
    // formatter): the owned row counts; the ambient module row, the
    // module-less row and the other-subject row do not.
    let doc = serde_json::json!({"gaps": [
        {"module": "m3", "subject": EXCLUDED_SUBJECT, "reason": "an unproven setup seed excluded from this module's count (2 exclusions): each excluded first-sight single call on a setup endpoint may be the setup seed (weak attach-vs-spawn evidence); excluded calls never reach an edge, but when a caller wins no edge the commit fold subsumes its held absolute and the count covers the call", "repeats": 1},
        {"module": "m7", "subject": EXCLUDED_SUBJECT, "reason": "an unproven setup seed excluded from this module's count (5 exclusions): each excluded", "repeats": 1},
        {"module": null, "subject": EXCLUDED_SUBJECT, "reason": "an unproven setup seed excluded from this module's count (1 exclusion): each excluded", "repeats": 1},
        {"module": "m3", "subject": "demoted count placed", "reason": "placed (9 placements)", "repeats": 1},
    ]});
    assert_eq!(owned_exclusion_scan(&doc, "m3"), (1, 2));
    assert_eq!(owned_exclusion_scan(&doc, "m7"), (1, 5));
}

#[test]
fn owned_exclusion_scan_ignores_non_owned_rows() {
    // Ambient-only and module-less-only reports scan to zero rows:
    // neither can ever satisfy the cell.
    let ambient = serde_json::json!({"gaps": [
        {"module": "m7", "subject": EXCLUDED_SUBJECT, "reason": "count (3 exclusions): x", "repeats": 1},
    ]});
    assert_eq!(owned_exclusion_scan(&ambient, "m3"), (0, 0));
    let module_less = serde_json::json!({"gaps": [
        {"module": null, "subject": EXCLUDED_SUBJECT, "reason": "count (1 exclusion): x", "repeats": 1},
    ]});
    assert_eq!(owned_exclusion_scan(&module_less, "m3"), (0, 0));
    assert_eq!(owned_exclusion_scan(&serde_json::json!({}), "m3"), (0, 0));
}

#[test]
fn owned_exclusion_scan_fails_closed_on_junk_reason() {
    // The row counts (it names the owned module) but contributes no
    // exclusions, so the cell's positive-count requirement fails.
    let doc = serde_json::json!({"gaps": [
        {"module": "m3", "subject": EXCLUDED_SUBJECT, "reason": "a reason with no count clause", "repeats": 1},
    ]});
    assert_eq!(owned_exclusion_scan(&doc, "m3"), (1, 0));
}

#[test]
fn owned_exclusion_check_rejects_an_ambient_only_gap() {
    // THE false-green fixture: the global subjects name the
    // disclosure (the old `subjects == 1` proof would pass), but the
    // owned module carries no row, so the owned verdict rejects. (An
    // ambient-module row and a module-less row are indistinguishable
    // here, and equally rejected; the scan units pin the
    // distinction.)
    let out = weak_seed_child_output(
        "{\"unproven setup seed excluded\": 1}",
        7656,
        7656,
        "owned_exclusion module_id=\"m3\" rows=0 exclusions=0",
    );
    let subjects = parse_r071c_gap_subjects(&out);
    assert_eq!(subjects.get(EXCLUDED_SUBJECT), Some(&1));
    assert!(check_owned_exclusion(&out).is_err());
}

#[test]
fn owned_exclusion_check_ignores_ambient_rows() {
    // Owned row plus an ambient row (global subjects read 2): the
    // ambient row is ignored, not proof, and the check passes on the
    // owned row alone.
    let out = weak_seed_child_output(
        "{\"unproven setup seed excluded\": 2}",
        7656,
        7656,
        "owned_exclusion module_id=\"m3\" rows=1 exclusions=2",
    );
    assert_eq!(check_owned_exclusion(&out).unwrap(), 2);
}

#[test]
fn owned_exclusion_check_requires_a_positive_count() {
    // One victim (a single exclusion) passes; a row with no
    // exclusions fails.
    let one = weak_seed_child_output(
        "{\"unproven setup seed excluded\": 1}",
        7656,
        7656,
        "owned_exclusion module_id=\"m3\" rows=1 exclusions=1",
    );
    assert_eq!(check_owned_exclusion(&one).unwrap(), 1);
    let zero = weak_seed_child_output(
        "{\"unproven setup seed excluded\": 1}",
        7656,
        7656,
        "owned_exclusion module_id=\"m3\" rows=1 exclusions=0",
    );
    assert!(check_owned_exclusion(&zero).is_err());
}

#[test]
fn owned_exclusion_check_rejects_a_module_mismatch() {
    // The row sits on another module: exact module equality rejects
    // it.
    let out = weak_seed_child_output(
        "{\"unproven setup seed excluded\": 1}",
        7656,
        7656,
        "owned_exclusion module_id=\"m7\" rows=1 exclusions=2",
    );
    assert!(check_owned_exclusion(&out).is_err());
}

#[test]
fn weak_seed_verify_orders_count_before_gap_and_status() {
    let green = weak_seed_child_output(
        "{\"unproven setup seed excluded\": 1}",
        7656,
        7656,
        "owned_exclusion module_id=\"m3\" rows=1 exclusions=2",
    );
    let ok = Command::new("true").status().unwrap();
    assert!(verify_weak_seed_child("TEST", &green, &ok).is_ok());
    // A count mismatch fails even with a good gap ...
    let mismatch = weak_seed_child_output(
        "{\"unproven setup seed excluded\": 1}",
        7656,
        7658,
        "owned_exclusion module_id=\"m3\" rows=1 exclusions=2",
    );
    let error = verify_weak_seed_child("TEST", &mismatch, &ok).unwrap_err();
    assert!(error.to_string().contains("COUNT MISMATCH"), "{error:?}");
    // ... and a failed child fails even with a good verdict.
    let failed = Command::new("false").status().unwrap();
    assert!(verify_weak_seed_child("TEST", &green, &failed).is_err());
}
