//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/regress071_privileged_tests.rs
//! The R071C weak-seed killing cell: re-execs the short-lived stream
//! with the setup attach forced inside spawn-to-seed windows, plus
//! the child-output parsers and their units. Nested (size ratchet).

use std::collections::BTreeMap;
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, ensure};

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

/// Cell (c-weak): the R071C stream with the setup attach forced
/// inside spawn-to-seed windows (settle 0 + 2 s seed delay, through
/// the env-scoped seams): pre-fix the two window victims stage their
/// seeds (+2, RED: lane spark-v081-r071c-overcount run red1, 7658 vs
/// 7656, bucket overcount); post-fix the weak single calls exclude
/// and the count is exact with one aggregated `unproven setup seed
/// excluded` disclosure row. Re-execs the R071C cell in a child process
/// (knobs scoped to the child's env, no process-global mutation)
/// and asserts the child's verdict lines: exact count first, then
/// the named gap, then the child status. Root BPF lane, serial.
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
    let (expected, counted) = parse_r071c_driver_counted(&out).context("parse child verdict")?;
    println!("{TAG} driver_expected={expected} counted={counted}");
    ensure!(
        expected == counted,
        "{TAG}: COUNT MISMATCH: driver {expected} entries, counted {counted}"
    );
    let subjects = parse_r071c_gap_subjects(&out);
    let excluded = subjects
        .get("unproven setup seed excluded")
        .copied()
        .unwrap_or(0);
    println!("{TAG} unproven-setup-seed-excluded-rows={excluded}");
    // Subjects count gap ROWS (one aggregated row per module), not
    // exclusions: red1's +2 delta plus this exact count prove both
    // window victims excluded, and the "(2 exclusions)" count rides
    // inside the row reason (formatter unit test).
    ensure!(
        excluded == 1,
        "{TAG}: expected exactly 1 weak-seed disclosure row, saw {excluded}"
    );
    ensure!(
        output.status.success(),
        "{TAG}: child cell exited {}",
        output.status
    );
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
    assert!(!subjects.contains_key("unproven setup seed excluded"));
}

#[test]
fn r071c_outcome_parses_green_verdict_and_exclusion_count() {
    // Post-fix shape: exact count with one aggregated exclusion
    // row (the live weak-seed cell asserts this shape end to end).
    // Subjects count gap rows per subject, not exclusions: the
    // exclusion count rides inside the row reason (formatter unit
    // test `unproven_seed_reason_names_exclusion_count`).
    let out = "R071C driver_expected=7656 counted=7656\n\
        R071C bucket=exact children=164 departed_callers=166 missing=0\n\
        R071C gaps=412 subjects={\"demoted count placed\": 1, \"unproven setup seed excluded\": 1}\n";
    let (expected, counted) = parse_r071c_driver_counted(out).unwrap();
    assert_eq!((expected, counted), (7656, 7656));
    let subjects = parse_r071c_gap_subjects(out);
    assert_eq!(subjects.get("unproven setup seed excluded"), Some(&1));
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
}
