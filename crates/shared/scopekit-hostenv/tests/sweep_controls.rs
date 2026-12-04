//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Killing tests for the mutation sweep runner itself
//! (`scripts/mutation-sweep.py`): selector validation must fail loudly
//! (exit 2, before anything runs or is logged) and the verdict algebra
//! must never count an unrun mutant as expected. No cargo runs here;
//! every case is milliseconds.

use std::path::{Path, PathBuf};
use std::process::Command;

fn lane_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn script_path() -> PathBuf {
    lane_dir().join("scripts").join("mutation-sweep.py")
}

fn scratch_results(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "scopekit-hostenv-sweep-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock runs forward")
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

fn run_sweep(args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new("python3")
        .arg("-I")
        .arg(script_path())
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .expect("python3 runs the sweep script");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code(), text)
}

fn assert_rejected(args: &[&str], results: &Path, want: &str) {
    let (code, text) = run_sweep(args);
    assert!(
        code == Some(2) && text.contains(want),
        "args {args:?} must exit 2 naming the problem, got exit {code:?}:\n{text}"
    );
    assert!(
        !results.exists(),
        "rejected selection must not write {}",
        results.display()
    );
}

#[test]
fn sweep_rejects_unknown_only_token() {
    let results = scratch_results("only");
    let path = results.to_string_lossy().into_owned();
    assert_rejected(&[&path, "--only=BOGUS"], &results, "BOGUS");
}

#[test]
fn sweep_rejects_unknown_skip_token() {
    let results = scratch_results("skip");
    let path = results.to_string_lossy().into_owned();
    assert_rejected(&[&path, "--only=U01", "--skip=BOGUS"], &results, "BOGUS");
}

#[test]
fn sweep_rejects_empty_selection() {
    let results = scratch_results("empty");
    let path = results.to_string_lossy().into_owned();
    assert_rejected(
        &[&path, "--only=U01", "--skip=U01"],
        &results,
        "empty selection",
    );
}

#[test]
fn sweep_rejects_malformed_range() {
    let results = scratch_results("range");
    let path = results.to_string_lossy().into_owned();
    assert_rejected(&[&path, "--only=U01-G02"], &results, "malformed range");
}

#[test]
fn sweep_selection_and_verdict_algebra() {
    // Pure-function checks over the runner's own selection/verdict
    // code: range expansion, empty selection, and the meets-expectation
    // matrix (SETUP-FAIL and NOT-RUN meet nothing).
    let lines = [
        "import importlib.util".to_string(),
        format!(
            "spec = importlib.util.spec_from_file_location('ms', {script:?})",
            script = lane_dir()
                .join("scripts")
                .join("mutation-sweep.py")
                .to_string_lossy()
                .into_owned()
        ),
        "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)".to_string(),
        "assert m.expand_token('U01') == ['U01']".to_string(),
        "assert m.expand_token('U01-U03') == ['U01', 'U02', 'U03']".to_string(),
        "assert m.expand_token('G01-G02') == ['G01', 'G02']".to_string(),
        "for b in ['BOGUS', 'U01-G02', 'U08-U01', 'U01-U02-U03', '', 'U1-U8']:".to_string(),
        "    try:".to_string(),
        "        m.expand_token(b)".to_string(),
        "    except m.SelectionError:".to_string(),
        "        pass".to_string(),
        "    else:".to_string(),
        "        raise AssertionError(f'bogus accepted: {b}')".to_string(),
        "assert [x[0] for x in m.select_mutants(['U01-U02'], [])] == ['U01', 'U02']".to_string(),
        "assert [x[0] for x in m.select_mutants([], ['U01'])] == [i for i in m.KNOWN_IDS if i != 'U01']"
            .to_string(),
        "try:".to_string(),
        "    m.select_mutants(['U01'], ['U01'])".to_string(),
        "except m.SelectionError:".to_string(),
        "    pass".to_string(),
        "else:".to_string(),
        "    raise AssertionError('empty selection accepted')".to_string(),
        "M = m.meets_expectation".to_string(),
        "assert M('kill', 'KILLED') and M('kill', 'KILLED-ELSEWHERE')".to_string(),
        "assert not M('kill', 'SURVIVED') and not M('kill', 'SETUP-FAIL') and not M('kill', 'NOT-RUN')"
            .to_string(),
        "assert M('survive-nopriv', 'SURVIVED')".to_string(),
        "assert not M('survive-nopriv', 'KILLED') and not M('survive-nopriv', 'SETUP-FAIL') and not M('survive-nopriv', 'NOT-RUN')"
            .to_string(),
        "print('SWEEP_SELFTEST_OK')".to_string(),
    ];
    let program = lines.join("\n");
    let output = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(&program)
        .env("LC_ALL", "C")
        .output()
        .expect("python3 runs the algebra probe");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success() && text.contains("SWEEP_SELFTEST_OK"),
        "selection/verdict algebra probe must pass:\n{text}"
    );
}
