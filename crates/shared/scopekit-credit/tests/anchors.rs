//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Caller-anchor suite: every `CALLERS.md` site pins a file plus an
//! item identity unique in the post-split tree. See `anchors.tsv` and
//! `scripts/check_anchors.py`. Killing tests run the checker over the
//! `tests/fixtures/anchor-roots/killing` fake root.

use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

fn repo_root() -> PathBuf {
    let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for _ in 0..3 {
        assert!(root.pop(), "crate sits three levels under the repo root");
    }
    root
}

fn checker_script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join("check_anchors.py")
}

fn run_checker(mode: &str) -> String {
    let output = Command::new("python3")
        .arg("-I")
        .arg(checker_script())
        .arg(mode)
        .arg(repo_root())
        .current_dir(repo_root())
        .output()
        .expect("python3 runs the anchor checker");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "check_anchors.py {mode} failed:\n{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("anchor-roots")
        .join("killing")
}

fn run_fixture(table: &str) -> Output {
    let root = fixture_root();
    let tsv = root
        .join("crates")
        .join("shared")
        .join("scopekit-credit")
        .join(table);
    Command::new("python3")
        .arg("-I")
        .arg(checker_script())
        .arg("--check")
        .arg(&root)
        .arg(tsv)
        .current_dir(repo_root())
        .output()
        .expect("python3 runs the anchor checker")
}

fn fail_lines(output: &Output) -> Vec<String> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.starts_with("fail\t"))
        .map(str::to_owned)
        .collect()
}

#[test]
fn caller_anchors_name_files_holding_their_items() {
    let stdout = run_checker("--check");
    assert!(
        stdout.lines().any(|line| line.starts_with("anchors: ")),
        "checker reports its tally:\n{stdout}"
    );
}

#[test]
fn caller_anchor_misanchors_are_caught() {
    let stdout = run_checker("--self-test");
    assert!(
        stdout.lines().any(|line| line.starts_with("self-test: ")),
        "self-test reports its tally:\n{stdout}"
    );
}

#[test]
fn fixture_clean_table_is_green() {
    let output = run_fixture("anchors.tsv");
    assert!(
        output.status.success(),
        "clean fixture must hold:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn fixture_same_name_swap_is_red() {
    let output = run_fixture("anchors-swap.tsv");
    assert!(
        !output.status.success(),
        "planted same-name swap must fail"
    );
    assert_eq!(
        fail_lines(&output),
        vec!["fail\t1.1\tdef-missing".to_owned()],
        "only the swapped row fails, on identity:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn fixture_superstring_match_is_red() {
    let output = run_fixture("anchors-superstring.tsv");
    assert!(
        !output.status.success(),
        "planted superstring match must fail"
    );
    assert_eq!(
        fail_lines(&output),
        vec!["fail\t1.2\tneedle-absent".to_owned()],
        "only the superstring row fails, on the needle:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}
