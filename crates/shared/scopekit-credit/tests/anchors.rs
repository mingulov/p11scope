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
    run_fixture_root("killing", table)
}

fn run_fixture_root(root_name: &str, table: &str) -> Output {
    let root = fixture_root();
    let root = root.parent().expect("anchor-roots dir").join(root_name);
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

fn tally_line(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find(|line| line.starts_with("anchors: "))
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn caller_anchors_name_files_holding_their_items() {
    let stdout = run_checker("--check");
    let tally = stdout
        .lines()
        .find(|line| line.starts_with("anchors: "))
        .unwrap_or_else(|| panic!("checker reports its tally:\n{stdout}"));
    let (holds, total) = tally
        .strip_prefix("anchors: ")
        .and_then(|tally| tally.strip_suffix(" hold"))
        .and_then(|tally| tally.split_once('/'))
        .map(|(holds, total)| {
            (
                holds.parse::<usize>().expect("holds is a number"),
                total.parse::<usize>().expect("total is a number"),
            )
        })
        .unwrap_or_else(|| panic!("tally has holds/total shape:\n{stdout}"));
    assert_eq!(holds, total, "every expected row holds:\n{stdout}");
    let table =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("anchors.tsv"))
            .expect("anchors.tsv is readable");
    let rows = table
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#') && !line.starts_with("kind\t")
        })
        .count();
    assert_eq!(
        total, rows,
        "the tally denominator is the table size (no vacuous green):\n{stdout}"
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
    assert!(!output.status.success(), "planted same-name swap must fail");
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

#[test]
fn fixture_row_delete_is_red() {
    let output = run_fixture("anchors-delete.tsv");
    assert!(!output.status.success(), "a deleted row must fail");
    assert_eq!(
        fail_lines(&output),
        vec!["fail\t7-a\tmissing-row".to_owned()],
        "only the deleted row fails, on coverage:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        tally_line(&output),
        "anchors: 4/5 hold",
        "the tally denominator stays the spec size:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn fixture_invented_row_is_red() {
    let output = run_fixture("anchors-invent.tsv");
    assert!(!output.status.success(), "an invented row must fail");
    assert_eq!(
        fail_lines(&output),
        vec!["fail\t7-z\tunknown-ref".to_owned()],
        "only the invented row fails, on coverage:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        tally_line(&output),
        "anchors: 5/5 hold",
        "the tally counts expected refs, not table rows:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn fixture_empty_table_is_red() {
    let output = run_fixture("anchors-empty.tsv");
    assert!(!output.status.success(), "an empty table must fail");
    assert_eq!(
        fail_lines(&output),
        vec!["fail\ttable\tempty-table".to_owned()],
        "the empty table fails on vacuity, not silently:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        tally_line(&output),
        "anchors: 0/5 hold",
        "the empty tally still names the spec size:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn fixture_drifted_tree_is_red() {
    let output = run_fixture_root("killing-drift", "anchors.tsv");
    assert!(
        !output.status.success(),
        "a tree drifted under frozen pins must fail"
    );
    assert_eq!(
        fail_lines(&output),
        vec!["fail\t1.2\tneedle-absent".to_owned()],
        "only the drifted row fails, on the needle:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        tally_line(&output),
        "anchors: 4/5 hold",
        "the tally denominator stays the spec size:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn real_table_keeps_the_reclaim_row() {
    let table =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("anchors.tsv"))
            .expect("anchors.tsv is readable");
    let found = table.lines().any(|line| {
        let mut columns = line.split('\t');
        let file = columns.nth(2).unwrap_or_default();
        let item = columns.next().unwrap_or_default();
        file.ends_with("scanned_rebind/rebind_reclaim.rs") && item == "ScannedRebindCursor::reclaim"
    });
    assert!(
        found,
        "the table pins ScannedRebindCursor::reclaim in rebind_reclaim.rs"
    );
}
