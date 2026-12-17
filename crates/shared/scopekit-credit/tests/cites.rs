//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Prose line-cite suite: every `file.rs:line` cite in CALLERS.md,
//! ORACLE.md and the differential harness names its exact line: the
//! line holding its needle from `cites.tsv`. See `scripts/check_cites.py`.

use std::path::PathBuf;
use std::process::Command;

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
        .join("check_cites.py")
}

fn run_checker(args: &[&str]) -> String {
    let mut command = Command::new("python3");
    command.arg("-I").arg(checker_script());
    for arg in args {
        command.arg(arg);
    }
    let output = command
        .current_dir(repo_root())
        .output()
        .expect("python3 runs the cite checker");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "check_cites.py {args:?} failed:\n{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

/// Pinned prose-cite census: update the numbers together when a doc
/// edit intentionally adds or removes cites (the checker prints them).
const EXPECTED_CITES: usize = 425;
const EXPECTED_PAIRS: usize = 141;
const EXPECTED_ALLOWED: usize = 0;
const EXPECTED_NEEDLES: usize = 493;

#[test]
fn prose_cites_name_live_lines() {
    let root = repo_root();
    let stdout = run_checker(&["--check", root.to_str().expect("utf-8 root")]);
    let tally = stdout
        .lines()
        .find(|line| line.starts_with("cites OK "))
        .unwrap_or_else(|| panic!("checker reports its tally:\n{stdout}"));
    assert_eq!(
        tally,
        format!(
            "cites OK cites={EXPECTED_CITES} pairs={EXPECTED_PAIRS} \
             allowed={EXPECTED_ALLOWED} needles={EXPECTED_NEEDLES}"
        ),
        "the cite census only changes with the prose:\n{stdout}"
    );
}

#[test]
fn cite_misanchors_are_caught() {
    let stdout = run_checker(&["--self-test"]);
    assert!(
        stdout
            .lines()
            .any(|line| line == "cites self-test OK kills=31 passes=14"),
        "self-test reports its tally:\n{stdout}"
    );
}
