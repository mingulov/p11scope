//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Caller-anchor suite: every `CALLERS.md` row names the file holding
//! its item. See `anchors.tsv` and `scripts/check_anchors.py`.

use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for _ in 0..3 {
        assert!(root.pop(), "crate sits three levels under the repo root");
    }
    root
}

fn run_checker(mode: &str) -> String {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join("check_anchors.py");
    let output = Command::new("python3")
        .arg("-I")
        .arg(script)
        .arg(mode)
        .arg(repo_root())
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
