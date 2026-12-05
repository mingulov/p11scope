//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! CLI exit codes: 0 on an affirmative report, 1 on a refusal or a
//! not-regroup-only verdict, 2 on usage and hard errors. Every run
//! prints a strict-schema JSON report on stdout, including exit 2
//! (one typed record mirroring the error class); stderr keeps a
//! human line. Only `--help` prints text (no run, no report).

#[path = "common/mod.rs"]
mod common;

use std::process::Command;

use common::{fixture_tree, spec_text};

const ENGINE: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    ta: u32,\n    tb: u32,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            ta: 1,\n            tb: 2,\n        }\n    }\n}\n";
const TRACE: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub fn helper() -> u32 {\n    7\n}\n";

fn regroup() -> Command {
    Command::new(env!("CARGO_BIN_EXE_regroup"))
}

fn plan_tree(name: &str, fields: &[&str]) -> std::path::PathBuf {
    fixture_tree(
        name,
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", fields),
            ),
            ("src/engine.rs", ENGINE),
            ("src/engine/trace.rs", TRACE),
        ],
    )
}

#[test]
fn cli_plan_ok_exits_zero() {
    let tree = plan_tree("cli-plan-ok", &["ta", "tb"]);
    let out = regroup()
        .args(["plan", "--spec"])
        .arg(tree.join("spec.toml"))
        .args(["--tree"])
        .arg(&tree)
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    assert_eq!(report["ok"], true);
}

#[test]
fn cli_plan_refusal_exits_one() {
    let tree = plan_tree("cli-plan-no", &["ta", "ghost"]);
    let out = regroup()
        .args(["plan", "--spec"])
        .arg(tree.join("spec.toml"))
        .args(["--tree"])
        .arg(&tree)
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    assert_eq!(report["ok"], false);
}

fn assert_hard_error(out: &std::process::Output, kind: &str) {
    assert_eq!(out.status.code(), Some(2));
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is a JSON report");
    assert_eq!(report["schema"], "regroup-report/1");
    assert_eq!(report["ok"], false);
    let records = report["records"].as_array().expect("records array");
    assert_eq!(records.len(), 1, "one typed record");
    assert_eq!(records[0]["kind"], kind);
    assert!(!out.stderr.is_empty(), "stderr keeps a human line");
}

#[test]
fn cli_missing_args_exits_two() {
    let out = regroup()
        .args(["plan", "--spec"])
        .arg("x")
        .output()
        .expect("run");
    assert_hard_error(&out, "usage_error");
    let out = regroup().output().expect("run");
    assert_hard_error(&out, "usage_error");
    let out = regroup().args(["bogus"]).output().expect("run");
    assert_hard_error(&out, "usage_error");
}

#[test]
fn cli_missing_spec_exits_two() {
    // A hard error (unreadable spec) exits 2 with a typed JSON
    // report on stdout plus stderr text.
    let out = regroup()
        .args(["plan", "--spec"])
        .arg("no-such-spec.toml")
        .args(["--tree"])
        .arg("no-such-tree")
        .output()
        .expect("run");
    assert_hard_error(&out, "io_error");
}

#[test]
fn cli_bad_spec_schema_exits_two() {
    // Invalid spec TOML is a schema error report, not log text.
    let tree = fixture_tree("cli-bad-schema", &[("spec.toml", "schema_version = [\n")]);
    let out = regroup()
        .args(["plan", "--spec"])
        .arg(tree.join("spec.toml"))
        .args(["--tree"])
        .arg(&tree)
        .output()
        .expect("run");
    assert_hard_error(&out, "schema_error");
}

#[test]
fn cli_unparsable_tree_exits_two() {
    // An engine file syn cannot parse fails the run with a typed
    // parse report (plan loads the struct shape up front).
    let tree = fixture_tree(
        "cli-bad-parse",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", "pub struct Engine {\n    broken [\n"),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    let out = regroup()
        .args(["plan", "--spec"])
        .arg(tree.join("spec.toml"))
        .args(["--tree"])
        .arg(&tree)
        .output()
        .expect("run");
    assert_hard_error(&out, "parse_error");
}

#[test]
fn cli_help_prints_text() {
    // `--help` is not a run: text on stderr, exit 0, no report.
    let out = regroup().args(["--help"]).output().expect("run");
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
}

#[test]
fn cli_verify_not_only_exits_one() {
    // The bad-update corpus pair is not regroup-only.
    let case = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/corpus/guard_badupdate_no");
    let out = regroup()
        .args(["verify", "--spec"])
        .arg(case.join("spec.toml"))
        .args(["--base"])
        .arg(case.join("base"))
        .args(["--head"])
        .arg(case.join("head"))
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    assert_eq!(report["ok"], false);
}
