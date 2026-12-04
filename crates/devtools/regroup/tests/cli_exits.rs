//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! CLI exit codes: 0 on an affirmative report, 1 on a refusal or a
//! not-regroup-only verdict, 2 on usage and hard errors. Reports stay
//! typed JSON on stdout in all three cases (errors explain on stderr).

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
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is JSON");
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
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    assert_eq!(report["ok"], false);
}

#[test]
fn cli_missing_args_exits_two() {
    let out = regroup().args(["plan", "--spec"]).arg("x").output().expect("run");
    assert_eq!(out.status.code(), Some(2));
    let out = regroup().output().expect("run");
    assert_eq!(out.status.code(), Some(2));
    let out = regroup().args(["bogus"]).output().expect("run");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn cli_missing_spec_exits_two() {
    // A hard error (unreadable spec) exits 2 with stderr text.
    let out = regroup()
        .args(["plan", "--spec"])
        .arg("no-such-spec.toml")
        .args(["--tree"])
        .arg("no-such-tree")
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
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
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    assert_eq!(report["ok"], false);
}
