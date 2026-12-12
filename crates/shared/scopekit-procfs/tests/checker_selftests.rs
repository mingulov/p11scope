//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Meta-tests for `scripts/check-callers.py` itself: resolver
//! totality (every row resolution goes through the ONE exact
//! function) and the L1 row-enclosing unit probe (synthetic facts,
//! no extraction). Both run committed Python scripts and assert
//! their OK markers.

use std::path::PathBuf;
use std::process::Command;

fn lane_scripts() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts")
}

fn run_selftest(script: &str, extra_args: &[&str]) -> (bool, String) {
    let scripts = lane_scripts();
    let mut cmd = Command::new("timeout");
    cmd.arg("120")
        .arg("python3")
        .arg("-I")
        .arg(scripts.join(script));
    for arg in extra_args {
        cmd.arg(arg);
    }
    let out = cmd.output().expect("run checker self-test");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), combined)
}

#[test]
fn resolver_totality_holds() {
    let checker = lane_scripts().join("check-callers.py");
    let (ok, combined) = run_selftest(
        "check-resolver-totality.py",
        &[checker.to_str().expect("utf-8 checker path")],
    );
    assert!(ok, "resolver totality failed:\n{combined}");
    assert!(
        combined.contains("TOTALITY-OK"),
        "totality marker missing:\n{combined}"
    );
}

#[test]
fn row_enclosing_probe_passes() {
    let (ok, combined) = run_selftest("probe-row-enclosing.py", &[]);
    assert!(ok, "row-enclosing probe failed:\n{combined}");
    assert!(
        combined.contains("PROBE-OK"),
        "probe marker missing:\n{combined}"
    );
}
