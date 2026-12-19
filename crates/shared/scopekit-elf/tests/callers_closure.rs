//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! CALLERS.md closure: the committed checker (`scripts/check-callers.py`)
//! must confirm that every production hit record outside the proven
//! vendored owner has exactly one site row and every row matches a live
//! record. The checker's own `--self-test` and mutation set run by
//! hand (`scripts/check-callers-mutations.py`); this test is the gate
//! that a new unrowed call fails here, as in the sibling crates.

use std::path::PathBuf;
use std::process::Command;

#[test]
fn callers_inventory_closed() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .ancestors()
        .nth(3)
        .expect("crate sits three levels under the repo root")
        .to_path_buf();
    let script = manifest.join("scripts").join("check-callers.py");
    assert!(script.is_file(), "missing {}", script.display());
    let output = Command::new("python3")
        .arg("-I")
        .arg(&script)
        .current_dir(&root)
        .env("LC_ALL", "C")
        .output()
        .expect("python3 runs the inventory script");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "CALLERS.md closure check failed:\n{stdout}\n{stderr}"
    );
    let verdict = stdout
        .lines()
        .find(|line| line.starts_with("check-callers: green ("))
        .unwrap_or_else(|| panic!("the checker prints its green verdict:\n{stdout}"));
    let rows: usize = verdict
        .trim_start_matches("check-callers: green (")
        .split_whitespace()
        .next()
        .and_then(|word| word.parse().ok())
        .expect("the verdict carries the row count");
    assert!(rows > 0, "no site rows checked: {verdict}");
    assert!(
        stderr.contains("(vendor-owner --check ok)"),
        "the vendored copy was not proven by the run:\n{stderr}"
    );
}
