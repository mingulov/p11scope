//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! CALLERS.md closure: the committed inventory script must confirm that
//! every worktree line outside this lane's own crate directory that
//! names the old crate has exactly one caller row, that every caller
//! row matches a real hit line, that the PORTED rows equal the sibling
//! MIRRORS.toml copy rows with each marker on its item's declaration
//! line, and that the copy bytes equal the old file's. Decides on the
//! script's machine block.

#[path = "support/machine.rs"]
mod machine;

use std::path::PathBuf;

#[test]
fn callers_inventory_closed() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .ancestors()
        .nth(3)
        .expect("crate sits three levels under the repo root")
        .to_path_buf();
    // The allowlist entry comes from cargo: this package's own manifest
    // directory. Sibling shared crates are scanned, never excluded.
    let (ok, verdict) = machine::run_checker(&root, &manifest);
    assert!(ok, "CALLERS.md closure check failed: {verdict:?}");
    assert!(verdict.ok, "machine verdict is ok: {verdict:?}");
    assert!(
        verdict.universe > 0 && verdict.universe == verdict.cited,
        "hit records == cited tuples: {verdict:?}"
    );
    assert!(
        verdict.ported > 0 && verdict.ported == verdict.mirror_rows,
        "ported items == mirror rows: {verdict:?}"
    );
    assert!(verdict.failures.is_empty(), "no failures: {verdict:?}");
}
