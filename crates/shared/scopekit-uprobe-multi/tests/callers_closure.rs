//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Canonical ownership closure: exact caller hits, live declarations,
//! unique locked owner, and absent legacy paths. The committed guard
//! reports typed failures and counts independently of prose.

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
        verdict.owned > 0 && verdict.owned == verdict.expected_owned,
        "owned rows == actual declarations: {verdict:?}"
    );
    assert!(verdict.failures.is_empty(), "no failures: {verdict:?}");
}
