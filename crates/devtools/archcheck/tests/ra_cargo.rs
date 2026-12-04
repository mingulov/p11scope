// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Cargo loader tests: `load_cargo` drives `cargo metadata` with default
//! features, no dependencies and an empty sysroot, and consumers select
//! their member crate by root file. The archcheck crate analyzes itself
//! here (small, manifest-complete, offline-safe).

use std::path::PathBuf;

use p11scope_archcheck::api;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn ra_cargo_self_host_lists_lib_items() {
    let items = api::public_items(&manifest_dir()).unwrap();
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    for expected in [
        "moves",
        "moves::verify",
        "layers",
        "layers::upward_edges",
        "api",
        "api::public_items",
        "census",
        "sites",
        "excerpt",
        "excerpt::stage_excerpt",
        "ra_cfg",
        "ra_tree",
    ] {
        assert!(
            paths.contains(&expected),
            "missing {expected}; got {paths:?}"
        );
    }
    // The binary target is a separate crate and stays out of the
    // library listing.
    assert!(
        !paths.iter().any(|path| path.contains("main")),
        "binary items leaked: {paths:?}"
    );
}
