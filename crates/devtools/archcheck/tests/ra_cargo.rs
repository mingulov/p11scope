// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Cargo loader tests: `load_cargo` drives `cargo metadata` with default
//! features, no dependencies and an empty sysroot, and consumers select
//! their member crate by root file. The archcheck crate analyzes itself
//! here (small, manifest-complete, offline-safe).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::api;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn stage_fixture(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("archcheck-{name}-{}-{id}", std::process::id()));
    let src = manifest_dir().join("tests/fixtures").join(name);
    copy_dir(&src, &dir);
    dir
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    let mut entries: Vec<_> = std::fs::read_dir(src)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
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

#[test]
fn ra_cargo_member_reexport_lists_declared() {
    // Dependency edges stay unloaded, but workspace membership is
    // proven: the public member re-export lists in declared form
    // (use text, call-site line), and the private member import
    // stays out.
    let root = stage_fixture("ra_cargo_member");
    let items = api::public_items(&root.join("app")).unwrap();
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(paths, vec!["Item", "good"], "unexpected API: {items:?}");
    let row = items.iter().find(|item| item.path == "Item").unwrap();
    assert_eq!(row.kind, "use", "{row:?}");
    assert_eq!(row.line, 7, "{row:?}");
    assert!(
        row.signature.contains("memberlib :: Item") || row.signature.contains("memberlib::Item"),
        "wrong provenance: {row:?}"
    );
}
