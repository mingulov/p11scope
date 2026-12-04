// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Layer-edge tests (M0.3 step 1).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::layers;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn stage_fixture(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("archcheck-{}-{}-{}", name, std::process::id(), id));
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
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
fn layers_counts_upward_edges_per_module_pair() {
    let root = stage_fixture("layers");
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert_eq!(edges.len(), 1, "expected one edge group, got {edges:?}");
    let edge = &edges[0];
    assert_eq!(edge.from_module, "discovery", "{edge:?}");
    assert_eq!(edge.to_module, "inspect_system", "{edge:?}");
    assert_eq!(edge.from_layer, "observer", "{edge:?}");
    assert_eq!(edge.to_layer, "commands", "{edge:?}");
    // One `use` plus two `crate::` paths (one nested in `assert_eq!`)
    // in discovery.rs, one more path in the discovery/extra.rs child; the
    // downward use in inspect_system.rs and the model use in discovery.rs
    // are not upward edges.
    assert_eq!(edge.count, 4, "{edge:?}");
    assert!(edge.sample.contains("discovery.rs"), "{edge:?}");
}

#[test]
fn layers_resolves_path_attr_modules() {
    // Files loaded through `#[path]` attribute to their declared module,
    // not to their directory: without the override map the layout tops
    // `nested` and `group` would fail as unknown modules.
    let root = stage_fixture("layers_path");
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert_eq!(edges.len(), 2, "expected two edge groups, got {edges:?}");
    assert_eq!(edges[0].from_module, "plain", "{edges:?}");
    assert_eq!(edges[0].to_module, "mapped", "{edges:?}");
    assert_eq!(edges[0].count, 2, "{edges:?}");
    assert_eq!(edges[1].from_module, "team", "{edges:?}");
    assert_eq!(edges[1].to_module, "mapped", "{edges:?}");
    assert_eq!(edges[1].count, 2, "{edges:?}");
}

#[test]
fn layers_resolves_super_and_self_edges() {
    // A deeply nested child naming a higher layer through `super::`
    // chains is an upward edge; `super::`/`self::` paths staying inside
    // the same top-level module are not.
    let root = stage_fixture("layers_super");
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert_eq!(edges.len(), 1, "expected one edge group, got {edges:?}");
    let edge = &edges[0];
    assert_eq!(edge.from_module, "discovery", "{edge:?}");
    assert_eq!(edge.to_module, "inspect_system", "{edge:?}");
    assert_eq!(edge.from_layer, "observer", "{edge:?}");
    assert_eq!(edge.to_layer, "commands", "{edge:?}");
    // One `use super::…` plus one `super::…` path in tick(), plus one more
    // path inside the inline `inner` module (four `super::` hops); the
    // same-module `super::helper`/`self::local` imports add nothing.
    assert_eq!(edge.count, 3, "{edge:?}");
    assert!(edge.sample.contains("tick.rs"), "{edge:?}");
}

#[test]
fn layers_resolves_nested_path_modules() {
    // `discovery/engine.rs` declares `#[path = "inventory.rs"]`, so the
    // file is `discovery::engine::inventory` (three deep) and its correct
    // three-`super` paths are upward edges.
    let root = stage_fixture("layers_nested");
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert_eq!(edges.len(), 1, "expected one edge group, got {edges:?}");
    let edge = &edges[0];
    assert_eq!(edge.from_module, "discovery", "{edge:?}");
    assert_eq!(edge.to_module, "inspect_system", "{edge:?}");
    assert_eq!(edge.count, 2, "{edge:?}");
    assert!(edge.sample.contains("inventory.rs"), "{edge:?}");

    // Negative control: the one-`super` form would not compile from that
    // depth (it stays inside `discovery`) and must produce no edge.
    let inventory = root.join("src/discovery/inventory.rs");
    let text = std::fs::read_to_string(&inventory).unwrap();
    let wrong = text.replace("super::super::super::", "super::");
    assert_ne!(text, wrong, "twin edit did not apply");
    std::fs::write(&inventory, wrong).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert!(edges.is_empty(), "one-super must stay home: {edges:?}");
}

#[test]
fn layers_resolves_terminal_modules() {
    // `use crate::inspect_system::helper;` names the module itself: with
    // the child a layer above, that is one upward edge even though the
    // parent module sits below.
    let root = stage_fixture("layers_terminal");
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert_eq!(edges.len(), 1, "expected one edge group, got {edges:?}");
    let edge = &edges[0];
    assert_eq!(edge.from_module, "discovery", "{edge:?}");
    assert_eq!(edge.to_module, "inspect_system", "{edge:?}");
    assert_eq!(edge.from_layer, "observer", "{edge:?}");
    assert_eq!(edge.to_layer, "commands", "{edge:?}");
    assert_eq!(edge.count, 1, "{edge:?}");

    // Negative twin: without the child row the helper inherits the model
    // layer and the same reference points downward (no edge).
    let table_path = root.join("layers.toml");
    let text = std::fs::read_to_string(&table_path).unwrap();
    let shortened = text.replace("\"inspect_system::helper\" = \"commands\"\n", "");
    assert_ne!(text, shortened, "twin edit did not apply");
    std::fs::write(&table_path, shortened).unwrap();
    let table = layers::load_table(&table_path).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert!(edges.is_empty(), "downward reference edged: {edges:?}");
}

#[test]
fn layers_unknown_module_is_an_error() {
    // A module without a table row must fail closed, not silently fall out
    // of the ratchet.
    let root = stage_fixture("layers");
    let table_path = root.join("layers.toml");
    let text = std::fs::read_to_string(&table_path).unwrap();
    let shortened = text.replace("discovery = \"observer\"\n", "");
    assert_ne!(text, shortened, "twin edit did not apply");
    std::fs::write(&table_path, shortened).unwrap();
    let table = layers::load_table(&table_path).unwrap();
    let error = layers::upward_edges(&root.join("src"), &table).unwrap_err();
    assert!(
        error.to_string().contains("discovery"),
        "unexpected error: {error}"
    );
}

#[test]
fn layers_attributes_test_world_path_modules() {
    // `renamed_tests.rs` compiles only under `cfg(test)`, as `tests_mod`:
    // attribution must union the test world, or the file falls back to
    // the layout top `renamed_tests` and fails as an unknown module.
    // The known-module set unions too: `mid` names the test-only
    // terminal module `tests_mod::sub` (its own child row), which a
    // production-only set would truncate to `tests_mod` and drop as
    // non-upward.
    let root = stage_fixture("layers_testworld");
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert_eq!(edges.len(), 2, "expected two edge groups, got {edges:?}");
    let edge = &edges[0];
    assert_eq!(edge.from_module, "mid", "{edge:?}");
    assert_eq!(edge.to_module, "tests_mod", "{edge:?}");
    assert_eq!(edge.from_layer, "low", "{edge:?}");
    assert_eq!(edge.to_layer, "high", "{edge:?}");
    assert_eq!(edge.count, 1, "{edge:?}");
    assert!(edge.sample.contains("mid.rs"), "{edge:?}");
    let edge = &edges[1];
    assert_eq!(edge.from_module, "tests_mod", "{edge:?}");
    assert_eq!(edge.to_module, "low_mod", "{edge:?}");
    assert_eq!(edge.from_layer, "low", "{edge:?}");
    assert_eq!(edge.to_layer, "high", "{edge:?}");
    assert_eq!(edge.count, 1, "{edge:?}");
    assert!(edge.sample.contains("renamed_tests.rs"), "{edge:?}");

    // Negative twin: without the `tests_mod` row the failure names the
    // test-world top, proving the file did not fall back to layout.
    let table_path = root.join("layers.toml");
    let text = std::fs::read_to_string(&table_path).unwrap();
    let shortened = text.replace("\"tests_mod\" = \"low\"\n", "");
    assert_ne!(text, shortened, "twin edit did not apply");
    std::fs::write(&table_path, shortened).unwrap();
    let table = layers::load_table(&table_path).unwrap();
    let error = layers::upward_edges(&root.join("src"), &table).unwrap_err();
    assert!(
        error.to_string().contains("tests_mod"),
        "unexpected error: {error}"
    );
}

#[test]
fn layers_falls_back_without_crate_root() {
    // No `lib.rs`/`main.rs`: attribution falls back to file layout,
    // and the unknown single segment skips (it names no known
    // module and no table row) instead of erroring.
    let root = stage_fixture("layers_noroot");
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert_eq!(edges.len(), 1, "expected one edge group, got {edges:?}");
    let edge = &edges[0];
    assert_eq!(edge.from_module, "a", "{edge:?}");
    assert_eq!(edge.to_module, "b", "{edge:?}");
    assert_eq!(edge.count, 1, "{edge:?}");
    assert!(edge.sample.contains("a.rs"), "{edge:?}");
}

#[test]
fn layers_attributes_test_world_through_cargo() {
    // Same union through `cargo metadata`: the manifest beside `src`
    // selects the cargo path, whose test load homes the renamed file.
    let root = stage_fixture("layers_testworld");
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"layers-testworld\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert_eq!(edges.len(), 2, "expected two edge groups, got {edges:?}");
    let edge = &edges[0];
    assert_eq!(edge.from_module, "mid", "{edge:?}");
    assert_eq!(edge.to_module, "tests_mod", "{edge:?}");
    assert_eq!(edge.count, 1, "{edge:?}");
    assert!(edge.sample.contains("mid.rs"), "{edge:?}");
    let edge = &edges[1];
    assert_eq!(edge.from_module, "tests_mod", "{edge:?}");
    assert_eq!(edge.to_module, "low_mod", "{edge:?}");
    assert_eq!(edge.count, 1, "{edge:?}");
    assert!(edge.sample.contains("renamed_tests.rs"), "{edge:?}");
}
