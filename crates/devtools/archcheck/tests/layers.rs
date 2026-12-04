// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Layer-edge tests (M0.3 step 1).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::{ArchError, RefusalKind, layers};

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
    // in discovery.rs, one more path in the discovery/extra.rs child, a
    // two-branch group import (rename plus plain) and one glob; the
    // downward use in inspect_system.rs and the model use in discovery.rs
    // are not upward edges.
    assert_eq!(edge.count, 7, "{edge:?}");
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
    match &error {
        ArchError::UnknownModule { modules } => assert_eq!(
            modules,
            &vec!["discovery".to_owned()],
            "unexpected unknown modules: {error:?}"
        ),
        other => panic!("expected UnknownModule, got {other:?}"),
    }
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
    match &error {
        ArchError::UnknownModule { modules } => assert_eq!(
            modules,
            &vec!["tests_mod".to_owned()],
            "unexpected unknown modules: {error:?}"
        ),
        other => panic!("expected UnknownModule, got {other:?}"),
    }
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

#[test]
fn layers_root_file_has_no_layer_to_climb() {
    // The crate root module has no layer to climb from: references
    // in `lib.rs` itself are skipped, never edges and never an
    // unknown-module error for the empty top.
    let root = stage_fixture("layers_root_use");
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert!(edges.is_empty(), "expected no edges, got {edges:?}");
}

#[test]
fn layers_path_guards_skip_invalid() {
    // Every invalid path shape resolves nowhere and is skipped, never
    // misattributed: escaping `super` chains (import and body path),
    // nested keywords, a `self` path that stays under its module, and
    // a leading-colon path. Only the one valid import edges upward.
    let root = stage_fixture("layers_guards");
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert_eq!(edges.len(), 1, "expected one edge group, got {edges:?}");
    let edge = &edges[0];
    assert_eq!(edge.from_module, "mid", "{edge:?}");
    assert_eq!(edge.to_module, "sub", "{edge:?}");
    assert_eq!(edge.from_layer, "low", "{edge:?}");
    assert_eq!(edge.to_layer, "high", "{edge:?}");
    assert_eq!(edge.count, 1, "{edge:?}");
}

#[test]
fn layers_source_only_unknown_refuses() {
    // Without its row, the edge-sourcing `mid` module fails closed
    // through the source arm alone (its target is known).
    let root = stage_fixture("layers_guards");
    let table_path = root.join("layers.toml");
    let text = std::fs::read_to_string(&table_path).unwrap();
    let shortened = text.replace("mid = \"low\"\n", "");
    assert_ne!(text, shortened, "twin edit did not apply");
    std::fs::write(&table_path, shortened).unwrap();
    let table = layers::load_table(&table_path).unwrap();
    let error = layers::upward_edges(&root.join("src"), &table).unwrap_err();
    match &error {
        ArchError::UnknownModule { modules } => assert_eq!(
            modules,
            &vec!["mid".to_owned()],
            "unexpected unknown modules: {error:?}"
        ),
        other => panic!("expected UnknownModule, got {other:?}"),
    }
}

#[test]
fn layers_unknown_module_lists_once() {
    // `process` is unknown as a source (its own file) and as a
    // target (the discovery edge): the refusal still names it once.
    let root = stage_fixture("layers");
    let table_path = root.join("layers.toml");
    let text = std::fs::read_to_string(&table_path).unwrap();
    let shortened = text.replace("process = \"model\"\n", "");
    assert_ne!(text, shortened, "twin edit did not apply");
    std::fs::write(&table_path, shortened).unwrap();
    let table = layers::load_table(&table_path).unwrap();
    let error = layers::upward_edges(&root.join("src"), &table).unwrap_err();
    match &error {
        ArchError::UnknownModule { modules } => assert_eq!(
            modules,
            &vec!["process".to_owned()],
            "unexpected unknown modules: {error:?}"
        ),
        other => panic!("expected UnknownModule, got {other:?}"),
    }
}

#[test]
fn layers_target_only_unknown_refuses() {
    // A target with no walked file fails closed through the target
    // arm alone (every source file is known).
    let root = stage_fixture("layers");
    let discovery = root.join("src/discovery.rs");
    let text = std::fs::read_to_string(&discovery).unwrap();
    std::fs::write(&discovery, format!("{text}use crate::ghost::Thing;\n")).unwrap();
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let error = layers::upward_edges(&root.join("src"), &table).unwrap_err();
    match &error {
        ArchError::UnknownModule { modules } => assert_eq!(
            modules,
            &vec!["ghost".to_owned()],
            "unexpected unknown modules: {error:?}"
        ),
        other => panic!("expected UnknownModule, got {other:?}"),
    }
}

#[test]
fn layers_syntax_error_is_typed() {
    // An unparseable walked file is a typed parse error naming the
    // file, never a skipped file.
    let root = stage_fixture("layers");
    std::fs::write(root.join("src/bad.rs"), "pub fn broken( {}\n").unwrap();
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let error = layers::upward_edges(&root.join("src"), &table).unwrap_err();
    match &error {
        ArchError::Parse {
            file,
            line,
            message,
        } => {
            assert_eq!(
                file,
                &root.join("src/bad.rs").display().to_string(),
                "{error:?}"
            );
            assert_eq!(*line, 1, "{error:?}");
            assert!(!message.is_empty(), "empty message: {error:?}");
        }
        other => panic!("expected Parse, got {other:?}"),
    }
}

#[test]
fn layers_prod_only_unexpanded_include_refuses() {
    // A production-only unexpanded include refuses on the fixture
    // path (the test world stays silent).
    let root = stage_fixture("layers_testworld");
    let lib_rs = root.join("src/lib.rs");
    let text = std::fs::read_to_string(&lib_rs).unwrap();
    std::fs::write(
        &lib_rs,
        format!("{text}\n#[cfg(not(test))]\ninclude!(\"missing.rs\");\n"),
    )
    .unwrap();
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let error = layers::upward_edges(&root.join("src"), &table).unwrap_err();
    match &error {
        ArchError::Unsupported { file, line, kind } => {
            // Fixture loads report the crate-relative display form.
            assert_eq!(file, "lib.rs", "wrong refusal file: {error:?}");
            assert_eq!(*line, 13, "wrong refusal line: {error:?}");
            assert_eq!(
                kind,
                &RefusalKind::UnexpandedInclude,
                "wrong refusal kind: {error:?}"
            );
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

#[test]
fn layers_test_only_unexpanded_include_refuses() {
    // A test-only unexpanded include refuses on the fixture path
    // (the production world stays silent).
    let root = stage_fixture("layers_testworld");
    let lib_rs = root.join("src/lib.rs");
    let text = std::fs::read_to_string(&lib_rs).unwrap();
    std::fs::write(
        &lib_rs,
        format!("{text}\n#[cfg(test)]\ninclude!(\"missing.rs\");\n"),
    )
    .unwrap();
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let error = layers::upward_edges(&root.join("src"), &table).unwrap_err();
    match &error {
        ArchError::Unsupported { file, line, kind } => {
            // Fixture loads report the crate-relative display form.
            assert_eq!(file, "lib.rs", "wrong refusal file: {error:?}");
            assert_eq!(*line, 13, "wrong refusal line: {error:?}");
            assert_eq!(
                kind,
                &RefusalKind::UnexpandedInclude,
                "wrong refusal kind: {error:?}"
            );
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

#[test]
fn layers_cargo_unexpanded_include_refuses() {
    // Same refusal through `cargo metadata`: the selected crate's
    // unexpanded include fails the attribution load.
    let root = stage_fixture("layers_testworld");
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"layers-testworld\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let lib_rs = root.join("src/lib.rs");
    let text = std::fs::read_to_string(&lib_rs).unwrap();
    std::fs::write(&lib_rs, format!("{text}\ninclude!(\"missing.rs\");\n")).unwrap();
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let error = layers::upward_edges(&root.join("src"), &table).unwrap_err();
    match &error {
        ArchError::Unsupported { file, line, kind } => {
            assert_eq!(
                file,
                &lib_rs.display().to_string(),
                "wrong refusal file: {error:?}"
            );
            assert_eq!(*line, 12, "wrong refusal line: {error:?}");
            assert_eq!(
                kind,
                &RefusalKind::UnexpandedInclude,
                "wrong refusal kind: {error:?}"
            );
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}
