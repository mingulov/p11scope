// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! rust-analyzer resolution cases: every Devin finding from the m03
//! review rounds becomes a fixture the RA resolver answers exactly
//! (never refuses, never approximates).
//!
//! * `include!` fragments attribute to the including module, so a
//!   cross-module move through two includes rejects like the inline
//!   twin (fix3-1).
//! * Raw identifiers resolve by their unescaped file name while the
//!   display name keeps the marker (fix3-2).
//! * `cfg_attr(..., path = ...)` evaluates the real configuration
//!   (fix3-2).
//! * `#[path]` outside the walked tree and duplicate file inclusion
//!   list every incarnation (fix3-3).
//! * Glob re-exports expand to the actual exported names (fix3-4).
//! * Macro-generated items list with call-site positions, and a moved
//!   macro call rejects like any moved item.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::{api, layers, moves};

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

fn files(names: &[&str]) -> Vec<PathBuf> {
    names.iter().map(PathBuf::from).collect()
}

fn paths(items: &[p11scope_archcheck::api::ApiItem]) -> Vec<&str> {
    items.iter().map(|item| item.path.as_str()).collect()
}

#[test]
fn ra_include_rejects_cross_module_move() {
    // Devin fix3-1: `moved` travels from `one.rs` to `two.rs`, i.e.
    // from inline module `one` to inline module `two`. Both exist on
    // both sides, so this is a cross-module move and must reject with
    // both paths named, exactly like the InlineModMove corpus twin.
    let root = stage_fixture("ra_include");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs", "one.rs", "two.rs"]),
    )
    .unwrap();
    assert!(!report.is_move_only(), "expected a diff, got {report:?}");
    assert_eq!(report.changed.len(), 1, "{report:?}");
    assert!(report.changed[0].contains("fn moved"), "{report:?}");
    assert!(report.changed[0].contains("one"), "{report:?}");
    assert!(report.changed[0].contains("two"), "{report:?}");
    assert!(report.missing.is_empty(), "{report:?}");
    assert!(report.extra.is_empty(), "{report:?}");

    // Healthy twin: the same include structure compares move-only
    // against itself.
    let report = moves::verify(
        &root.join("base"),
        &root.join("base"),
        &files(&["parent.rs", "one.rs", "two.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
}

#[test]
fn ra_raw_ident_resolves() {
    // Devin fix3-2: `pub mod r#type;` lives in `type.rs`; the display
    // name keeps the source marker.
    let root = stage_fixture("ra_raw_ident");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["r#type", "r#type::raw_item", "visible"],
        "unexpected API inventory: {items:?}"
    );
    let raw = items
        .iter()
        .find(|item| item.path == "r#type::raw_item")
        .unwrap();
    assert_eq!(raw.kind, "fn", "{raw:?}");
    assert!(raw.file.ends_with("type.rs"), "{raw:?}");
    assert!(raw.line > 0, "{raw:?}");
    assert!(!raw.signature.is_empty(), "{raw:?}");
}

#[test]
fn ra_layers_counts_raw_ident_edges() {
    // The same misresolution fed `layers`: the `r#type` module names
    // the higher layer through ordinary `crate::` paths.
    let root = stage_fixture("ra_layers_raw");
    let table = layers::load_table(&root.join("layers.toml")).unwrap();
    let edges = layers::upward_edges(&root.join("src"), &table).unwrap();
    assert_eq!(edges.len(), 1, "expected one edge group, got {edges:?}");
    let edge = &edges[0];
    assert_eq!(edge.from_module, "r#type", "{edge:?}");
    assert_eq!(edge.to_module, "inspect_system", "{edge:?}");
    assert_eq!(edge.from_layer, "observer", "{edge:?}");
    assert_eq!(edge.to_layer, "commands", "{edge:?}");
    // One `use` plus one `crate::` path; the bare `count()` call is not
    // an attributed edge by design.
    assert_eq!(edge.count, 2, "{edge:?}");
    assert!(edge.sample.contains("type.rs"), "{edge:?}");
}

#[test]
fn ra_cfg_attr_path_resolves() {
    // Devin fix3-2: `#[cfg_attr(unix, path = "mapped.rs")]` is active
    // on Linux, so the items list under the declared module.
    let root = stage_fixture("ra_cfg_path");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["conditional", "conditional::conditional_item"],
        "unexpected API inventory: {items:?}"
    );
    let item = &items[1];
    assert_eq!(item.kind, "fn", "{item:?}");
    assert!(item.file.ends_with("mapped.rs"), "{item:?}");
}

#[test]
fn ra_path_escape_lists() {
    // Devin fix3-3: `#[path = "../outside.rs"]` names a file outside
    // the walked `src/` tree; it is still crate code and lists.
    let root = stage_fixture("ra_path_escape");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["exposed", "exposed::secret"],
        "unexpected API inventory: {items:?}"
    );
    let secret = &items[1];
    assert_eq!(secret.kind, "fn", "{secret:?}");
    assert!(secret.file.ends_with("outside.rs"), "{secret:?}");
}

#[test]
fn ra_path_duplicate_lists_both_incarnations() {
    // Devin fix3-3: one file included as two modules lists under both.
    let root = stage_fixture("ra_path_duplicate");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["a", "a::duplicated", "b", "b::duplicated"],
        "unexpected API inventory: {items:?}"
    );
    for item in &items {
        assert!(item.line > 0, "{item:?}");
        assert!(!item.signature.is_empty(), "{item:?}");
    }
}

#[test]
fn ra_glob_reexports_expand() {
    // Devin fix3-4: globs expand to the actual exported names, never a
    // pseudo-item. The declared `exported` shadows both globs that
    // would import it; named leaves shadow glob names; the nested
    // globs in `mid` and `mid::sub` expand transitively (including
    // through `super`); the enum glob expands to variants; the
    // private import stays out. (Trait globs are unstable, E0658, and
    // refuse; the `Things` trait pins the trait-method-only quirk.)
    let root = stage_fixture("ra_glob");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec![
            "Down",
            "Level",
            "Things",
            "Up",
            "again",
            "direct",
            "exported",
            "inner",
            "inner::exported",
            "mid",
            "mid::Level",
            "mid::Things",
            "mid::Things::thing",
            "mid::direct",
            "mid::exported",
            "mid::nested",
            "mid::nested::deep",
            "mid::sub",
            "mid::sub::Level",
            "mid::sub::Things",
            "mid::sub::direct",
            "mid::sub::exported",
            "mid::sub::nested",
            "mid::sub::sub",
            "nested",
            "sub",
        ],
        "unexpected API inventory: {items:?}"
    );
    let kinds: Vec<&str> = items.iter().map(|item| item.kind.as_str()).collect();
    assert_eq!(
        kinds,
        vec![
            "use",
            "use",
            "use",
            "use",
            "use",
            "use",
            "fn",
            "mod",
            "fn",
            "mod",
            "enum",
            "trait",
            "trait-method",
            "fn",
            "use",
            "mod",
            "fn",
            "mod",
            "use",
            "use",
            "use",
            "use",
            "use",
            "use",
            "use",
            "use",
        ],
        "unexpected kinds: {items:?}"
    );
    for name in [
        "Down", "Level", "Things", "Up", "again", "direct", "nested", "sub",
    ] {
        let item = items.iter().find(|item| item.path == name).unwrap();
        assert!(item.file.ends_with("lib.rs"), "{item:?}");
        assert!(item.signature.contains("pub use"), "{item:?}");
    }
    let nested_glob = items
        .iter()
        .find(|item| item.path == "mid::exported")
        .unwrap();
    assert_eq!(nested_glob.kind, "use", "{nested_glob:?}");
    assert!(nested_glob.file.ends_with("mid.rs"), "{nested_glob:?}");
    let super_glob = items
        .iter()
        .find(|item| item.path == "mid::sub::exported")
        .unwrap();
    assert_eq!(super_glob.kind, "use", "{super_glob:?}");
    assert!(super_glob.file.ends_with("mid.rs"), "{super_glob:?}");
    assert!(
        !paths(&items).iter().any(|path| path.contains("priv_name")),
        "private import leaked: {items:?}"
    );
}

#[test]
fn ra_unresolved_glob_refuses() {
    // Fail closed: a glob whose target resolves nowhere (here a
    // missing module; without a sysroot this also covers external
    // globs) is a typed refusal, never a pseudo-item or a silent skip.
    let root = stage_fixture("ra_glob_broken");
    let error = api::public_items(&root).unwrap_err();
    assert!(
        error.to_string().contains("unresolved glob re-export"),
        "unexpected error: {error}"
    );
}

#[test]
fn ra_cargo_external_glob_refuses() {
    // The cargo loader carries no sysroot either: `pub use std::*`
    // has no resolvable target and refuses the same way.
    let root = stage_fixture("ra_cargo_extglob");
    let error = api::public_items(&root).unwrap_err();
    assert!(
        error.to_string().contains("unresolved glob re-export"),
        "unexpected error: {error}"
    );
}

#[test]
fn ra_bin_prefers_lib_root() {
    // With both `src/lib.rs` and `src/main.rs` present, the library
    // wins root selection.
    let root = stage_fixture("ra_bin");
    let items = api::public_items(&root).unwrap();
    assert_eq!(paths(&items), vec!["from_lib"], "unexpected API: {items:?}");
}

#[test]
fn ra_cfg_gated_items_apply() {
    // `cfg` evaluates for real: the `windows`-gated item never
    // compiles on Linux and stays out of the inventory.
    let root = stage_fixture("ra_cfg_gated");
    let items = api::public_items(&root).unwrap();
    assert_eq!(paths(&items), vec!["lin"], "unexpected API: {items:?}");
}

#[test]
fn ra_include_api_lists_fragment_positions() {
    // `include!` content belongs to the including module and keeps
    // fragment file positions.
    let root = stage_fixture("ra_include_api");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["holder", "holder::frag_item"],
        "unexpected API inventory: {items:?}"
    );
    let item = &items[1];
    assert_eq!(item.kind, "fn", "{item:?}");
    assert!(item.file.ends_with("frag.rs"), "{item:?}");
    assert_eq!(item.line, 3, "{item:?}");
}

#[test]
fn ra_macro_items_list_with_call_site() {
    // Macro-generated items resolve as the compiler sees them: the
    // generated function lists with the macro call-site position.
    let root = stage_fixture("ra_macro_items");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["direct", "generated"],
        "unexpected API inventory: {items:?}"
    );
    let generated = items.iter().find(|item| item.path == "generated").unwrap();
    assert_eq!(generated.kind, "fn", "{generated:?}");
    assert!(generated.file.ends_with("lib.rs"), "{generated:?}");
    // The `make_api!(generated);` call site (line 14 of the fixture).
    assert_eq!(generated.line, 14, "{generated:?}");
    assert!(
        generated.signature.contains("generated"),
        "unexpected signature: {}",
        generated.signature
    );
}

#[test]
fn ra_macro_call_move_rejects() {
    // The macro call is an item with a module path: moving it between
    // pre-existing inline modules rejects like any moved item, and the
    // identical shape compares move-only.
    let root = stage_fixture("ra_macro_move");
    let report = moves::verify(
        &root.join("base"),
        &root.join("head"),
        &files(&["parent.rs"]),
    )
    .unwrap();
    assert!(!report.is_move_only(), "expected a diff, got {report:?}");
    assert_eq!(report.changed.len(), 1, "{report:?}");
    assert!(report.changed[0].contains("m!"), "{report:?}");
    let report = moves::verify(
        &root.join("base"),
        &root.join("base"),
        &files(&["parent.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
}

#[test]
fn ra_gated_items_participate_per_side() {
    // Excerpt sides evaluate the union of the features they mention,
    // so an item two sides wrote under a gate still proves out.
    let dir = std::env::temp_dir().join(format!(
        "archcheck-ra-gated-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    for side in ["base", "head"] {
        let side_dir = dir.join(side);
        std::fs::create_dir_all(&side_dir).unwrap();
        std::fs::write(
            side_dir.join("parent.rs"),
            "#[cfg(feature = \"x\")]\npub fn gated() -> u32 {\n    1\n}\n",
        )
        .unwrap();
    }
    let report =
        moves::verify(&dir.join("base"), &dir.join("head"), &files(&["parent.rs"])).unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");

    // Asymmetric twin: removing the gate reads as a changed envelope,
    // not a deletion — the union keeps the item visible on both sides.
    let dir = std::env::temp_dir().join(format!(
        "archcheck-ra-gated-asym-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    for side in ["base", "head"] {
        std::fs::create_dir_all(dir.join(side)).unwrap();
    }
    std::fs::write(
        dir.join("base/parent.rs"),
        "#[cfg(feature = \"x\")]\npub fn gated() -> u32 {\n    1\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("head/parent.rs"),
        "pub fn gated() -> u32 {\n    1\n}\n",
    )
    .unwrap();
    let report =
        moves::verify(&dir.join("base"), &dir.join("head"), &files(&["parent.rs"])).unwrap();
    assert!(!report.is_move_only(), "expected a diff, got {report:?}");
    assert_eq!(report.changed.len(), 1, "{report:?}");
    assert!(report.changed[0].contains("fn gated"), "{report:?}");
    assert!(report.missing.is_empty(), "{report:?}");
    assert!(report.extra.is_empty(), "{report:?}");
}

#[test]
fn ra_raw_ident_split_links() {
    // A raw-identifier child resolves by its unescaped file name, so
    // the approved split shape proves out through `r#type`.
    let dir = std::env::temp_dir().join(format!(
        "archcheck-ra-rawsplit-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    for side in ["base", "head"] {
        std::fs::create_dir_all(dir.join(side)).unwrap();
    }
    std::fs::write(
        dir.join("base/parent.rs"),
        "pub fn helper() -> u32 {\n    1\n}\n",
    )
    .unwrap();
    std::fs::write(dir.join("head/parent.rs"), "mod r#type;\n").unwrap();
    std::fs::write(
        dir.join("head/type.rs"),
        "pub fn helper() -> u32 {\n    1\n}\n",
    )
    .unwrap();
    let report = moves::verify(
        &dir.join("base"),
        &dir.join("head"),
        &files(&["parent.rs", "type.rs"]),
    )
    .unwrap();
    assert!(report.is_move_only(), "expected move-only, got {report:?}");
    assert_eq!(report.moved, 1, "{report:?}");
    assert_eq!(report.mods_created, 1, "{report:?}");
}
