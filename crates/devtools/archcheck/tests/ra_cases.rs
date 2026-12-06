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

use p11scope_archcheck::{ArchError, RefusalKind, api, layers, moves};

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
    // The module entry points at the declaration site, like the
    // previous inventory (not at the module file top).
    let module = items.iter().find(|item| item.path == "r#type").unwrap();
    assert_eq!(module.kind, "mod", "{module:?}");
    assert!(module.file.ends_with("lib.rs"), "{module:?}");
    assert!(module.line > 0, "{module:?}");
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
    // private import stays out. Grouped globs resolve each branch
    // from the shared prefix; raw-identifier segments resolve
    // unescaped; a broken private glob skips silently; a
    // function-body import never shadows the module glob. (Trait
    // globs are unstable, E0658, and refuse; the `Things` trait pins
    // the trait-method-only quirk.)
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
            "deep",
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
            "probe",
            "r#type",
            "r#type::probe",
            "r#type::probe::raw_deep",
            "r#type::raw_exported",
            "raw_deep",
            "raw_exported",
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
            "mod",
            "mod",
            "fn",
            "fn",
            "use",
            "use",
            "use",
        ],
        "unexpected kinds: {items:?}"
    );
    for name in [
        "Down",
        "Level",
        "Things",
        "Up",
        "again",
        "deep",
        "direct",
        "nested",
        "probe",
        "raw_deep",
        "raw_exported",
        "sub",
    ] {
        let item = items.iter().find(|item| item.path == name).unwrap();
        assert!(item.file.ends_with("lib.rs"), "{item:?}");
        assert!(item.signature.contains("pub use"), "{item:?}");
    }
    let raw_mod = items.iter().find(|item| item.path == "r#type").unwrap();
    assert_eq!(raw_mod.kind, "mod", "{raw_mod:?}");
    assert!(raw_mod.file.ends_with("lib.rs"), "{raw_mod:?}");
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
    // The body import above is invisible, and the `super::*` glob
    // does not re-export the private probe as public API (E0603).
    assert!(
        !paths(&items)
            .iter()
            .any(|path| path.contains("shadow_probe")),
        "private glob import leaked: {items:?}"
    );
}

#[test]
fn ra_unresolved_glob_refuses() {
    // Fail closed: a glob whose target resolves nowhere (here a
    // missing module; without a sysroot this also covers external
    // globs) is a typed refusal, never a pseudo-item or a silent skip.
    let root = stage_fixture("ra_glob_broken");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::UnresolvedGlobReexport,
        &root.join("src/lib.rs").display().to_string(),
        7,
    );
}

#[test]
fn ra_trait_glob_refuses() {
    // `use Trait::*` (trait associated items) is unstable, E0658: the
    // glob target is not a module or an enum, so the listing refuses
    // instead of guessing.
    let root = stage_fixture("ra_glob_trait");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::UnresolvedGlobReexport,
        &root.join("src/lib.rs").display().to_string(),
        8,
    );
}

/// A refusal is a typed record, not a message: exact variant, kind,
/// file and line.
fn assert_unsupported(error: &ArchError, kind: RefusalKind, file: &str, line: usize) {
    match error {
        ArchError::Unsupported {
            file: actual_file,
            line: actual_line,
            kind: actual_kind,
        } => {
            assert_eq!(actual_kind, &kind, "wrong refusal kind: {error:?}");
            assert_eq!(actual_file, file, "wrong refusal file: {error:?}");
            assert_eq!(*actual_line, line, "wrong refusal line: {error:?}");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

#[test]
fn ra_qualified_include_refuses() {
    // `std::include!` is valid Rust, but there is no `std` crate in
    // the loader, so the path never resolves: typed refusal, never
    // a silent drop of the included items.
    let root = stage_fixture("ra_std_include");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::UnresolvedIncludePath,
        &root.join("src/lib.rs").display().to_string(),
        8,
    );
}

#[test]
fn ra_aliased_include_refuses() {
    // `use std::include as inc;` cannot resolve without `std`, so the
    // aliased call is unresolved: typed refusal. Grouped form with an
    // unrelated second rename.
    let root = stage_fixture("ra_alias_include");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::UnresolvedIncludePath,
        &root.join("src/lib.rs").display().to_string(),
        10,
    );
}

#[test]
fn ra_missing_include_refuses() {
    // A plain include of a missing file resolves (prelude) but fails
    // expansion: typed refusal.
    let root = stage_fixture("ra_include_missing");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::UnexpandedInclude,
        &root.join("src/lib.rs").display().to_string(),
        7,
    );
}

#[test]
fn ra_computed_include_expands() {
    // A computed path from pure builtins evaluates eagerly, exactly
    // like a literal: the item lists (attributed to the call site,
    // since only literals map to fragment lines).
    let root = stage_fixture("ra_include_concat");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["holder", "holder::frag_item"],
        "unexpected API inventory: {items:?}"
    );
    let item = &items[1];
    assert_eq!(item.kind, "fn", "{item:?}");
    assert_eq!(
        item.file,
        root.join("src/lib.rs").display().to_string(),
        "{item:?}"
    );
    assert_eq!(item.line, 7, "{item:?}");
}

#[test]
fn ra_env_include_refuses() {
    // A computed path needing build-script values (`OUT_DIR` is never
    // set; build scripts do not run) fails expansion: typed refusal.
    let root = stage_fixture("ra_include_env");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::UnexpandedInclude,
        &root.join("src/lib.rs").display().to_string(),
        8,
    );
}

#[test]
fn ra_local_include_macro_lists() {
    // A user macro named `include` resolves locally and expands: no
    // refusal (the refusal is about builtins rust-analyzer cannot
    // prove, not about the spelling alone).
    let root = stage_fixture("ra_local_include");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["holder", "holder::via_local"],
        "unexpected API inventory: {items:?}"
    );
    let item = &items[1];
    assert_eq!(item.kind, "fn", "{item:?}");
    assert_eq!(item.line, 16, "{item:?}");
}

#[test]
fn ra_dead_include_stays_silent() {
    // A qualified include in configuration-dead code is never seen by
    // rust-analyzer, so it stays silent (no refusal for code that is
    // not compiled).
    let root = stage_fixture("ra_dead_include");
    let items = api::public_items(&root).unwrap();
    assert_eq!(paths(&items), vec!["live"], "unexpected API: {items:?}");
}

#[test]
fn ra_raw_string_include_lists() {
    // Raw-string literals unescape exactly as rust-analyzer reads
    // them: the fragment homes and keeps its positions.
    let root = stage_fixture("ra_raw_string_include");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["holder", "holder::frag_item"],
        "unexpected API inventory: {items:?}"
    );
    let item = &items[1];
    assert_eq!(item.kind, "fn", "{item:?}");
    assert!(item.file.ends_with("frag.rs"), "{item:?}");
    assert_eq!(item.line, 5, "{item:?}");
}

#[test]
fn ra_shadowed_include_lists() {
    // An unrenamed broken import of `include` does not shadow the
    // prelude: the call still resolves to the builtin and expands.
    let root = stage_fixture("ra_shadow_include");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["holder", "holder::frag_item"],
        "unexpected API inventory: {items:?}"
    );
}

#[test]
fn ra_cargo_external_glob_refuses() {
    // The cargo loader carries no sysroot either: `pub use std::*`
    // has no resolvable target and refuses the same way.
    let root = stage_fixture("ra_cargo_extglob");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::UnresolvedGlobReexport,
        &root.join("src/lib.rs").display().to_string(),
        8,
    );
}

#[test]
fn ra_first_node_line_skips_leading_trivia() {
    // A syntax node's range can cover leading trivia when it is the
    // first node in the file; item lines anchor at the first rendered
    // token instead (here the documentation line).
    let root = stage_fixture("ra_first_node");
    let items = api::public_items(&root).unwrap();
    assert_eq!(paths(&items), vec!["first"], "unexpected API: {items:?}");
    assert_eq!(items[0].line, 6, "{:?}", items[0]);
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
fn ra_cargo_bin_prefers_lib_root() {
    // Same preference through `cargo metadata`: the manifested
    // library wins over the binary.
    let root = stage_fixture("ra_bin_cargo");
    let items = api::public_items(&root).unwrap();
    assert_eq!(paths(&items), vec!["from_lib"], "unexpected API: {items:?}");
}

#[test]
fn ra_cfg_gated_items_apply() {
    // `cfg` evaluates for real: the `windows`-gated item never
    // compiles on Linux and stays out, while the feature mentioned
    // in source joins the union and its item lists.
    let root = stage_fixture("ra_cfg_gated");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["gated", "lin"],
        "unexpected API: {items:?}"
    );
}

#[test]
fn ra_cfg_attr_payload_feature_lists() {
    // A `cfg_attr` payload expanding to `cfg(feature = "x")` puts `x`
    // in the feature union, so the item compiles and lists (without
    // the payload the union is empty and the inventory is silent).
    let root = stage_fixture("ra_nested_cfg");
    let items = api::public_items(&root).unwrap();
    assert_eq!(paths(&items), vec!["nested"], "unexpected API: {items:?}");
    assert_eq!(items[0].line, 7, "{:?}", items[0]);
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
fn ra_fragment_positions_cover_every_item_kind() {
    // The fragment line search resolves each item kind (rust-analyzer
    // maps no lines inside `include!` content): every kind keeps its
    // fragment line, the triple-named associated items (`type`, `const`
    // and `fn` all called `same`, in opposite orders) prove the kind
    // gates and owner matching, the pathed impl proves last-segment
    // owner comparison, and nested (including same-named) inline
    // modules resolve through the suffix stacks.
    let root = stage_fixture("ra_frag_kinds");
    let items = api::public_items(&root).unwrap();
    for (path, kind, line) in [
        ("holder::frag_fn", "fn", 1),
        ("holder::FragStruct", "struct", 2),
        ("holder::FragEnum", "enum", 3),
        ("holder::FragUnion", "union", 4),
        ("holder::FRAG_CONST", "const", 5),
        ("holder::FRAG_STATIC", "static", 6),
        ("holder::FragAlias", "type", 7),
        ("holder::FragTrait", "trait", 8),
        ("holder::FragTrait::req", "trait-method", 8),
        ("holder::inner", "mod", 9),
        ("holder::inner::nested_fn", "fn", 9),
        ("holder::Owner", "struct", 10),
        ("holder::Owner::same", "assoc-type", 12),
        ("holder::Owner::same", "assoc-const", 13),
        ("holder::Owner::same", "method", 14),
        ("holder::Other", "struct", 16),
        ("holder::Other::same", "method", 18),
        ("holder::Other::same", "assoc-type", 19),
        ("holder::Other::same", "assoc-const", 20),
        ("holder::Outer::pathed", "method", 23),
        ("holder::outer", "mod", 25),
        ("holder::outer::deep", "mod", 26),
        ("holder::outer::deep::df", "fn", 27),
        ("holder::dup", "mod", 30),
        ("holder::dup::dup", "mod", 31),
        ("holder::dup::dup::dd", "fn", 32),
    ] {
        let found: Vec<_> = items
            .iter()
            .filter(|item| item.path == path && item.kind == kind)
            .collect();
        assert_eq!(found.len(), 1, "expected one {kind} {path}: {items:?}");
        assert!(
            found[0].file.ends_with("frag.rs"),
            "wrong file for {kind} {path}: {:?}",
            found[0]
        );
        assert_eq!(found[0].line, line, "wrong line for {kind} {path}");
    }
}

#[test]
fn ra_fragment_dup_names_follow_module_suffix() {
    // Same-named items in sibling inline modules inside one include
    // fragment: positions follow the module suffix, not the first
    // textual match.
    let root = stage_fixture("ra_frag_dups");
    let items = api::public_items(&root).unwrap();
    for (path, kind, line) in [
        ("holder::a::same", "fn", 2),
        ("holder::b::same", "fn", 9),
        ("holder::a::SA::same", "method", 5),
        ("holder::b::SB::same", "method", 12),
    ] {
        let found: Vec<_> = items
            .iter()
            .filter(|item| item.path == path && item.kind == kind)
            .collect();
        assert_eq!(found.len(), 1, "expected one {kind} {path}: {items:?}");
        assert!(
            found[0].file.ends_with("frag.rs"),
            "wrong file for {kind} {path}: {:?}",
            found[0]
        );
        assert_eq!(found[0].line, line, "wrong line for {kind} {path}");
    }
}

#[test]
fn ra_import_only_fragment_lists() {
    // A fragment with imports but no declarations still homes to its
    // module: the public re-export lists, the private import never.
    let root = stage_fixture("ra_multifrag1");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["holder", "holder::public_alias", "target"],
        "unexpected API inventory: {items:?}"
    );
    let the_alias = items
        .iter()
        .find(|item| item.path == "holder::public_alias")
        .unwrap();
    assert_eq!(the_alias.kind, "use", "{the_alias:?}");
    assert!(the_alias.file.ends_with("a.rs"), "{the_alias:?}");
    assert_eq!(the_alias.line, 7, "{the_alias:?}");
    assert!(
        the_alias.signature.contains("pub use") && the_alias.signature.contains("public_alias"),
        "{the_alias:?}"
    );
    assert!(
        !paths(&items).iter().any(|path| path.contains("private")),
        "private import leaked: {items:?}"
    );
}

#[test]
fn ra_two_fragments_share_import_state() {
    // Two fragments, one module: the public re-export lists exactly
    // once with its source signature (no supplement duplicate with
    // the target signature), and the private import in one fragment
    // never leaks through the other.
    let root = stage_fixture("ra_multifrag2");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec![
            "holder",
            "holder::anchor",
            "holder::other_anchor",
            "holder::public_alias",
            "target",
        ],
        "unexpected API inventory: {items:?}"
    );
    let found: Vec<_> = items
        .iter()
        .filter(|item| item.path == "holder::public_alias")
        .collect();
    assert_eq!(found.len(), 1, "duplicate re-export: {items:?}");
    assert!(
        found[0].signature.contains("pub use") && found[0].signature.contains("public_alias"),
        "wrong signature: {:?}",
        found[0]
    );
    assert!(
        !paths(&items).iter().any(|path| path.contains("private")),
        "private import leaked: {items:?}"
    );
}

#[test]
fn ra_three_fragments_and_inline_macro_use_list() {
    // Three fragments plus a macro-generated import inside an inline
    // module: every public name lists once, privates never.
    let root = stage_fixture("ra_multifrag3");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec![
            "holder",
            "holder::alpha",
            "holder::anchor_a",
            "holder::anchor_b",
            "holder::anchor_c",
            "holder::beta",
            "holder::inner",
            "holder::inner::generated_inner",
            "target",
        ],
        "unexpected API inventory: {items:?}"
    );
    let generated = items
        .iter()
        .find(|item| item.path == "holder::inner::generated_inner")
        .unwrap();
    assert_eq!(generated.kind, "use", "{generated:?}");
    assert!(generated.file.ends_with("lib.rs"), "{generated:?}");
    assert_eq!(generated.line, 7, "{generated:?}");
    assert!(
        generated.signature.contains("fn target"),
        "wrong signature: {:?}",
        generated
    );
    assert!(
        !paths(&items).iter().any(|path| path.contains("hidden")),
        "private import leaked: {items:?}"
    );
}

#[test]
fn ra_glob_in_second_fragment_reports_own_file() {
    // Glob leaves expand after every file of the module is visited,
    // but each row still carries the glob's own file and line.
    let root = stage_fixture("ra_glob_fragfile");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec![
            "holder",
            "holder::anchor",
            "holder::holder",
            "holder::target",
            "target",
        ],
        "unexpected API inventory: {items:?}"
    );
    for path in ["holder::holder", "holder::target"] {
        let item = items.iter().find(|item| item.path == path).unwrap();
        assert_eq!(item.kind, "use", "{item:?}");
        assert!(item.file.ends_with("b.rs"), "{item:?}");
        assert_eq!(item.line, 5, "{item:?}");
    }
}

#[test]
fn ra_macro_generated_use_lists() {
    // A macro-generated public re-export lists once, mirroring its
    // target (signature and position: it has no textual site of its
    // own).
    let root = stage_fixture("ra_macro_use");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["generated_alias", "target"],
        "unexpected API inventory: {items:?}"
    );
    let item = &items[0];
    assert_eq!(item.kind, "use", "{item:?}");
    assert_eq!(item.line, 6, "{item:?}");
    assert!(
        item.signature.contains("fn target"),
        "wrong signature: {item:?}"
    );
}

#[test]
fn ra_macro_generated_use_in_private_module_absent() {
    // Supplementation only sees names visible from outside the
    // crate: a macro-generated import inside a private module never
    // lists.
    let root = stage_fixture("ra_macro_use_priv");
    let items = api::public_items(&root).unwrap();
    assert_eq!(paths(&items), vec!["target"], "unexpected API: {items:?}");
}

#[test]
fn ra_macro_generated_same_name_use_lists() {
    // A macro-generated same-name re-export lists: the shadowing
    // rule compares (module, name), so a re-export of another
    // module's item is not mistaken for a local declaration.
    let root = stage_fixture("ra_macro_use_samename");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["exported", "inner", "inner::exported"],
        "unexpected API: {items:?}"
    );
    let item = items.iter().find(|item| item.path == "exported").unwrap();
    assert_eq!(item.kind, "use", "{item:?}");
}

#[test]
fn ra_dead_trait_alias_twin_stays_out() {
    // A cfg-dead trait alias never lists; the live twin does (GLM
    // fix2 #2 gate coverage). Not in the compiler oracle: trait
    // aliases are nightly-only (E0658), so rustc-stable cannot
    // decide this fixture; the tool models them deliberately.
    let root = stage_fixture("ox_dead_trait_alias");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["holder", "holder::Cloneable", "holder::LiveAlias", "live"],
        "unexpected API: {items:?}"
    );
}

#[test]
fn ra_unresolved_derive_stays_silent() {
    // An unresolvable derive never expands (no proc-macro server by
    // design) and never refuses: derives cannot produce listable
    // inherent items, so the struct lists normally. Boundary pin,
    // not oracle-decided.
    let root = stage_fixture("ox_unresolved_derive");
    let items = api::public_items(&root).unwrap();
    assert_eq!(paths(&items), vec!["S"], "unexpected API: {items:?}");
}

#[test]
fn ra_macro_generated_private_use_at_root_stays_out() {
    // A macro-generated private import at the crate root never
    // lists: visibility comes from the generating expansion, never
    // from root reachability (fix round 2, Devin #2).
    let root = stage_fixture("ra_macro_use_priv2");
    let items = api::public_items(&root).unwrap();
    assert_eq!(paths(&items), vec!["target"], "unexpected API: {items:?}");
}

#[test]
fn ra_macro_generated_inline_use_visibility_exact() {
    // Inline-module twins: the macro-generated public alias lists,
    // the private and `pub(crate)` ones stay out, and a cfg-dead
    // private twin never vetoes the live public binding.
    let root = stage_fixture("ra_macro_use_inline");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec![
            "holder",
            "holder::gated_alias",
            "holder::inline_pub",
            "target",
        ],
        "unexpected API: {items:?}"
    );
    let item = items
        .iter()
        .find(|item| item.path == "holder::inline_pub")
        .unwrap();
    assert_eq!(item.kind, "use", "{item:?}");
    assert!(
        item.signature.contains("fn target"),
        "wrong signature: {item:?}"
    );
}

#[test]
fn ra_macro_generated_glob_visibility_exact() {
    // Macro-generated globs: the public glob's names list (including
    // the `$crate`-rooted one), the private glob's names stay out,
    // and an explicit private import shadows a public glob.
    let root = stage_fixture("ra_macro_use_glob");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec![
            "dollar",
            "inner",
            "inner2",
            "inner2::dropped",
            "inner3",
            "inner3::dollar",
            "inner4",
            "inner4::both",
            "inner::kept",
            "kept",
        ],
        "unexpected API: {items:?}"
    );
    for path in ["dollar", "kept"] {
        let item = items.iter().find(|item| item.path == path).unwrap();
        assert_eq!(item.kind, "use", "{item:?}");
    }
    // The textual glob wins over the generated one: `kept` carries
    // the use text, not the target signature.
    let kept = items.iter().find(|item| item.path == "kept").unwrap();
    assert!(
        kept.signature.contains("pub use"),
        "wrong signature: {kept:?}"
    );
}

#[test]
fn ra_cfg_gated_uses_and_items_list_active_only() {
    // cfg-gated inventory: named uses, glob uses, ordinary items and
    // associated items list only on their active branch (fix round
    // 2, Devin #1).
    let root = stage_fixture("ra_cfg_use");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec![
            "S",
            "S::live_method",
            "active_alias",
            "inner",
            "inner::deep",
            "inner_active",
            "target",
        ],
        "unexpected API: {items:?}"
    );
    for (path, kind) in [
        ("S", "struct"),
        ("S::live_method", "method"),
        ("active_alias", "use"),
        ("inner", "mod"),
        ("inner::deep", "fn"),
        ("inner_active", "use"),
        ("target", "fn"),
    ] {
        let item = items.iter().find(|item| item.path == path).unwrap();
        assert_eq!(item.kind, kind, "{item:?}");
    }
}

#[test]
fn ra_self_import_binds_prefix_name() {
    // A textual `::{self}` import binds the path's last segment:
    // `inner` lists once as a re-export (no phantom `self` row, no
    // supplement fallback).
    let root = stage_fixture("ra_self_use");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["inner", "outer", "outer::inner", "outer::inner::deep"],
        "unexpected API: {items:?}"
    );
    let item = items.iter().find(|item| item.path == "inner").unwrap();
    assert_eq!(item.kind, "use", "{item:?}");
    assert!(
        item.signature.contains("outer :: inner :: { self }"),
        "wrong signature: {item:?}"
    );
}

#[test]
fn ra_cfg_malformed_use_refuses() {
    // A malformed cfg predicate refuses the listing with the
    // predicate line (11), not the item line (10: a benign
    // attribute sits first).
    let root = stage_fixture("ra_cfg_malformed_use");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::InvalidCfg,
        &root.join("src/lib.rs").display().to_string(),
        11,
    );
}

#[test]
fn ra_macro_generated_contradicted_bindings_refuse() {
    // Invalid code (the same leaf imported twice with different
    // visibility) refuses instead of picking a visibility silently.
    let root = stage_fixture("ra_macro_use_dup");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::ContradictedImportVisibility,
        &root.join("src/lib.rs").display().to_string(),
        23,
    );
}

#[test]
fn ra_fragment_cfg_twinned_modules_descend_active() {
    // cfg-twinned module declarations resolve on the live twin
    // (file and inline alike), and searches descend through the
    // live inline twin only.
    let root = stage_fixture("ra_mod_twins");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec![
            "holder",
            "holder::m",
            "holder::m::f",
            "twinned",
            "twinned::tfunc",
        ],
        "unexpected API: {items:?}"
    );
    for (path, kind, file, line) in [
        ("holder::m", "mod", "frag.rs", 9),
        ("holder::m::f", "fn", "frag.rs", 11),
        ("twinned", "mod", "lib.rs", 8),
    ] {
        let item = items.iter().find(|item| item.path == path).unwrap();
        assert_eq!(item.kind, kind, "{item:?}");
        assert!(item.file.ends_with(file), "{item:?}");
        assert_eq!(item.line, line, "{item:?}");
    }
}

#[test]
fn ra_macro_generated_malformed_call_cfg_refuses() {
    // A malformed cfg on a macro call refuses at the call node,
    // which starts at its attribute: here exactly the predicate
    // line (re-parsed attributes carry no spans to anchor finer).
    let root = stage_fixture("ra_macro_use_malformedcfg");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::InvalidCfg,
        &root.join("src/lib.rs").display().to_string(),
        16,
    );
}

#[test]
fn ra_fragment_cfg_malformed_refuses() {
    // A malformed cfg on a searched fragment item refuses with the
    // predicate line instead of guessing a twin.
    let root = stage_fixture("ra_frag_cfg_malformed");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::InvalidCfg,
        &root.join("src/frag.rs").display().to_string(),
        9,
    );
}

#[test]
fn ra_fragment_cfg_siblings_resolve_active_lines() {
    // cfg-exclusive duplicates in one fragment resolve to the active
    // branch's line: plain items, impl methods and trait methods
    // (fix round 2, Devin #3).
    let root = stage_fixture("ra_frag_cfgsibs");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec![
            "holder",
            "holder::S",
            "holder::S::same",
            "holder::T",
            "holder::T::tmethod",
            "holder::twinf",
        ],
        "unexpected API: {items:?}"
    );
    for (path, kind, line) in [
        ("holder::S::same", "method", 12),
        ("holder::T::tmethod", "trait-method", 27),
        ("holder::twinf", "fn", 20),
    ] {
        let item = items.iter().find(|item| item.path == path).unwrap();
        assert_eq!(item.kind, kind, "{item:?}");
        assert!(item.file.ends_with("frag.rs"), "{item:?}");
        assert_eq!(item.line, line, "{item:?}");
    }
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

#[test]
fn ra_nested_file_module_decl_site() {
    // A module declared in a nested file module attributes to the
    // declaring file: `a::b` is declared by `mod b;` in `a.rs`.
    let root = stage_fixture("ra_nested_decl");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["a", "a::b", "a::b::leaf"],
        "unexpected API inventory: {items:?}"
    );
    let module = items.iter().find(|item| item.path == "a::b").unwrap();
    assert_eq!(module.kind, "mod", "{module:?}");
    assert_eq!(
        module.file,
        root.join("src/a/mod.rs").display().to_string(),
        "{module:?}"
    );
    assert_eq!(module.line, 5, "{module:?}");
}

#[test]
fn ra_nonmodule_intermediate_glob_refuses() {
    // A glob descending through a non-module (here a function)
    // resolves nowhere even with a resolvable tail: typed refusal.
    let root = stage_fixture("ra_glob_nonmodule");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::UnresolvedGlobReexport,
        &root.join("src/lib.rs").display().to_string(),
        16,
    );
}

#[test]
fn ra_relative_glob_resolves_from_importing_module() {
    // A plain-path glob resolves from the importing module: root
    // names stay out.
    let root = stage_fixture("ra_glob_relative");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["mid", "mid::deep", "mid::inner", "mid::inner::deep"],
        "unexpected API inventory: {items:?}"
    );
}

#[test]
fn ra_self_glob_expands_importing_module() {
    // `use self::*` resolves from the importing module: root names
    // stay out, and the declaration shadows the glob row.
    // `use self::inner::*` resolves its prefix from the importing
    // module too (`inner` lives in `mid`, not at the root).
    let root = stage_fixture("ra_self_glob");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec![
            "mid",
            "mid::deep",
            "mid::inner",
            "mid::inner::deep",
            "mid::local",
            "top",
        ],
        "unexpected API inventory: {items:?}"
    );
}

#[test]
fn ra_super_above_root_refuses() {
    // `super::*` at the crate root climbs above the root: the public
    // glob resolves nowhere and refuses.
    let root = stage_fixture("ra_super_root");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::UnresolvedGlobReexport,
        &root.join("src/lib.rs").display().to_string(),
        10,
    );
}

#[test]
fn ra_macro_generated_alias_of_own_decl_lists() {
    // A macro-generated alias of the scope's own declaration is an
    // import under a new name: `bar` lists with the target position.
    let root = stage_fixture("ra_macro_own_alias");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["bar", "foo"],
        "unexpected API inventory: {items:?}"
    );
    let alias = &items[0];
    assert_eq!(alias.kind, "use", "{alias:?}");
    assert_eq!(alias.line, 6, "{alias:?}");
}

#[test]
fn ra_extern_priv_shadow_lists_without_leaf() {
    // A private `extern crate` shadows a public glob offering the
    // same leaf (rustc warns and resolves internal uses to the
    // crate; external type/value uses fail): the leaf is publicly
    // unusable, so no row lists. The oracle pins the crate valid;
    // the absence pins here (its `use` probe compiles with a
    // warning, so absence is unassertable there).
    let root = stage_fixture("ox_extern_priv_shadow");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["m", "m::Foo"],
        "unexpected API inventory: {items:?}"
    );
}

#[test]
fn ra_macro_target_kind_signatures() {
    // Generated imports alias their target: modules carry the
    // module row (declaration site); variants and macros have no
    // item text, so they fall back to the generating call.
    let root = stage_fixture("ox_macro_target_kinds");
    let items = api::public_items(&root).unwrap();
    let row = |path: &str| {
        items
            .iter()
            .find(|item| item.path == path && item.kind == "use")
            .unwrap_or_else(|| panic!("missing use row for {path}: {items:?}"))
    };
    let module = row("mod_alias");
    assert_eq!(module.signature, "pub mod inner", "{module:?}");
    assert_eq!(module.line, 7, "{module:?}");
    for path in ["picked", "macro_alias"] {
        let fallback = row(path);
        assert!(
            fallback.signature.contains("import_kinds"),
            "fallback carries the call: {fallback:?}"
        );
        assert_eq!(fallback.line, 31, "{fallback:?}");
    }
}

#[test]
fn ra_explicit_pub_shadows_glob_text() {
    // An explicit import shadows a glob offering the same leaf: the
    // row carries the explicit `use` text, not the glob's.
    let root = stage_fixture("ox_explicit_shadows_glob");
    let items = api::public_items(&root).unwrap();
    let row = items
        .iter()
        .find(|item| item.path == "x" && item.kind == "use")
        .unwrap_or_else(|| panic!("missing use row for x: {items:?}"));
    assert!(
        row.signature.contains("m :: x") || row.signature.contains("m::x"),
        "wrong provenance: {row:?}"
    );
}

#[test]
fn ra_nested_builtin_keeps_outer_expansion() {
    // The confined eager-builtin failure hides nothing: the outer
    // macro's items list, and the unexported macro itself never
    // does. (`fmt` is a trait-impl method, which never lists
    // anywhere: trait-impl methods report non-public visibility,
    // pre-existing and unrelated to the eager failure. Inherent
    // macro-generated methods list; see
    // `ra_macro_items_list_with_call_site`.)
    let root = stage_fixture("ox_nested_builtin");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["ObjectHandle", "good"],
        "unexpected API inventory: {items:?}"
    );
}

#[test]
fn ra_macro_include_refuses() {
    // `include!` inside a macro expansion refuses: its fragment has
    // no textual home, so its uses would attribute nowhere. Valid
    // Rust (rustc expands it), pinned as a fail-closed boundary.
    let root = stage_fixture("ox_macro_include");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::UnresolvedMacro,
        &root.join("src/lib.rs").display().to_string(),
        19,
    );
}

#[test]
fn ra_fragment_kinddups_keep_own_lines() {
    // Same name in two namespaces in one fragment: the function and
    // the record struct each report their own line (a unit struct
    // would collide in values; rustc E0428, see ox_dup_cross_ns).
    let root = stage_fixture("ra_frag_kinddups");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["holder", "holder::same", "holder::same"],
        "unexpected API inventory: {items:?}"
    );
    let func = items.iter().find(|item| item.kind == "fn").unwrap();
    assert_eq!(func.line, 1, "{func:?}");
    assert!(func.file.ends_with("frag.rs"), "{func:?}");
    let strukt = items.iter().find(|item| item.kind == "struct").unwrap();
    assert_eq!(strukt.line, 4, "{strukt:?}");
    assert!(strukt.file.ends_with("frag.rs"), "{strukt:?}");
    let holder = items.iter().find(|item| item.path == "holder").unwrap();
    assert_eq!(holder.kind, "mod", "{holder:?}");
    assert_eq!(holder.line, 6, "{holder:?}");
}

#[test]
fn ra_raw_use_name_keeps_marker() {
    // A named re-export under a raw-identifier leaf lists under the
    // emitted spelling, marker included.
    let root = stage_fixture("ra_raw_use_alias");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["r#match", "target"],
        "unexpected API inventory: {items:?}"
    );
    let reexport = items.iter().find(|item| item.kind == "use").unwrap();
    assert_eq!(reexport.line, 10, "{reexport:?}");
}

#[test]
fn ra_raw_self_import_refuses() {
    // A same-name re-export of the scope's own declaration is
    // invalid (rustc E0255): the listing refuses instead of doubling
    // the row. Previously this shape listed twice.
    let root = stage_fixture("ra_raw_use");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::ContradictedImportVisibility,
        &root.join("src/lib.rs").display().to_string(),
        11,
    );
}

#[test]
fn ra_macro_module_in_fragment_has_no_site() {
    // A directly generated module lists at its call-site line; a
    // macro invoked inside an include fragment does not expand under
    // rust-analyzer 0.0.369, so the fragment half stays silent (this
    // pins why the siteless-module fallback has no mutant).
    let root = stage_fixture("ra_macro_mod_frag");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["holder", "made_direct", "made_direct::g"],
        "unexpected API inventory: {items:?}"
    );
    let module = items
        .iter()
        .find(|item| item.path == "made_direct")
        .unwrap();
    assert_eq!(module.kind, "mod", "{module:?}");
    assert_eq!(module.line, 20, "{module:?}");
}

#[test]
fn ra_bare_star_refuses() {
    // `pub use *;` parses but names no path: the glob target is
    // empty and refuses rather than expanding the importing module.
    let root = stage_fixture("ra_use_star");
    let error = api::public_items(&root).unwrap_err();
    assert_unsupported(
        &error,
        RefusalKind::UnresolvedGlobReexport,
        &root.join("src/lib.rs").display().to_string(),
        6,
    );
}

#[test]
fn ra_symlink_escape_lists() {
    // Modules behind a symlinked directory are invisible to the
    // file walk (which never follows symlinks): only the escape
    // fixpoint loads them, for `#[path]`, `cfg_attr` paths and
    // `include!` alike. The link itself is test-local (Linux-only).
    let root = stage_fixture("ra_symlink_escape");
    std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["a", "a::fa", "b", "b::fb", "holder", "holder::ff"],
        "unexpected API inventory: {items:?}"
    );
}

#[test]
fn ra_include_escape_lists() {
    // An `include!` naming a file outside the walked `src/` tree
    // still loads through the escape fixpoint, like `#[path]`.
    let root = stage_fixture("ra_include_escape");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["holder", "holder::esc"],
        "unexpected API inventory: {items:?}"
    );
    let item = &items[1];
    assert_eq!(item.kind, "fn", "{item:?}");
    assert!(item.file.ends_with("outside.rs"), "{item:?}");
    assert_eq!(item.line, 5, "{item:?}");
}

#[test]
fn ra_glob_macro_lists_lenient() {
    // A glob crossing an exported macro lists the macro: macros stay
    // glob-lenient rather than vanish.
    let root = stage_fixture("ra_glob_macro");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec!["m", "m::m", "m::mm", "m::top", "mm", "top"],
        "unexpected API inventory: {items:?}"
    );
}

#[test]
fn ra_impl_for_reference_names_inner() {
    // Reference self types name through to the inner type:
    // `impl &Engine` owns `Engine::m`, directly and in a fragment.
    let root = stage_fixture("ra_impl_reftrait");
    let items = api::public_items(&root).unwrap();
    assert_eq!(
        paths(&items),
        vec![
            "Engine",
            "Engine::m",
            "holder",
            "holder::Gadget",
            "holder::Gadget::n",
        ],
        "unexpected API inventory: {items:?}"
    );
    let nested = items
        .iter()
        .find(|item| item.path == "holder::Gadget::n")
        .unwrap();
    assert!(nested.file.ends_with("frag.rs"), "{nested:?}");
    assert_eq!(nested.line, 4, "{nested:?}");
}
