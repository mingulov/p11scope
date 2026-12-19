//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Layer-edge and hot-path contracts (plan rows E3, E4; lane 81-T3).
//!
//! The first two tests run both ratchets against the real tree over one
//! shared parse: they pass only when `architecture/layers.toml` and
//! `architecture/hot-path.toml` match today's scan exactly. The rest plant
//! violations in synthetic trees (under `TMPDIR`) and require the exact
//! typed verdict records.

use std::path::{Path, PathBuf};

use p11scope_layeredges::hotpath::{self, HotRecord};
use p11scope_layeredges::layers::{self, Direction, LayerRecord};
use p11scope_layeredges::scan;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Parse once, check both: the recorded tables match the tree exactly.
#[test]
fn layers_ratchet_matches_tree() {
    let root = manifest_dir();
    let parsed = scan::parse_tree(&root).expect("tree parses");
    let ratchet =
        layers::load_ratchet(&root.join("architecture/layers.toml")).expect("ratchet loads");
    assert_eq!(
        layers::check_parsed(&parsed, &ratchet),
        Vec::<LayerRecord>::new()
    );
}

/// Parse once, check both: the recorded tables match the tree exactly.
#[test]
fn hotpath_ratchet_matches_tree() {
    let root = manifest_dir();
    let parsed = scan::parse_tree(&root).expect("tree parses");
    let ratchet =
        hotpath::load_ratchet(&root.join("architecture/hot-path.toml")).expect("ratchet loads");
    assert_eq!(
        hotpath::check_parsed(&parsed, &ratchet).expect("hot check runs"),
        Vec::<HotRecord>::new()
    );
}

/// Scratch tree under `TMPDIR`, removed when the test passes (a failure
/// keeps it for inspection).
struct ScratchTree {
    root: PathBuf,
}

impl ScratchTree {
    fn named(name: &str, files: &[(&str, &str)]) -> Self {
        let root = std::env::temp_dir().join(format!("layeredges-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (rel, text) in files {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().expect("file has a parent"))
                .expect("create scratch dirs");
            std::fs::write(&path, text).expect("write scratch file");
        }
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for ScratchTree {
    fn drop(&mut self) {
        // Best-effort: a failed assertion leaves the tree for inspection.
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

fn check_layers(tree: &ScratchTree, ratchet: &str) -> Vec<LayerRecord> {
    let parsed = scan::parse_tree(tree.path()).expect("tree parses");
    let ratchet = layers::load_ratchet(&tree.path().join(ratchet)).expect("ratchet loads");
    layers::check_parsed(&parsed, &ratchet)
}

fn check_hot(tree: &ScratchTree, ratchet: &str) -> Vec<HotRecord> {
    let parsed = scan::parse_tree(tree.path()).expect("tree parses");
    let ratchet = hotpath::load_ratchet(&tree.path().join(ratchet)).expect("ratchet loads");
    hotpath::check_parsed(&parsed, &ratchet).expect("hot check runs")
}

const LOW_HIGH_LIB: &str = "pub mod low;\npub mod high;\n";
const LOW_HIGH_LAYERS: &str = r#"mode = "ratchet"
[[layers]]
name = "low"
level = 0
modules = ["low"]
[[layers]]
name = "high"
level = 1
modules = ["high", "root"]
[edges]
"#;

/// A planted upward edge is red, with the exact count and direction.
#[test]
fn planted_upward_edge_is_red() {
    let tree = ScratchTree::named(
        "upward",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            (
                "src/low.rs",
                "use crate::high::Alpha;\npub fn g() -> crate::high::Beta {\n    todo!()\n}\n",
            ),
            ("src/high.rs", "pub struct Alpha;\npub struct Beta;\n"),
            ("layers.toml", LOW_HIGH_LAYERS),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "low".to_string(),
            to: "high".to_string(),
            count: 2,
            direction: Direction::Up,
        }]
    );
}

/// A new downward edge also needs recording: the ratchet covers every
/// inter-layer edge, not just upward ones.
#[test]
fn planted_downward_edge_is_red() {
    let tree = ScratchTree::named(
        "downward",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            ("src/low.rs", "pub struct Thing;\n"),
            ("src/high.rs", "use crate::low::Thing;\n"),
            ("layers.toml", LOW_HIGH_LAYERS),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "high".to_string(),
            to: "low".to_string(),
            count: 1,
            direction: Direction::Down,
        }]
    );
}

/// Growth past the recorded count is red, with both counts.
#[test]
fn edge_growth_is_red() {
    let tree = ScratchTree::named(
        "grew",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            (
                "src/low.rs",
                "use crate::high::Alpha;\npub fn g() -> crate::high::Beta {\n    todo!()\n}\n",
            ),
            ("src/high.rs", "pub struct Alpha;\npub struct Beta;\n"),
            (
                "layers.toml",
                &format!("{LOW_HIGH_LAYERS}\"low -> high\" = 1\n"),
            ),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::EdgeGrew {
            from: "low".to_string(),
            to: "high".to_string(),
            observed: 2,
            recorded: 1,
        }]
    );
}

/// A recorded count above the observed one is red: the record must be
/// lowered, never sit above reality as an upper bound.
#[test]
fn edge_shrink_is_red() {
    let tree = ScratchTree::named(
        "shrank",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            ("src/low.rs", "use crate::high::Alpha;\n"),
            ("src/high.rs", "pub struct Alpha;\n"),
            (
                "layers.toml",
                &format!("{LOW_HIGH_LAYERS}\"low -> high\" = 2\n"),
            ),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::EdgeShrank {
            from: "low".to_string(),
            to: "high".to_string(),
            observed: 1,
            recorded: 2,
            suggestion: "lower the record to 1".to_string(),
        }]
    );
}

/// A recorded edge with nothing observed is red: remove the entry.
#[test]
fn stale_ratchet_entry_is_red() {
    let tree = ScratchTree::named(
        "stale",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            ("src/low.rs", "pub fn g() {}\n"),
            ("src/high.rs", "pub fn h() {}\n"),
            (
                "layers.toml",
                r#"mode = "ratchet"
[[layers]]
name = "low"
level = 0
modules = ["low", "root"]
[[layers]]
name = "mid"
level = 1
modules = []
[[layers]]
name = "high"
level = 2
modules = ["high"]
[edges]
"low -> mid" = 1
"#,
            ),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::StaleEdge {
            from: "low".to_string(),
            to: "mid".to_string(),
            allowed: 1,
        }]
    );
}

/// A top-level module with no layer is red (fail-closed inventory).
#[test]
fn unassigned_module_is_red() {
    let tree = ScratchTree::named(
        "unassigned",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            ("src/low.rs", "pub fn g() {}\n"),
            ("src/high.rs", "pub fn h() {}\n"),
            (
                "layers.toml",
                r#"mode = "ratchet"
[[layers]]
name = "low"
level = 0
modules = ["low", "root"]
[edges]
"#,
            ),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::UnassignedModule {
            module: "high".to_string(),
        }]
    );
}

/// Every use leaf counts, terminal module leaves included:
/// `use crate::module;` is one reference site.
#[test]
fn bare_module_import_is_red() {
    let tree = ScratchTree::named(
        "baremod",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            ("src/low.rs", "use crate::high;\n"),
            ("src/high.rs", "pub struct Alpha;\n"),
            ("layers.toml", LOW_HIGH_LAYERS),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "low".to_string(),
            to: "high".to_string(),
            count: 1,
            direction: Direction::Up,
        }]
    );
}

/// Class row "alias resolution" (removed): a new edge through an alias is
/// still a new edge, because the alias needs its own `use` line, which
/// counts once. Later `alias::...` uses are NOT counted (no alias map).
#[test]
fn renamed_module_import_is_red() {
    let tree = ScratchTree::named(
        "renamed",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            (
                "src/low.rs",
                "use crate::high as h;\npub fn g() -> h::A {\n    h::B\n}\n",
            ),
            ("src/high.rs", "pub struct A;\npub struct B;\n"),
            ("layers.toml", LOW_HIGH_LAYERS),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "low".to_string(),
            to: "high".to_string(),
            count: 1,
            direction: Direction::Up,
        }]
    );
}

/// Grouped use leaves each count: `use crate::{a, b::c}`.
#[test]
fn grouped_module_imports_are_red() {
    let tree = ScratchTree::named(
        "grouped",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            ("src/low.rs", "use crate::{high::Alpha, high::Beta};\n"),
            ("src/high.rs", "pub struct Alpha;\npub struct Beta;\n"),
            ("layers.toml", LOW_HIGH_LAYERS),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "low".to_string(),
            to: "high".to_string(),
            count: 2,
            direction: Direction::Up,
        }]
    );
}

/// `self::` in the crate root is `crate::`: `use self::low::X;` in
/// `lib.rs` is a root-to-module edge.
#[test]
fn self_import_in_root_is_red() {
    let tree = ScratchTree::named(
        "selfroot",
        &[
            ("src/lib.rs", "pub mod low;\nuse self::low::Thing;\n"),
            ("src/low.rs", "pub struct Thing;\n"),
            (
                "layers.toml",
                r#"mode = "ratchet"
[[layers]]
name = "low"
level = 0
modules = ["low"]
[[layers]]
name = "high"
level = 1
modules = ["root"]
[edges]
"#,
            ),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "high".to_string(),
            to: "low".to_string(),
            count: 1,
            direction: Direction::Down,
        }]
    );
}

/// Glob imports count once, at the `use` site (documented limitation:
/// the names the glob brings in are not resolved).
#[test]
fn glob_counted_at_use_site() {
    let tree = ScratchTree::named(
        "glob",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            ("src/low.rs", "use crate::high::*;\n"),
            ("src/high.rs", "pub struct Alpha;\n"),
            ("layers.toml", LOW_HIGH_LAYERS),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "low".to_string(),
            to: "high".to_string(),
            count: 1,
            direction: Direction::Up,
        }]
    );
}

/// Macro invocation paths count at the invocation; `macro_rules!`
/// definition bodies count zero (they are templates, not references).
#[test]
fn macro_path_counted_at_use_site() {
    let tree = ScratchTree::named(
        "macro",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            (
                "src/low.rs",
                "macro_rules! helper {\n    () => { crate::high::from_def() };\n}\npub fn g() {\n    crate::high::m!();\n}\n",
            ),
            ("src/high.rs", "pub fn from_def() {}\n"),
            ("layers.toml", LOW_HIGH_LAYERS),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "low".to_string(),
            to: "high".to_string(),
            count: 1,
            direction: Direction::Up,
        }]
    );
}

/// `super::` chains resolve against the tree depth, not the filesystem:
/// one `super` from a child module stays inside the owner; two escape to
/// the root.
#[test]
fn super_chain_resolves_against_depth() {
    let tree = ScratchTree::named(
        "super",
        &[
            ("src/lib.rs", "pub mod foo;\npub mod low;\n"),
            ("src/foo/mod.rs", "pub mod sub;\npub fn f() {}\n"),
            (
                "src/foo/sub.rs",
                "use super::Thing;\nuse super::super::low::T;\n",
            ),
            ("src/low.rs", "pub struct T;\n"),
            (
                "layers.toml",
                r#"mode = "ratchet"
[[layers]]
name = "low"
level = 0
modules = ["low"]
[[layers]]
name = "high"
level = 1
modules = ["foo", "root"]
[edges]
"#,
            ),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "high".to_string(),
            to: "low".to_string(),
            count: 1,
            direction: Direction::Down,
        }]
    );
}

/// A `mod.rs` anchor with a same-named top-level module elsewhere: the
/// child's `super::` stays module-internal and invents no edge. The
/// `use crate::foo as f;` line is the only counted edge (the `f::...` use
/// is not counted: no alias resolution).
#[test]
fn modrs_anchor_child_super_is_internal() {
    let tree = ScratchTree::named(
        "modrs",
        &[
            ("src/lib.rs", "pub mod foo;\npub mod low;\n"),
            (
                "src/foo/mod.rs",
                "pub mod child;\npub mod render;\npub fn run() {}\n",
            ),
            (
                "src/foo/child.rs",
                "use super::render::x;\npub fn c() { super::run(); }\n",
            ),
            ("src/foo/render.rs", "pub fn x() {}\n"),
            (
                "src/low.rs",
                "use crate::foo as f;\npub fn g() -> f::child::Thing {\n    todo!()\n}\n",
            ),
            (
                "layers.toml",
                r#"mode = "ratchet"
[[layers]]
name = "low"
level = 0
modules = ["low"]
[[layers]]
name = "high"
level = 1
modules = ["foo", "root"]
[edges]
"#,
            ),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "low".to_string(),
            to: "high".to_string(),
            count: 1,
            direction: Direction::Up,
        }]
    );
}

/// A `#[path]` top-level module owns its descendants: with `outer` and
/// the directory owner in different layers, the child's escaped `super::`
/// attributes to the `#[path]` module, not the directory prefix.
#[test]
fn path_module_owns_descendants() {
    let tree = ScratchTree::named(
        "pathdesc",
        &[
            (
                "src/lib.rs",
                "pub mod low;\n#[path = \"inner/mod.rs\"]\npub mod outer;\n",
            ),
            ("src/inner/mod.rs", "pub mod child;\npub struct Thing;\n"),
            (
                "src/inner/child.rs",
                "use super::Thing;\nuse super::super::low::T;\n",
            ),
            ("src/low.rs", "pub struct T;\n"),
            (
                "layers.toml",
                r#"mode = "ratchet"
[[layers]]
name = "low"
level = 0
modules = ["low"]
[[layers]]
name = "mid"
level = 1
modules = ["outer"]
[[layers]]
name = "high"
level = 2
modules = ["root"]
[edges]
"#,
            ),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "mid".to_string(),
            to: "low".to_string(),
            count: 1,
            direction: Direction::Down,
        }]
    );
}

/// Class row "shadowing resolution" (removed): a local module that
/// shadows a top-level name still counts as an edge to the namesake (an
/// accepted over-count; the real edge can never hide behind a shadow).
#[test]
fn shadowed_module_counts_as_edge() {
    let tree = ScratchTree::named(
        "shadow",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            (
                "src/low.rs",
                "mod high {\n    pub fn x() {}\n}\npub fn g() {\n    high::x();\n}\n",
            ),
            ("src/high.rs", "pub fn x() {}\n"),
            ("layers.toml", LOW_HIGH_LAYERS),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "low".to_string(),
            to: "high".to_string(),
            count: 1,
            direction: Direction::Up,
        }]
    );
}

/// Class row "cfg(test) leak": whole `#[cfg(test)]` modules, inline and
/// file-backed, are removed; nothing else is.
#[test]
fn cfg_test_modules_are_removed_from_layer_counts() {
    let tree = ScratchTree::named(
        "cfgtestmods",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            (
                "src/low.rs",
                concat!(
                    "#[cfg(test)]\nmod tests {\n    use crate::high::Alpha;\n}\n",
                    "#[cfg(test)]\nmod filed;\n",
                    "#[cfg(all(test, unix))]\nmod all_test {\n    use crate::high::Beta;\n}\n",
                ),
            ),
            ("src/low/filed.rs", "use crate::high::Alpha;\n"),
            ("src/high.rs", "pub struct Alpha;\npub struct Beta;\n"),
            ("layers.toml", LOW_HIGH_LAYERS),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        Vec::<LayerRecord>::new()
    );
}

/// The twin: test-only `use` items inside a production file and
/// `cfg(any(test, ..))` modules still count (only whole `cfg(test)` mods
/// are removed).
#[test]
fn cfg_test_items_and_any_test_modules_still_count() {
    let tree = ScratchTree::named(
        "cfgtestkept",
        &[
            ("src/lib.rs", LOW_HIGH_LIB),
            (
                "src/low.rs",
                concat!(
                    "#[cfg(test)]\nuse crate::high::Alpha;\n",
                    "#[cfg(any(test, unix))]\nmod either {\n    use crate::high::Beta;\n}\n",
                ),
            ),
            ("src/high.rs", "pub struct Alpha;\npub struct Beta;\n"),
            ("layers.toml", LOW_HIGH_LAYERS),
        ],
    );
    assert_eq!(
        check_layers(&tree, "layers.toml"),
        vec![LayerRecord::NewEdge {
            from: "low".to_string(),
            to: "high".to_string(),
            count: 2,
            direction: Direction::Up,
        }]
    );
}

/// Hot-path fixture: `a::seed` mentions `work`, defined in `b.rs`. The
/// ratchet declares the hot files; tests vary bodies, bounds and tables.
const HOT_LIB_AB: &str = "pub mod a;\npub mod b;\n";
const HOT_SEEDS: &str = "mode = \"ratchet\"\nseeds = [\"a::seed\"]\n[files]\n";

fn hot_toml(files_toml: &str, collisions_toml: &str) -> String {
    format!("{HOT_SEEDS}{files_toml}\n[collisions]\n{collisions_toml}")
}

fn hot_tree(name: &str, a_rs: &str, b_rs: &str, files_toml: &str) -> ScratchTree {
    hot_tree_with(name, a_rs, b_rs, files_toml, "")
}

fn hot_tree_with(
    name: &str,
    a_rs: &str,
    b_rs: &str,
    files_toml: &str,
    collisions_toml: &str,
) -> ScratchTree {
    ScratchTree::named(
        name,
        &[
            ("src/lib.rs", HOT_LIB_AB),
            ("src/a.rs", a_rs),
            ("src/b.rs", b_rs),
            ("hot.toml", &hot_toml(files_toml, collisions_toml)),
        ],
    )
}

const HOT_A: &str = "pub fn seed() {\n    crate::b::work();\n}\n";
const HOT_B: &str = "pub fn work() {}\n";
const HOT_FILES_AB: &str = concat!(
    "\"src/a.rs\" = { dyn = 0, generics = 0 }\n",
    "\"src/b.rs\" = { dyn = 0, generics = 0 }\n",
);
const HOT_FILES_A: &str = "\"src/a.rs\" = { dyn = 0, generics = 0 }\n";

fn hot_b_row(dyn_count: u64, generics: u64) -> String {
    format!(
        "\"src/a.rs\" = {{ dyn = 0, generics = 0 }}\n\"src/b.rs\" = {{ dyn = {dyn_count}, generics = {generics} }}\n"
    )
}

fn unlisted(file: &str, via: &str) -> HotRecord {
    HotRecord::UnlistedHotFile {
        file: file.to_string(),
        via: via.to_string(),
    }
}

/// A planted `dyn` in a hot file is red, with the observed count.
#[test]
fn planted_dyn_in_hot_file_is_red() {
    let tree = hot_tree(
        "dyn",
        HOT_A,
        "pub trait T {}\npub fn work(x: &dyn T) {}\n",
        HOT_FILES_AB,
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![HotRecord::DynGrew {
            file: "src/b.rs".to_string(),
            observed: 1,
            recorded: 0,
        }]
    );
}

/// Class row "sink/output excluded": a planted `dyn` in a declared file
/// that no seed reaches (the `sink.rs` shape: behind `dyn Write`) is red.
#[test]
fn planted_dyn_in_unreached_declared_file_is_red() {
    let tree = ScratchTree::named(
        "sinkdyn",
        &[
            ("src/lib.rs", "pub mod a;\npub mod sink;\n"),
            ("src/a.rs", "pub fn seed() {}\n"),
            (
                "src/sink.rs",
                "pub trait W {}\npub struct S;\npub fn plant(_: &dyn W) {}\n",
            ),
            (
                "hot.toml",
                &hot_toml(
                    "\"src/a.rs\" = { dyn = 0, generics = 0 }\n\"src/sink.rs\" = { dyn = 0, generics = 0 }\n",
                    "",
                ),
            ),
        ],
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![HotRecord::DynGrew {
            file: "src/sink.rs".to_string(),
            observed: 1,
            recorded: 0,
        }]
    );
}

/// A planted generic parameter in a hot file is red, with the count.
#[test]
fn planted_generic_growth_is_red() {
    let tree = hot_tree(
        "generic",
        HOT_A,
        "pub struct S<A>(A);\npub fn work(_: S<u8>) {}\n",
        HOT_FILES_AB,
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![HotRecord::GenericsGrew {
            file: "src/b.rs".to_string(),
            observed: 1,
            recorded: 0,
        }]
    );
}

/// `impl Trait` in argument position is an anonymous generic and counts.
#[test]
fn impl_trait_counts_as_generic() {
    let tree = hot_tree(
        "impltrait",
        HOT_A,
        "pub fn work(_: impl Sized) {}\n",
        HOT_FILES_AB,
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![HotRecord::GenericsGrew {
            file: "src/b.rs".to_string(),
            observed: 1,
            recorded: 0,
        }]
    );
}

/// A listed hot file missing from the tree is red: remove it.
#[test]
fn stale_hot_file_is_red() {
    let tree = hot_tree(
        "stalehot",
        HOT_A,
        HOT_B,
        &format!("{HOT_FILES_AB}\"src/gone.rs\" = {{ dyn = 0, generics = 0 }}\n"),
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![HotRecord::StaleHotFile {
            file: "src/gone.rs".to_string(),
        }]
    );
}

/// An observed `dyn` count below the recorded one is red: lower it.
#[test]
fn hot_dyn_shrink_is_red() {
    let tree = hot_tree(
        "dynshrink",
        HOT_A,
        "pub trait T {}\npub fn work(x: &dyn T) {}\n",
        &hot_b_row(2, 0),
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![HotRecord::DynShrank {
            file: "src/b.rs".to_string(),
            observed: 1,
            recorded: 2,
            suggestion: "lower the record to 1".to_string(),
        }]
    );
}

/// An observed generic count below the recorded one is red: lower it.
#[test]
fn hot_generics_shrink_is_red() {
    let tree = hot_tree(
        "genshrink",
        HOT_A,
        "pub struct S<A>(A);\npub fn work(_: S<u8>) {}\n",
        &hot_b_row(0, 2),
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![HotRecord::GenericsShrank {
            file: "src/b.rs".to_string(),
            observed: 1,
            recorded: 2,
            suggestion: "lower the record to 1".to_string(),
        }]
    );
}

/// A file outside the declared set that defines a mentioned name is red,
/// naming the file and the mentioning function.
#[test]
fn unlisted_hot_file_is_red() {
    let tree = hot_tree("unlisted", HOT_A, HOT_B, HOT_FILES_A);
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![unlisted("src/b.rs", "work (src/a.rs::seed)")]
    );
}

/// Class row "function values": a callee passed as a value, never called
/// in the seed, is still a mention and reaches the same-named function.
#[test]
fn call_through_fn_value_is_red() {
    let tree = hot_tree(
        "fnvalue",
        "pub fn seed() {\n    let f = work;\n    let _ = f;\n}\n",
        HOT_B,
        HOT_FILES_A,
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![unlisted("src/b.rs", "work (src/a.rs::seed)")]
    );
}

/// Class row "State method calls": a method call on a receiver of any
/// type reaches a same-named method in another file (here `impl State`
/// defined in two files, the Devin F1 shape).
#[test]
fn call_through_state_method_is_red() {
    let tree = ScratchTree::named(
        "statemethod",
        &[
            ("src/lib.rs", HOT_LIB_AB),
            (
                "src/a.rs",
                "pub struct State;\nimpl State {\n    pub fn observe(&mut self) {\n        self.apply_completed();\n    }\n}\npub fn seed(s: &mut State) {\n    s.observe();\n}\n",
            ),
            (
                "src/b.rs",
                "use crate::a::State;\nimpl State {\n    pub fn apply_completed(&mut self) {}\n}\n",
            ),
            ("hot.toml", &hot_toml(HOT_FILES_A, "")),
        ],
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![unlisted("src/b.rs", "apply_completed (src/a.rs::observe)")]
    );
}

/// Class row "ambiguous names": two same-named functions in two files are
/// both reached (the unique-name shortcut is gone).
#[test]
fn ambiguous_name_reaches_every_definition() {
    let tree = ScratchTree::named(
        "ambiguous",
        &[
            ("src/lib.rs", "pub mod a;\npub mod b;\npub mod c;\n"),
            ("src/a.rs", "pub fn seed() {\n    work();\n}\n"),
            ("src/b.rs", HOT_B),
            ("src/c.rs", HOT_B),
            ("hot.toml", &hot_toml(HOT_FILES_A, "")),
        ],
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![
            unlisted("src/b.rs", "work (src/a.rs::seed)"),
            unlisted("src/c.rs", "work (src/a.rs::seed)"),
        ]
    );
}

/// Class row "macro token streams": a call hidden inside a macro
/// invocation is a mention.
#[test]
fn call_inside_macro_tokens_is_red() {
    let tree = hot_tree(
        "macrotokens",
        "pub fn seed() {\n    println!(\"{}\", work());\n}\n",
        HOT_B,
        HOT_FILES_A,
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![unlisted("src/b.rs", "work (src/a.rs::seed)")]
    );
}

/// Class row "trait default methods": a default method body is a function
/// like any other, reached by name from the seed.
#[test]
fn call_to_trait_default_method_is_red() {
    let tree = hot_tree(
        "traitdefault",
        "pub fn seed(x: &dyn crate::b::Run) {\n    x.run_it();\n}\n",
        "pub trait Run {\n    fn run_it(&self) {}\n}\n",
        &hot_b_row(0, 0).replace("\"src/b.rs\" = { dyn = 0, generics = 0 }\n", ""),
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![
            unlisted("src/b.rs", "run_it (src/a.rs::seed)"),
            HotRecord::DynGrew {
                file: "src/a.rs".to_string(),
                observed: 1,
                recorded: 0,
            },
        ]
    );
}

/// A recorded collision is accepted exactly: green when the file count
/// matches, red when it grows, falls, or no hot function mentions it.
#[test]
fn collision_ratchet_is_exact() {
    let green = hot_tree_with("collgreen", HOT_A, HOT_B, HOT_FILES_A, "work = 1\n");
    assert_eq!(check_hot(&green, "hot.toml"), Vec::<HotRecord>::new());

    let grew = hot_tree_with("collgrew", HOT_A, HOT_B, HOT_FILES_A, "work = 0\n");
    assert_eq!(
        check_hot(&grew, "hot.toml"),
        vec![HotRecord::CollisionGrew {
            name: "work".to_string(),
            observed: 1,
            recorded: 0,
            files: vec!["src/b.rs".to_string()],
        }]
    );

    let shrank = hot_tree_with("collshrank", HOT_A, HOT_B, HOT_FILES_A, "work = 2\n");
    assert_eq!(
        check_hot(&shrank, "hot.toml"),
        vec![HotRecord::CollisionShrank {
            name: "work".to_string(),
            observed: 1,
            recorded: 2,
            suggestion: "lower the record to 1".to_string(),
        }]
    );

    let stale = hot_tree_with(
        "collstale",
        HOT_A,
        HOT_B,
        HOT_FILES_A,
        "work = 1\ngone = 3\n",
    );
    assert_eq!(
        check_hot(&stale, "hot.toml"),
        vec![HotRecord::StaleCollision {
            name: "gone".to_string(),
            recorded: 3,
        }]
    );
}

/// Walking continues through declared files: a callee reached only via a
/// second declared file's body is found there.
#[test]
fn walk_continues_through_declared_files() {
    let tree = ScratchTree::named(
        "chain",
        &[
            ("src/lib.rs", "pub mod a;\npub mod b;\npub mod c;\n"),
            ("src/a.rs", "pub fn seed() {\n    work();\n}\n"),
            ("src/b.rs", "pub fn work() {\n    leaf();\n}\n"),
            ("src/c.rs", "pub fn leaf() {}\n"),
            ("hot.toml", &hot_toml(HOT_FILES_AB, "")),
        ],
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![unlisted("src/c.rs", "leaf (src/b.rs::work)")]
    );
}

/// Class row "test code": a test-only call into another file does not
/// reach it, and a test-only generic does not count.
#[test]
fn hot_ignores_test_code() {
    let tree = ScratchTree::named(
        "hotcfg",
        &[
            ("src/lib.rs", HOT_LIB_AB),
            (
                "src/a.rs",
                "pub fn seed() {\n    work_a();\n}\npub fn work_a() {}\n#[cfg(test)]\nmod tests {\n    use crate::b::work_b;\n    #[test]\n    fn t() {\n        work_b();\n    }\n}\n",
            ),
            (
                "src/b.rs",
                "pub fn work_b() {}\n#[cfg(test)]\nmod tests {\n    pub fn extra<T>(x: T) -> T {\n        x\n    }\n}\n",
            ),
            ("hot.toml", &hot_toml(HOT_FILES_A, "")),
        ],
    );
    assert_eq!(check_hot(&tree, "hot.toml"), Vec::<HotRecord>::new());
}

/// Class row "test attribute shapes": `cfg(all(test, x))` items and
/// members are excluded from counts, and so are `#[test]` fns; each
/// planted `dyn` or generic below must NOT count.
#[test]
fn all_test_attribute_shapes_do_not_count() {
    let b_rs = concat!(
        "pub trait T {}\n",
        "pub struct S {\n    #[cfg(test)]\n    pub t: Box<dyn T>,\n}\n",
        "impl S {\n",
        "    #[cfg(all(test, unix))]\n    pub fn a(_: &dyn T) {}\n",
        "    #[cfg(all(unix, test))]\n    pub fn b<X>(_: X) {}\n",
        "    #[cfg(any(test, test))]\n    pub fn c(_: &dyn T) {}\n",
        "}\n",
        "#[cfg(all(test, unix))]\nfn d(_: &dyn T) {}\n",
        "#[test]\nfn e<X>(_: X) {}\n",
        "pub fn work() {}\n",
    );
    let tree = hot_tree("testshapes", HOT_A, b_rs, HOT_FILES_AB);
    assert_eq!(check_hot(&tree, "hot.toml"), Vec::<HotRecord>::new());
}

/// The twin: a `dyn` in a non-test impl method counts, and so do
/// `any(test, x)` and `not(test)` items (not test-only).
#[test]
fn non_test_and_any_test_shapes_count() {
    let b_rs = concat!(
        "pub trait T {}\n",
        "pub struct S;\n",
        "impl S {\n",
        "    pub fn live(_: &dyn T) {}\n",
        "    #[cfg(any(test, unix))]\n    pub fn either(_: &dyn T) {}\n",
        "    #[cfg(not(test))]\n    pub fn prod(_: &dyn T) {}\n",
        "    #[cfg(any())]\n    pub fn never(_: &dyn T) {}\n",
        "}\n",
        "pub fn work() {}\n",
    );
    let tree = hot_tree("livedyn", HOT_A, b_rs, HOT_FILES_AB);
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![HotRecord::DynGrew {
            file: "src/b.rs".to_string(),
            observed: 4,
            recorded: 0,
        }]
    );
}
