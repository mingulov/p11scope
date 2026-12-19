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

/// Module renames count at the use site and resolve later uses:
/// `use crate::module as alias;` plus `alias::...` uses.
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
            count: 3,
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
/// `use crate::foo as f;` plus `f::...` uses are the only edge.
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
            count: 2,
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

/// Shared hot-path fixture: `a::seed` calls `b::work`. The `calls` tables
/// list both functions; individual tests vary the bodies and the bounds.
const HOT_LIB_AB: &str = "pub mod a;\npub mod b;\n";
const HOT_SEEDS: &str = "mode = \"ratchet\"\nseeds = [\"a::seed\"]\n[files]\n";

fn hot_tree(name: &str, a_rs: &str, b_rs: &str, files_toml: &str) -> ScratchTree {
    ScratchTree::named(
        name,
        &[
            ("src/lib.rs", HOT_LIB_AB),
            ("src/a.rs", a_rs),
            ("src/b.rs", b_rs),
            ("hot.toml", &format!("{HOT_SEEDS}{files_toml}")),
        ],
    )
}

const HOT_A: &str = "pub fn seed() {\n    crate::b::work();\n}\n";
const HOT_B: &str = "pub fn work() {}\n";
const HOT_FILES_AB: &str = concat!(
    "\"src/a.rs\" = { dyn = 0, generics = 0, calls = [\"seed\"] }\n",
    "\"src/b.rs\" = { dyn = 0, generics = 0, calls = [\"work\"] }\n",
);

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

/// A listed hot file missing from the tree is red: remove it.
#[test]
fn stale_hot_file_is_red() {
    let tree = hot_tree(
        "stalehot",
        HOT_A,
        HOT_B,
        &format!(
            "{HOT_FILES_AB}\"src/gone.rs\" = {{ dyn = 0, generics = 0, calls = [\"gone\"] }}\n"
        ),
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
        &HOT_FILES_AB.replace(
            "\"src/b.rs\" = { dyn = 0, generics = 0, calls = [\"work\"] }",
            "\"src/b.rs\" = { dyn = 2, generics = 0, calls = [\"work\"] }",
        ),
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
        &HOT_FILES_AB.replace(
            "\"src/b.rs\" = { dyn = 0, generics = 0, calls = [\"work\"] }",
            "\"src/b.rs\" = { dyn = 0, generics = 2, calls = [\"work\"] }",
        ),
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

/// A file reached from the per-event seeds that is not listed is red,
/// with the caller that pulled it in.
#[test]
fn unlisted_hot_file_is_red() {
    let tree = hot_tree(
        "unlisted",
        HOT_A,
        HOT_B,
        "\"src/a.rs\" = { dyn = 0, generics = 0, calls = [\"seed\"] }\n",
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![HotRecord::UnlistedHotFile {
            file: "src/b.rs".to_string(),
            via: "seed -> work (src/a.rs)".to_string(),
        }]
    );
}

/// A listed justification that is no longer reached from the seeds is red.
#[test]
fn stale_hot_call_is_red() {
    let tree = hot_tree(
        "stalecall",
        HOT_A,
        "pub fn work() {}\npub fn helper() {}\n",
        &HOT_FILES_AB.replace(
            "\"src/b.rs\" = { dyn = 0, generics = 0, calls = [\"work\"] }",
            "\"src/b.rs\" = { dyn = 0, generics = 0, calls = [\"work\", \"helper\"] }",
        ),
    );
    assert_eq!(
        check_hot(&tree, "hot.toml"),
        vec![HotRecord::StaleHotCall {
            file: "src/b.rs".to_string(),
            call: "helper".to_string(),
        }]
    );
}

/// Test-only code is invisible to the hot path: a `#[cfg(test)]` generic
/// does not count, and a test-only call into another file does not list
/// it.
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
            (
                "hot.toml",
                &format!(
                    "{HOT_SEEDS}\"src/a.rs\" = {{ dyn = 0, generics = 0, calls = [\"seed\", \"work_a\"] }}\n"
                ),
            ),
        ],
    );
    // `b.rs` is reached only from test code, and its test-only generic
    // does not count: the production closure is exactly `a.rs`.
    assert_eq!(check_hot(&tree, "hot.toml"), Vec::<HotRecord>::new());
}

/// Test-only generics do not count toward a listed file: the `#[test]`
/// function below adds a generic parameter that the ratchet must not see.
#[test]
fn hot_counts_skip_test_generics() {
    let tree = hot_tree(
        "hotnogen",
        HOT_A,
        "pub fn work() {}\n#[test]\nfn check<T>(x: T) -> T {\n    x\n}\n",
        HOT_FILES_AB,
    );
    assert_eq!(check_hot(&tree, "hot.toml"), Vec::<HotRecord>::new());
}

/// A test-only same-named function does not shadow the production callee:
/// the bare `work()` call in `seed` resolves to `b.rs` even though `c.rs`
/// defines a `#[cfg(test)]` `work` too.
#[test]
fn hot_test_name_does_not_shadow() {
    let tree = ScratchTree::named(
        "hotshadow",
        &[
            ("src/lib.rs", "pub mod a;\npub mod b;\npub mod c;\n"),
            ("src/a.rs", "pub fn seed() {\n    work();\n}\n"),
            ("src/b.rs", HOT_B),
            ("src/c.rs", "#[cfg(test)]\nfn work() {}\n"),
            ("hot.toml", &format!("{HOT_SEEDS}{HOT_FILES_AB}")),
        ],
    );
    assert_eq!(check_hot(&tree, "hot.toml"), Vec::<HotRecord>::new());
}
