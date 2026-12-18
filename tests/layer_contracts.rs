//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Layer-edge and hot-path contracts (plan rows E3, E4; lane 81-T3).
//!
//! The first two tests run both ratchets against the real tree: they pass
//! only when `architecture/layers.toml` and `architecture/hot-path.toml`
//! match today's scan exactly. The rest plant violations in synthetic
//! trees (under `TMPDIR`) and require the exact typed verdict records.

use std::path::{Path, PathBuf};

use p11scope_layeredges::hotpath::{self, HotRecord};
use p11scope_layeredges::layers::{self, Direction, LayerRecord};

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The two ratchet tests: the recorded tables match the tree exactly.
#[test]
fn layers_ratchet_matches_tree() {
    let root = manifest_dir();
    let records =
        layers::check(&root, &root.join("architecture/layers.toml")).expect("layers check runs");
    assert_eq!(records, Vec::<LayerRecord>::new());
}

/// The two ratchet tests: the recorded tables match the tree exactly.
#[test]
fn hotpath_ratchet_matches_tree() {
    let root = manifest_dir();
    let records =
        hotpath::check(&root, &root.join("architecture/hot-path.toml")).expect("hot check runs");
    assert_eq!(records, Vec::<HotRecord>::new());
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
    let records =
        layers::check(tree.path(), &tree.path().join("layers.toml")).expect("layers check runs");
    assert_eq!(
        records,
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
    let records =
        layers::check(tree.path(), &tree.path().join("layers.toml")).expect("layers check runs");
    assert_eq!(
        records,
        vec![LayerRecord::NewEdge {
            from: "high".to_string(),
            to: "low".to_string(),
            count: 1,
            direction: Direction::Down,
        }]
    );
}

/// Growth past the recorded bound is red, with both counts.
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
    let records =
        layers::check(tree.path(), &tree.path().join("layers.toml")).expect("layers check runs");
    assert_eq!(
        records,
        vec![LayerRecord::EdgeGrew {
            from: "low".to_string(),
            to: "high".to_string(),
            observed: 2,
            allowed: 1,
        }]
    );
}

/// A recorded edge with nothing observed is red: the ratchet must be
/// lowered by removing it.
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
    let records =
        layers::check(tree.path(), &tree.path().join("layers.toml")).expect("layers check runs");
    assert_eq!(
        records,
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
    let records =
        layers::check(tree.path(), &tree.path().join("layers.toml")).expect("layers check runs");
    assert_eq!(
        records,
        vec![LayerRecord::UnassignedModule {
            module: "high".to_string(),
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
    let records =
        layers::check(tree.path(), &tree.path().join("layers.toml")).expect("layers check runs");
    assert_eq!(
        records,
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
    let records =
        layers::check(tree.path(), &tree.path().join("layers.toml")).expect("layers check runs");
    assert_eq!(
        records,
        vec![LayerRecord::NewEdge {
            from: "low".to_string(),
            to: "high".to_string(),
            count: 1,
            direction: Direction::Up,
        }]
    );
}

/// `super::` chains resolve against the file depth: one `super` from a
/// child module stays inside the owner (no edge), two escape to the root.
#[test]
fn super_chain_resolves_against_depth() {
    let tree = ScratchTree::named(
        "super",
        &[
            ("src/lib.rs", "pub mod foo;\npub mod low;\n"),
            ("src/foo/mod.rs", "pub fn f() {}\n"),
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
    let records =
        layers::check(tree.path(), &tree.path().join("layers.toml")).expect("layers check runs");
    assert_eq!(
        records,
        vec![LayerRecord::NewEdge {
            from: "high".to_string(),
            to: "low".to_string(),
            count: 1,
            direction: Direction::Down,
        }]
    );
}

const HOT_LIB: &str = "pub mod hot;\n";

/// A planted `dyn` in a hot file is red, with the observed count.
#[test]
fn planted_dyn_in_hot_file_is_red() {
    let tree = ScratchTree::named(
        "dyn",
        &[
            ("src/lib.rs", HOT_LIB),
            ("src/hot.rs", "pub trait T {}\npub fn f(x: &dyn T) {}\n"),
            (
                "hot.toml",
                "mode = \"ratchet\"\n[files]\n\"src/hot.rs\" = { dyn = 0, generics = 0 }\n",
            ),
        ],
    );
    let records =
        hotpath::check(tree.path(), &tree.path().join("hot.toml")).expect("hot check runs");
    assert_eq!(
        records,
        vec![HotRecord::DynGrew {
            file: "src/hot.rs".to_string(),
            observed: 1,
            allowed: 0,
        }]
    );
}

/// A planted generic parameter in a hot file is red, with the count.
#[test]
fn planted_generic_growth_is_red() {
    let tree = ScratchTree::named(
        "generic",
        &[
            ("src/lib.rs", HOT_LIB),
            ("src/hot.rs", "pub struct S<A>(A);\n"),
            (
                "hot.toml",
                "mode = \"ratchet\"\n[files]\n\"src/hot.rs\" = { dyn = 0, generics = 0 }\n",
            ),
        ],
    );
    let records =
        hotpath::check(tree.path(), &tree.path().join("hot.toml")).expect("hot check runs");
    assert_eq!(
        records,
        vec![HotRecord::GenericsGrew {
            file: "src/hot.rs".to_string(),
            observed: 1,
            allowed: 0,
        }]
    );
}

/// A listed hot file missing from the tree is red: lower the ratchet.
#[test]
fn stale_hot_file_is_red() {
    let tree = ScratchTree::named(
        "stalehot",
        &[
            ("src/lib.rs", HOT_LIB),
            ("src/hot.rs", "pub fn f() {}\n"),
            (
                "hot.toml",
                "mode = \"ratchet\"\n[files]\n\"src/gone.rs\" = { dyn = 0, generics = 0 }\n",
            ),
        ],
    );
    let records =
        hotpath::check(tree.path(), &tree.path().join("hot.toml")).expect("hot check runs");
    assert_eq!(
        records,
        vec![HotRecord::StaleHotFile {
            file: "src/gone.rs".to_string(),
        }]
    );
}

/// Counts below the recorded bound pass: the ratchet is an upper bound.
#[test]
fn hot_counts_below_bound_pass() {
    let tree = ScratchTree::named(
        "hotbelow",
        &[
            ("src/lib.rs", HOT_LIB),
            ("src/hot.rs", "pub trait T {}\npub fn f(x: &dyn T) {}\n"),
            (
                "hot.toml",
                "mode = \"ratchet\"\n[files]\n\"src/hot.rs\" = { dyn = 9, generics = 9 }\n",
            ),
        ],
    );
    let records =
        hotpath::check(tree.path(), &tree.path().join("hot.toml")).expect("hot check runs");
    assert_eq!(records, Vec::<HotRecord>::new());
}
