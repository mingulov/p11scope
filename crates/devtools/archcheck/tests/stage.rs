// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Excerpt staging tests: exact resolved homes per listed file, proving
//! the staged crate links flat declarations, inline modules and
//! `include!` fragments the way the recipe model needs them.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::excerpt::stage_excerpt;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn stage_side(files: &[(&str, &str)]) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("archcheck-stage-{}-{}", std::process::id(), id));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, content) in files {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }
    dir
}

fn homes_of(files: &[(&str, &str)]) -> Vec<(String, Vec<Vec<String>>)> {
    let dir = stage_side(files);
    let rels: Vec<PathBuf> = files.iter().map(|(name, _)| PathBuf::from(name)).collect();
    let tree = stage_excerpt(&dir, &rels, "stage-test").unwrap();
    let mut out: Vec<(String, Vec<Vec<String>>)> = tree
        .homes
        .into_iter()
        .map(|(file, paths)| (file.display().to_string(), paths))
        .collect();
    out.sort();
    out
}

#[test]
fn stage_flat_declaration_links() {
    let homes = homes_of(&[
        (
            "parent.rs",
            "mod child;\n\npub fn top() -> u32 {\n    2\n}\n",
        ),
        ("child.rs", "pub fn helper() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            (
                "child.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "child".to_owned()]]
            ),
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
        ],
        "flat declaration homes"
    );
}

#[test]
fn stage_include_fragments_home_to_including_module() {
    let homes = homes_of(&[
        (
            "parent.rs",
            "mod one {\n    include!(\"one.rs\");\n}\n\nmod two {\n    include!(\"two.rs\");\n}\n",
        ),
        ("one.rs", "pub fn moved() -> u32 {\n    1\n}\n"),
        ("two.rs", "pub fn other() -> u32 {\n    3\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            (
                "one.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "one".to_owned()]],
            ),
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
            (
                "two.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "two".to_owned()]],
            ),
        ],
        "include fragment homes"
    );
}

#[test]
fn stage_single_file_is_its_own_root() {
    let homes = homes_of(&[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")]);
    assert_eq!(
        homes,
        vec![("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]])],
        "single-file homes"
    );
}

#[test]
fn stage_strict_beats_basename() {
    // `mod x;` in `sub/parent.rs` links the strict neighbor `sub/x.rs`
    // even though `a/x.rs` sorts first and would win a basename-only
    // search; the unlinked file stays its own root.
    let homes = homes_of(&[
        ("sub/parent.rs", "mod x;\n"),
        ("sub/x.rs", "pub fn strict() -> u32 {\n    1\n}\n"),
        ("a/x.rs", "pub fn other() -> u32 {\n    2\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("a/x.rs".to_owned(), vec![vec!["x_0".to_owned()]]),
            (
                "sub/parent.rs".to_owned(),
                vec![vec!["parent_1".to_owned()]],
            ),
            (
                "sub/x.rs".to_owned(),
                vec![vec!["parent_1".to_owned(), "x".to_owned()]],
            ),
        ],
        "strict-before-basename homes"
    );
}

#[test]
fn stage_nested_declaration_links() {
    // A declaration nested in an inline module probes from below the
    // inline stack; the fixup backs out to the listed file.
    let homes = homes_of(&[
        ("parent.rs", "mod outer {\n    mod inner;\n}\n"),
        ("inner.rs", "pub fn deep() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            (
                "inner.rs".to_owned(),
                vec![vec![
                    "parent_0".to_owned(),
                    "outer".to_owned(),
                    "inner".to_owned(),
                ]],
            ),
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
        ],
        "nested-declaration homes"
    );
}

#[test]
fn stage_direct_path_basename_links() {
    // A direct `#[path]` whose strict join misses still links by
    // basename; the staged value is rewritten to the found file.
    let homes = homes_of(&[
        ("parent.rs", "#[path = \"x.rs\"]\nmod m;\n"),
        ("sub/x.rs", "pub fn mapped() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
            (
                "sub/x.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "m".to_owned()]],
            ),
        ],
        "direct-path-basename homes"
    );
}
