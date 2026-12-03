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
        std::fs::write(dir.join(name), content).unwrap();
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
