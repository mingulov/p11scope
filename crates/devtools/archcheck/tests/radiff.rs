// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential oracle: the old hand-written module resolver (kept
//! under `tests/oracle/`, used nowhere else) against the rust-analyzer
//! inventory.
//!
//! On every shape the old resolver modeled, both agree file by file.
//! On the Devin gap shapes the old resolver refused or misresolved,
//! the test pins the exact old failure beside the exact new answer,
//! so the improvement — and any regression — reads as data.

#[path = "oracle/modtree.rs"]
mod oracle;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use oracle::ModuleTree;
use p11scope_archcheck::excerpt::stage_excerpt;
use p11scope_archcheck::ra_tree::{display_key, load_source_dir};
use p11scope_archcheck::{ArchError, RefusalKind};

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

/// Every `*.rs` file under `dir`, sorted, without following symlinks.
fn rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn radiff_agrees_on_supported_api_fixtures() {
    for fixture in [
        "api",
        "api_nested",
        "api_orphan",
        "api_inline_priv",
        "api_pathchild",
        "api_privacy",
    ] {
        let root = stage_fixture(fixture);
        let src = root.join("src");
        let old = ModuleTree::for_crate(&src).unwrap();
        let loaded = load_source_dir(&root, &["src/lib.rs", "src/main.rs", "lib.rs", "main.rs"])
            .unwrap()
            .unwrap_or_else(|| panic!("{fixture}: RA found no crate root"));
        let mut public = BTreeMap::new();
        for info in loaded.inventory.modules_of(loaded.krate) {
            public.insert(info.path.clone(), info.public_chain);
        }
        let new = loaded.inventory.file_item_homes(loaded.krate);
        for file in rs_files(&src) {
            let rel = file.strip_prefix(&src).unwrap_or(&file).to_path_buf();
            let old_node = old.get(&file);
            let new_paths = new.get(&PathBuf::from(format!("src/{}", display_key(&rel))));
            match (old_node, new_paths) {
                (None, None) => {}
                (Some(node), Some(paths)) => {
                    assert_eq!(
                        paths[0],
                        node.path,
                        "{fixture}: path of {} differs: RA {:?} vs old {:?}",
                        rel.display(),
                        paths[0],
                        node.path
                    );
                    assert_eq!(
                        public.get(&node.path).copied(),
                        Some(node.public),
                        "{fixture}: publicity of {} differs",
                        rel.display()
                    );
                }
                (old, new) => panic!("{fixture}: {}: old {old:?} vs new {new:?}", rel.display()),
            }
        }
    }
}

#[test]
fn radiff_agrees_on_supported_layers_fixtures() {
    for fixture in ["layers_nested", "layers_path", "layers_terminal"] {
        let root = stage_fixture(fixture);
        let src = root.join("src");
        let old = ModuleTree::for_crate(&src).unwrap();
        let loaded = load_source_dir(&src, &["lib.rs", "main.rs"])
            .unwrap()
            .unwrap_or_else(|| panic!("{fixture}: RA found no crate root"));
        let new = loaded.inventory.file_item_homes(loaded.krate);
        for file in rs_files(&src) {
            let rel = file.strip_prefix(&src).unwrap_or(&file).to_path_buf();
            let old_node = old.get(&file);
            let new_paths = new.get(&PathBuf::from(display_key(&rel)));
            match (old_node, new_paths) {
                (None, None) => {}
                (Some(node), Some(paths)) => {
                    assert_eq!(
                        paths[0],
                        node.path,
                        "{fixture}: path of {} differs: RA {:?} vs old {:?}",
                        rel.display(),
                        paths[0],
                        node.path
                    );
                }
                (old, new) => panic!("{fixture}: {}: old {old:?} vs new {new:?}", rel.display()),
            }
        }
    }
    // The rootless fixtures (`layers`, `layers_super`): both sides
    // agree there is no tree (consumers fall back to file layout).
    for fixture in ["layers", "layers_super"] {
        let root = stage_fixture(fixture);
        let old = ModuleTree::for_crate(&root.join("src")).unwrap();
        assert!(
            old.root().is_none(),
            "{fixture}: old tree unexpectedly rooted"
        );
        let new = load_source_dir(&root.join("src"), &["lib.rs", "main.rs"]).unwrap();
        assert!(new.is_none(), "{fixture}: new tree unexpectedly rooted");
    }
}

#[test]
fn radiff_new_answers_gap_shapes() {
    // Raw identifiers: the old tree looked for `r#type.rs` and lost the
    // file; RA homes it under the escaped name.
    let root = stage_fixture("ra_raw_ident");
    let old = ModuleTree::for_crate(&root.join("src")).unwrap();
    assert!(
        old.get(&root.join("src/type.rs")).is_none(),
        "old tree unexpectedly homed type.rs"
    );
    let loaded = load_source_dir(&root, &["src/lib.rs", "src/main.rs", "lib.rs", "main.rs"])
        .unwrap()
        .unwrap();
    let new = loaded.inventory.file_item_homes(loaded.krate);
    assert_eq!(
        new.get(&PathBuf::from("src/type.rs")),
        Some(&vec![vec!["r#type".to_owned()]]),
        "RA homes: {new:?}"
    );

    // Conditional `#[path]`: the old tree ignored `cfg_attr` and lost
    // the file; RA evaluates `unix` and links it.
    let root = stage_fixture("ra_cfg_path");
    let old = ModuleTree::for_crate(&root.join("src")).unwrap();
    assert!(
        old.get(&root.join("src/mapped.rs")).is_none(),
        "old tree unexpectedly homed mapped.rs"
    );
    let loaded = load_source_dir(&root, &["src/lib.rs", "src/main.rs", "lib.rs", "main.rs"])
        .unwrap()
        .unwrap();
    let new = loaded.inventory.file_item_homes(loaded.krate);
    assert_eq!(
        new.get(&PathBuf::from("src/mapped.rs")),
        Some(&vec![vec!["conditional".to_owned()]]),
        "RA homes: {new:?}"
    );

    // `#[path]` escape: the old tree never walked outside `src/`; RA
    // homes the escaped file under the declared module.
    let root = stage_fixture("ra_path_escape");
    let loaded = load_source_dir(&root, &["src/lib.rs", "src/main.rs", "lib.rs", "main.rs"])
        .unwrap()
        .unwrap();
    let new = loaded.inventory.file_item_homes(loaded.krate);
    assert_eq!(
        new.get(&PathBuf::from("outside.rs")),
        Some(&vec![vec!["exposed".to_owned()]]),
        "RA homes: {new:?}"
    );

    // Duplicate inclusion: the old tree kept the first incarnation
    // only; RA homes both.
    let root = stage_fixture("ra_path_duplicate");
    let old = ModuleTree::for_crate(&root.join("src")).unwrap();
    let shared = root.join("src/shared.rs");
    assert_eq!(
        old.get(&shared).map(|node| node.path.clone()),
        Some(vec!["a".to_owned()]),
        "old tree did not keep exactly [a]"
    );
    let loaded = load_source_dir(&root, &["src/lib.rs", "src/main.rs", "lib.rs", "main.rs"])
        .unwrap()
        .unwrap();
    let new = loaded.inventory.file_item_homes(loaded.krate);
    assert_eq!(
        new.get(&PathBuf::from("src/shared.rs")),
        Some(&vec![vec!["a".to_owned()], vec!["b".to_owned()],]),
        "RA homes: {new:?}"
    );

    // `#[path]` on an inline module: the old tree refused; RA links.
    let root = stage_fixture("api_pathinline");
    let error = ModuleTree::for_crate(&root.join("src")).unwrap_err();
    match &error {
        ArchError::Unsupported { file, line, kind } => {
            assert_eq!(
                kind,
                &RefusalKind::Oracle("#[path] on an inline module".to_owned()),
                "wrong old refusal kind: {error:?}"
            );
            assert_eq!(
                file,
                &root.join("src/lib.rs").display().to_string(),
                "wrong old refusal file: {error:?}"
            );
            assert_eq!(*line, 6, "wrong old refusal line: {error:?}");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
    let loaded = load_source_dir(&root, &["src/lib.rs", "src/main.rs", "lib.rs", "main.rs"])
        .unwrap()
        .unwrap();
    let new = loaded.inventory.file_item_homes(loaded.krate);
    assert_eq!(
        new.get(&PathBuf::from("src/thread_files/tls.rs")),
        Some(&vec![vec!["thread".to_owned(), "local_data".to_owned(),]]),
        "RA homes: {new:?}"
    );
}

#[test]
fn radiff_excerpt_structure_matches() {
    // Single-root excerpts: the new homes extend the old paths with
    // exactly one synthesized root segment.
    for (fixture, files) in [
        ("moves_impl_split", vec!["parent.rs", "child.rs"]),
        ("moves_cfg_test", vec!["parent.rs", "tests.rs"]),
        ("moves_changed", vec!["parent.rs"]),
    ] {
        for side in ["base", "head"] {
            let root = stage_fixture(fixture);
            let dir = root.join(side);
            let rels: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
            let present: Vec<PathBuf> = rels
                .into_iter()
                .filter(|file| dir.join(file).is_file())
                .collect();
            let old = ModuleTree::for_files(&dir, &present).unwrap();
            let new = stage_excerpt(&dir, &present, "radiff").unwrap();
            for file in &present {
                let old_path = old
                    .get(file)
                    .unwrap_or_else(|| panic!("{fixture}/{side}: old lost {file:?}"))
                    .path
                    .clone();
                let new_paths = new.homes.get(file).unwrap_or_else(|| {
                    panic!("{fixture}/{side}: new lost {file:?} (old {old_path:?})")
                });
                assert_eq!(
                    &new_paths[0][1..],
                    old_path.as_slice(),
                    "{fixture}/{side}: {file:?}: new {:?} vs old {old_path:?}",
                    new_paths[0],
                );
            }
        }
    }
    // Multi-root excerpts: the old tree conflated every root at `[]`
    // while the staged crate distinguishes them; moves verdicts still
    // match (see the corpus), because both sides stage identically.
    let dir = std::env::temp_dir().join(format!(
        "archcheck-radiff-multi-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("left.rs"), "pub fn l() -> u32 {\n    1\n}\n").unwrap();
    std::fs::write(dir.join("right.rs"), "pub fn r() -> u32 {\n    2\n}\n").unwrap();
    let files = vec![PathBuf::from("left.rs"), PathBuf::from("right.rs")];
    let old = ModuleTree::for_files(&dir, &files).unwrap();
    assert_eq!(old.get(&files[0]).unwrap().path, Vec::<String>::new());
    assert_eq!(old.get(&files[1]).unwrap().path, Vec::<String>::new());
    let new = stage_excerpt(&dir, &files, "radiff").unwrap();
    let left = &new.homes[&files[0]][0];
    let right = &new.homes[&files[1]][0];
    assert_ne!(left, right, "staged roots unexpectedly conflated");
    assert_eq!(left.len(), 1, "unexpected left home: {left:?}");
    assert_eq!(right.len(), 1, "unexpected right home: {right:?}");
}
