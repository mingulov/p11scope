//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/test_support/split_sources.rs
//! Header scan and descendant resolution for the split-aware reader.

use super::{cache, root_key, source_root};
use std::collections::{HashMap, HashSet};

/// The parent a file header claims: the value of the first doc line
/// that names a parent, among the first ten lines. A second line naming
/// a different parent, or an empty parent, panics (fail closed) instead
/// of silently attaching the file to the wrong root.
pub(super) fn parse_split_parent(rel: &str, head: &str) -> Option<String> {
    let mut found = None;
    for line in head.lines().take(10) {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("//!") else {
            continue;
        };
        let Some(parent) = rest.trim().strip_prefix("split-from:") else {
            continue;
        };
        let parent = parent.trim().to_string();
        if parent.is_empty() {
            panic!("split_sources: {rel}: empty split-from parent");
        }
        match &found {
            None => found = Some(parent),
            Some(previous) if *previous == parent => {}
            Some(previous) => panic!(
                "split_sources: {rel}: conflicting split-from parents {previous:?} and {parent:?}"
            ),
        }
    }
    found
}

/// The parent claimed by one file's header, if any. Reads only a 4 KiB
/// prefix (headers live at the top); a partial trailing line cut by the
/// cap is dropped so it can never parse half a parent.
fn header_parent_at(root: &std::path::Path, rel: &str) -> Option<String> {
    use std::io::Read as _;
    const CAP: usize = 4096;
    let file = std::fs::File::open(root.join(rel))
        .unwrap_or_else(|error| panic!("split_sources: cannot open {rel}: {error}"));
    let mut head = Vec::new();
    file.take(CAP as u64)
        .read_to_end(&mut head)
        .unwrap_or_else(|error| panic!("split_sources: cannot read {rel}: {error}"));
    let mut text = String::from_utf8_lossy(&head).into_owned();
    if head.len() == CAP && !text.ends_with('\n') {
        match text.rfind('\n') {
            Some(pos) => text.truncate(pos + 1),
            None => text.clear(),
        }
    }
    parse_split_parent(rel, &text)
}

/// Every `(file, parent)` pair claimed under `dir` (recursive, sorted
/// for stable output). Only regular `.rs` files are inspected;
/// symlinked directories are never descended into, so a link cycle
/// cannot hang the scan, and `target/` and `.git/` are skipped (build
/// output and version control never hold split sources). A missing
/// directory scans empty (the later file read fails naming the path);
/// an existing but unreadable directory panics instead of silently
/// dropping children.
pub(super) fn scan_dir_at(root: &std::path::Path, dir: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_string()];
    while let Some(current) = stack.pop() {
        let full = root.join(&current);
        let entries = match std::fs::read_dir(&full) {
            Ok(entries) => entries,
            Err(error) => {
                if full.exists() {
                    panic!("split_sources: cannot scan {current}: {error}");
                }
                continue;
            }
        };
        let mut entries: Vec<_> = entries
            .map(|entry| entry.expect("split_sources: scan entry"))
            .collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let kind = entry.file_type().expect("split_sources: scan file type");
            let name = entry.file_name().to_string_lossy().into_owned();
            if kind.is_dir() && (name == "target" || name == ".git") {
                continue;
            }
            let rel = if current.is_empty() {
                name
            } else {
                format!("{current}/{name}")
            };
            if kind.is_dir() {
                stack.push(rel);
            } else if kind.is_file()
                && rel.ends_with(".rs")
                && let Some(parent) = header_parent_at(root, &rel)
            {
                out.push((rel, parent));
            }
        }
    }
    out.sort();
    out
}

/// Cached scan of one directory for the current root.
pub(super) fn scan_cached(dir: &str) -> Vec<(String, String)> {
    let root = root_key();
    {
        let cached = cache().lock().expect("split_sources cache lock");
        if let Some(pairs) = cached.scans.get(&(root.clone(), dir.to_string())) {
            return pairs.clone();
        }
    }
    let pairs = scan_dir_at(&source_root(), dir);
    cache()
        .lock()
        .expect("split_sources cache lock")
        .scans
        .insert((root, dir.to_string()), pairs.clone());
    pairs
}

/// The directory whose headers decide the children of `path`.
pub(super) fn scan_dir_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(at) => &path[..at],
        None => "",
    }
}

/// Parent to sorted children from scan pairs.
fn children_map(pairs: &[(String, String)]) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for (file, parent) in pairs {
        map.entry(parent.clone()).or_default().push(file.clone());
    }
    for children in map.values_mut() {
        children.sort();
    }
    map
}

/// The files of `path`: `path` itself plus every file whose header chain
/// leads to it, path first and the rest in path order. Returns the file
/// list with each descendant's direct parent. Cycle-safe: every file is
/// visited once, so a header cycle terminates (and then fails the
/// declaration check of whoever reads through it).
pub(super) fn descendants_of(
    path: &str,
    pairs: &[(String, String)],
) -> (Vec<String>, HashMap<String, String>) {
    let map = children_map(pairs);
    let mut parent_of = HashMap::new();
    let mut seen = HashSet::from([path.to_string()]);
    let mut stack = vec![path.to_string()];
    while let Some(current) = stack.pop() {
        if let Some(children) = map.get(&current) {
            for child in children {
                if seen.insert(child.clone()) {
                    parent_of.insert(child.clone(), current.clone());
                    stack.push(child.clone());
                }
            }
        }
    }
    let mut files: Vec<String> = parent_of.keys().cloned().collect();
    files.sort();
    files.insert(0, path.to_string());
    (files, parent_of)
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    #[test]
    #[should_panic(expected = "conflicting split-from parents")]
    fn conflicting_split_parents_panic() {
        parse_split_parent(
            "src/foo/a.rs",
            "//! split-from: src/foo.rs\n//! split-from: src/other.rs\n",
        );
    }

    #[test]
    #[should_panic(expected = "empty split-from parent")]
    fn empty_split_parent_panics() {
        parse_split_parent("src/foo/a.rs", "//! split-from:   \n");
    }

    #[test]
    fn parent_header_ignores_other_doc_lines() {
        assert_eq!(
            parse_split_parent(
                "src/foo/a.rs",
                "//! SPDX-License-Identifier: GPL-3.0-or-later\n// split-from: src/nope.rs\nfn a() {}\n",
            ),
            None,
        );
        assert_eq!(parse_split_parent("src/foo/a.rs", "fn a() {}\n"), None,);
    }

    #[test]
    fn header_chain_two_levels_reads_in_path_order() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "mod b_child;\nmod a_child;\n");
        write(
            &dir,
            "src/foo/b_child.rs",
            &child("src/foo.rs", "mod grand;\n"),
        );
        write(
            &dir,
            "src/foo/a_child.rs",
            &child("src/foo.rs", "fn a() {}\n"),
        );
        write(
            &dir,
            "src/foo/b_child/grand.rs",
            &child("src/foo/b_child.rs", "fn g() {}\n"),
        );
        let (files, _) = descendants_of(
            "src/foo.rs",
            &scan_dir_at(dir.path(), scan_dir_of("src/foo.rs")),
        );
        assert_eq!(
            files,
            vec![
                "src/foo.rs".to_string(),
                "src/foo/a_child.rs".to_string(),
                "src/foo/b_child.rs".to_string(),
                "src/foo/b_child/grand.rs".to_string(),
            ]
        );
        let full = read_at(dir.path(), "src/foo.rs");
        assert!(full.contains("fn a() {}"), "{full:?}");
        assert!(full.contains("fn g() {}"), "{full:?}");
    }

    #[test]
    fn file_without_header_is_not_a_child() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "mod part;\nfn kept() {}\n");
        write(&dir, "src/foo/part.rs", "fn stray() {}\n");
        assert_eq!(
            read_at(dir.path(), "src/foo.rs"),
            "mod part;\nfn kept() {}\n"
        );
        assert_eq!(header_parent_at(dir.path(), "src/foo/part.rs"), None);
    }

    #[test]
    fn sibling_root_children_are_excluded() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn foo() {}\n");
        write(&dir, "src/bar.rs", "mod part;\n");
        write(
            &dir,
            "src/bar/part.rs",
            &child("src/bar.rs", "fn bar_part() {}\n"),
        );
        let full = read_at(dir.path(), "src/foo.rs");
        assert!(!full.contains("bar_part"), "{full:?}");
        assert!(
            read_at(dir.path(), "src/bar.rs").contains("bar_part"),
            "{full:?}"
        );
    }

    #[test]
    fn header_cycle_terminates() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn root() {}\n");
        write(&dir, "src/foo/a.rs", &child("src/foo/b.rs", "fn a() {}\n"));
        write(&dir, "src/foo/b.rs", &child("src/foo/a.rs", "fn b() {}\n"));
        let (files, _) = descendants_of(
            "src/foo/a.rs",
            &scan_dir_at(dir.path(), scan_dir_of("src/foo/a.rs")),
        );
        assert_eq!(
            files,
            vec!["src/foo/a.rs".to_string(), "src/foo/b.rs".to_string()]
        );
    }

    #[test]
    fn scan_ignores_symlinked_trees() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn foo() {}\n");
        write(
            &dir,
            "src/real/part.rs",
            &child("src/foo.rs", "fn part() {}\n"),
        );
        std::os::unix::fs::symlink(dir.path().join("src/real"), dir.path().join("src/linked"))
            .expect("symlink");
        let pairs = scan_dir_at(dir.path(), "src");
        assert_eq!(
            pairs,
            vec![("src/real/part.rs".to_string(), "src/foo.rs".to_string())]
        );
    }

    #[test]
    fn unreadable_scan_dir_panics() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn foo() {}\n");
        let blocked = dir.path().join("src/blocked");
        std::fs::create_dir(&blocked).expect("blocked dir");
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        if std::fs::read_dir(&blocked).is_ok() {
            return;
        }
        let result = std::panic::catch_unwind(|| scan_dir_at(dir.path(), "src"));
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o700))
            .expect("chmod back");
        let error = result.expect_err("unreadable dir must panic");
        let message = error
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                error
                    .downcast_ref::<&str>()
                    .map(|message| (*message).to_string())
            })
            .unwrap_or_default();
        assert!(
            message.contains("cannot scan"),
            "unexpected panic: {message:?}"
        );
    }

    #[test]
    fn scan_skips_build_and_vcs_dirs() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn foo() {}\n");
        write(
            &dir,
            "target/debug/part.rs",
            &child("src/foo.rs", "fn part() {}\n"),
        );
        write(&dir, ".git/part.rs", &child("src/foo.rs", "fn part() {}\n"));
        assert!(scan_dir_at(dir.path(), "").is_empty());
    }
}
