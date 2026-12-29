//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Source size check. A Rust file passes when it has at most 1,000 lines.
//! A file of 1,001 to 2,000 lines passes only when one of its first five
//! lines holds `size-reason:` and a reason (a data table, one state machine,
//! generated code). Any other file must be listed in
//! `architecture/oversize.txt` as `<max lines> <path>` and must not grow
//! past its recorded maximum. A listed file that no longer needs its row
//! (it shrank, gained a reason, or was removed) fails the check, so the
//! list only shrinks.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const SCOPE_DIRS: [&str; 13] = [
    "src",
    "tests",
    "crates/discover",
    "crates/ebpf",
    "crates/ebpf-common",
    "crates/file-functions",
    "crates/manifest",
    "crates/model",
    "crates/providers",
    "crates/unseen",
    "crates/devtools/made-up-world",
    "crates/bpf-multi",
    "crates/shared",
];
const SCOPE_FILES: [&str; 1] = ["build.rs"];
const SOFT_LIMIT: usize = 1000;
const HARD_LIMIT: usize = 2000;

/// One in-scope file: repo-relative path, line count, `size-reason:` seen
/// in its first five lines.
struct Measured {
    path: String,
    lines: usize,
    has_reason: bool,
}

fn collect(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let kind = std::fs::symlink_metadata(&path).expect("stat").file_type();
        if kind.is_dir() {
            if name != "target" && name != ".git" {
                collect(root, &path, out);
            }
        } else if kind.is_file() && name.ends_with(".rs") {
            out.push(path);
        }
    }
    let _ = root;
}

fn measure(root: &Path) -> Vec<Measured> {
    let mut paths = Vec::new();
    for dir in SCOPE_DIRS {
        // A scope directory may disappear when its crate is merged away.
        if root.join(dir).is_dir() {
            collect(root, &root.join(dir), &mut paths);
        }
    }
    for file in SCOPE_FILES {
        paths.push(root.join(file));
    }
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let text =
                std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            let text = String::from_utf8_lossy(&text);
            Measured {
                path: path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                lines: text.lines().count(),
                has_reason: text.lines().take(5).any(|line| {
                    line.split_once("size-reason:")
                        .is_some_and(|(_, reason)| !reason.trim().is_empty())
                }),
            }
        })
        .collect()
}

fn parse_list(text: &str) -> Result<BTreeMap<String, usize>, String> {
    let mut list = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let number = index + 1;
        let (max, path) = line
            .split_once(' ')
            .ok_or_else(|| format!("oversize.txt:{number}: want `<max lines> <path>`"))?;
        let max: usize = max
            .parse()
            .map_err(|_| format!("oversize.txt:{number}: bad line count {max:?}"))?;
        if list.insert(path.trim().to_string(), max).is_some() {
            return Err(format!("oversize.txt:{number}: {path} listed twice"));
        }
    }
    Ok(list)
}

fn violations(files: &[Measured], list: &BTreeMap<String, usize>) -> Vec<String> {
    let mut out = Vec::new();
    for file in files {
        let needs_row = file.lines > HARD_LIMIT || (file.lines > SOFT_LIMIT && !file.has_reason);
        match (needs_row, list.get(&file.path)) {
            (false, None) => {}
            (false, Some(_)) => out.push(format!(
                "{}: {} lines no longer needs its oversize.txt row; remove it",
                file.path, file.lines
            )),
            (true, None) if file.lines > HARD_LIMIT => out.push(format!(
                "{}: {} lines is over {HARD_LIMIT}; split it or list it in architecture/oversize.txt",
                file.path, file.lines
            )),
            (true, None) => out.push(format!(
                "{}: {} lines is over {SOFT_LIMIT}; split it or add `size-reason:` in the first five lines",
                file.path, file.lines
            )),
            (true, Some(&max)) if file.lines > max => out.push(format!(
                "{}: {} lines grew past its recorded {max}",
                file.path, file.lines
            )),
            (true, Some(_)) => {}
        }
    }
    for path in list.keys() {
        if !files.iter().any(|file| &file.path == path) {
            out.push(format!(
                "{path}: listed in oversize.txt but no longer exists; remove the row"
            ));
        }
    }
    out
}

#[test]
fn source_files_stay_within_the_size_limits() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("architecture/oversize.txt"))
        .expect("read architecture/oversize.txt");
    let list = parse_list(&text).unwrap_or_else(|e| panic!("{e}"));
    let files = measure(&root);
    assert!(files.len() > 100, "scope found only {} files", files.len());
    let found = violations(&files, &list);
    assert!(
        found.is_empty(),
        "size limit violations:\n{}",
        found.join("\n")
    );
}

#[test]
fn size_rule_classifies_each_case() {
    let file = |path: &str, lines, has_reason| Measured {
        path: path.to_string(),
        lines,
        has_reason,
    };
    let mut list: BTreeMap<String, usize> =
        [("big.rs".to_string(), 2500), ("gone.rs".to_string(), 3000)]
            .into_iter()
            .collect();
    let files = [
        file("small.rs", 1000, false),
        file("reasoned.rs", 1500, true),
        file("unreasoned.rs", 1500, false),
        file("big.rs", 2501, true),
        file("huge.rs", 2001, true),
        file("shrunk.rs", 900, false),
    ];
    list.insert("shrunk.rs".to_string(), 3000);
    let found = violations(&files, &list);
    let joined = found.join("\n");
    assert_eq!(found.len(), 5, "{joined}");
    for needle in ["unreasoned.rs", "big.rs", "huge.rs", "shrunk.rs", "gone.rs"] {
        assert!(joined.contains(needle), "missing {needle}: {joined}");
    }
    for passing in ["small.rs: ", "reasoned.rs: "] {
        assert!(
            !found.iter().any(|line| line.starts_with(passing)),
            "{passing} must pass: {joined}"
        );
    }
}
