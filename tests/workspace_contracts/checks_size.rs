//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/workspace_contracts.rs

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// In-scope roots for the size policy (plan r1 section 1, plus
/// `crates/shared` for the beside-built crates when they land; a missing
/// directory contributes no files).
const SCOPE_DIRS: [&str; 6] = [
    "src",
    "tests",
    "crates/discover",
    "crates/manifest",
    "crates/bpf-multi",
    "crates/shared",
];
/// In-scope files outside the walked directories.
const SCOPE_FILES: [&str; 1] = ["build.rs"];
/// The size target: files up to this many lines need no row.
const SIZE_TARGET: usize = 1000;
/// NOTE: the baseline's `workflow_cargo_commands` helper (with its hardcoded
/// `.github/workflows/ci.yml` line range) is deliberately not ported: its
/// only consumer is the check-configs test, whose table T3 owns, and T5 owns
/// the workflows. No T1 check reads CI files.
///
/// STUB (round 2): parse one `git cat-file --batch` transcript.
/// `want` is (sha, path) in request order; returns path line counts.
pub(super) fn parse_batch_blobs(
    _want: &[(String, String)],
    _raw: &[u8],
) -> BTreeMap<String, usize> {
    BTreeMap::new()
}

/// The committed text of `rel` at HEAD, or `None` when it cannot be
/// resolved (uncommitted file, shallow history without it, no repo).
/// A missing git binary is a broken environment and panics.
fn committed_text(root: &Path, rel: &str) -> Option<String> {
    let version = std::process::Command::new("git")
        .arg("--version")
        .output()
        .unwrap_or_else(|error| panic!("git unavailable: {error}"));
    assert!(version.status.success(), "git --version failed");
    let show = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("show")
        .arg(format!("HEAD:{rel}"))
        .output();
    let show = match show {
        Ok(output) if output.status.success() => output,
        _ => return None,
    };
    String::from_utf8(show.stdout).ok()
}

/// In-scope `.rs` files as repo-relative strings, sorted. Hidden
/// directories, `target` directories and symlinked directories are
/// skipped; a missing scope root contributes nothing.
fn scope_files(root: &Path) -> Vec<String> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with('.') {
                continue;
            }
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(_) => continue,
            };
            if file_type.is_dir() {
                if name == "target" {
                    continue;
                }
                walk(&entry.path(), root, out);
            } else if file_type.is_file() && name.ends_with(".rs") {
                let rel = entry
                    .path()
                    .strip_prefix(root)
                    .expect("walk stayed under root")
                    .to_str()
                    .expect("non-UTF8 .rs path")
                    .to_owned();
                out.push(rel);
            }
        }
    }
    let mut out = Vec::new();
    for dir in SCOPE_DIRS {
        walk(&root.join(dir), root, &mut out);
    }
    for file in SCOPE_FILES {
        if root.join(file).is_file() {
            out.push(file.to_owned());
        }
    }
    out.sort();
    out
}

/// Newline-terminated lines, exactly `text.lines().count()`.
fn count_lines(text: &str) -> usize {
    text.lines().count()
}

/// The `[[file]]` rows of a parsed B0 table: (row id, path, max).
/// Malformed rows yield violations and no triple.
fn b0_rows(blocks: &[TomlBlock]) -> (BTreeMap<String, usize>, Vec<SizeViolation>) {
    let mut rows = BTreeMap::new();
    let mut violations = Vec::new();
    let mut index = 0;
    for block in blocks {
        if block.table.is_empty() {
            continue;
        }
        if block.table != "file" {
            violations.push(SizeViolation::UnexpectedTable {
                table: block.table.clone(),
            });
            continue;
        }
        index += 1;
        let row = block
            .fields
            .get("path")
            .cloned()
            .unwrap_or_else(|| format!("<row {index}>"));
        let Some(path) = block.fields.get("path") else {
            violations.push(SizeViolation::RowMissingField {
                row,
                field: "path".to_owned(),
            });
            continue;
        };
        let Some(max_text) = block.fields.get("max_lines") else {
            violations.push(SizeViolation::RowMissingField {
                row: path.clone(),
                field: "max_lines".to_owned(),
            });
            continue;
        };
        match max_text.parse::<usize>() {
            Ok(max) => {
                rows.insert(path.clone(), max);
            }
            Err(_) => violations.push(SizeViolation::BadRowInt {
                row: path.clone(),
                field: "max_lines".to_owned(),
            }),
        }
    }
    (rows, violations)
}

/// (files seen, violations) for the size policy over `root`.
pub(super) fn check_size_tree(root: &Path) -> (usize, Vec<SizeViolation>) {
    let mut violations = Vec::new();
    let listed = scope_files(root);
    let mut measured = BTreeMap::new();
    for rel in &listed {
        match std::fs::read_to_string(root.join(rel)) {
            Ok(text) => {
                measured.insert(rel.clone(), count_lines(&text));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => panic!("read {rel}: {error}"),
        }
    }
    if measured.is_empty() {
        violations.push(SizeViolation::EmptyScope);
    }
    let b0_path = root.join("architecture/size-ratchet.toml");
    let mut b0_rows_map = BTreeMap::new();
    match std::fs::read_to_string(&b0_path) {
        Ok(text) => {
            let blocks = parse_toml_doc(&text, "architecture/size-ratchet.toml");
            check_schema(
                &blocks,
                "architecture/size-ratchet.toml",
                "p11scope-size-ratchet/1",
            );
            let (rows, mut row_violations) = b0_rows(&blocks);
            b0_rows_map = rows;
            violations.append(&mut row_violations);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            violations.push(SizeViolation::MissingTable);
        }
        Err(error) => panic!("read {}: {error}", b0_path.display()),
    }
    let exceptions_dir = root.join("architecture/size-exceptions.d");
    let mut exceptions = BTreeSet::new();
    match std::fs::read_dir(&exceptions_dir) {
        Ok(entries) => {
            let mut names: Vec<_> = entries.flatten().map(|entry| entry.file_name()).collect();
            names.sort();
            for name in names {
                let name = name.to_string_lossy().into_owned();
                if !name.ends_with(".toml") {
                    continue;
                }
                let rel = format!("architecture/size-exceptions.d/{name}");
                let text = match std::fs::read_to_string(root.join(&rel)) {
                    Ok(text) => text,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => panic!("read {rel}: {error}"),
                };
                let blocks = parse_toml_doc(&text, &rel);
                check_schema(&blocks, &rel, "p11scope-size-exception/1");
                for block in &blocks {
                    if !block.table.is_empty() {
                        violations.push(SizeViolation::UnexpectedTable {
                            table: block.table.clone(),
                        });
                    }
                }
                let fields = &blocks[0].fields;
                let mut missing: Option<&str> = None;
                for field in ["path", "lines", "reason", "planned_fix"] {
                    if !fields.contains_key(field) {
                        missing = Some(field);
                        break;
                    }
                }
                if let Some(field) = missing {
                    violations.push(SizeViolation::RowMissingField {
                        row: fields.get("path").cloned().unwrap_or(name.clone()),
                        field: field.to_owned(),
                    });
                    continue;
                }
                if fields["lines"].parse::<usize>().is_err() {
                    violations.push(SizeViolation::BadRowInt {
                        row: fields["path"].clone(),
                        field: "lines".to_owned(),
                    });
                    continue;
                }
                exceptions.insert(fields["path"].clone());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            violations.push(SizeViolation::MissingExceptionsDir);
        }
        Err(error) => panic!("read {}: {error}", exceptions_dir.display()),
    }
    for (rel, lines) in &measured {
        let b0 = b0_rows_map.get(rel);
        let excepted = exceptions.contains(rel);
        if *lines > SIZE_TARGET && b0.is_none() && !excepted {
            violations.push(SizeViolation::Unlisted {
                path: rel.clone(),
                lines: *lines,
            });
        }
        if let Some(max) = b0
            && lines > max
        {
            violations.push(SizeViolation::Grown {
                path: rel.clone(),
                lines: *lines,
                max: *max,
            });
        }
    }
    for path in &exceptions {
        let stale = match std::fs::read_to_string(root.join(path)) {
            Ok(text) => count_lines(&text) <= SIZE_TARGET,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(error) => panic!("read {path}: {error}"),
        };
        if stale {
            violations.push(SizeViolation::Stale { path: path.clone() });
        }
    }
    if let Some(committed_text) = committed_text(root, "architecture/size-ratchet.toml")
        && let Ok(committed_doc) = committed_text.parse::<toml::Table>()
    {
        let mut committed = BTreeMap::new();
        if committed_doc.get("schema").and_then(|value| value.as_str())
            == Some("p11scope-size-ratchet/1")
        {
            for block in parse_toml_doc(&committed_text, "HEAD:architecture/size-ratchet.toml") {
                if block.table != "file" {
                    continue;
                }
                if let (Some(path), Some(max_text)) =
                    (block.fields.get("path"), block.fields.get("max_lines"))
                    && let Ok(max) = max_text.parse::<usize>()
                {
                    committed.insert(path.clone(), max);
                }
            }
            for (path, max) in &b0_rows_map {
                match committed.get(path) {
                    Some(committed_max) if max > committed_max => {
                        violations.push(SizeViolation::Raised {
                            path: path.clone(),
                            max: *max,
                            base: *committed_max,
                        });
                    }
                    None if *max > SIZE_TARGET => {
                        violations.push(SizeViolation::OverRecorded {
                            path: path.clone(),
                            max: *max,
                        });
                    }
                    _ => {}
                }
            }
        }
    }
    violations.sort();
    (measured.len(), violations)
}
