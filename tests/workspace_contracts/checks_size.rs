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
/// In-scope files outside the listed directories.
const SCOPE_FILES: [&str; 1] = ["build.rs"];
/// The size target: files up to this many lines need no row.
const SIZE_TARGET: usize = 1000;
/// The hard limit: files over this need an exception row that names the
/// single item over, unless the path is legacy-not-split.
const SIZE_LIMIT: usize = 2000;
/// Over-2000 files that are not single items and are not split in v0.7.3
/// (plan r1 section 3.2, named exceptions). Their exception rows need no
/// single item. Extend only by integrator/controller ruling: chain lanes
/// cannot self-exempt here.
const LEGACY_NOT_SPLIT: &[&str] = &[
    "src/discovery/elf_needed.rs",
    "src/inventory/joint_cells_tests.rs",
];

/// Lexical scope membership, from the same roots as the walk.
fn in_scope(path: &str) -> bool {
    SCOPE_FILES.contains(&path)
        || SCOPE_DIRS
            .iter()
            .any(|dir| path.starts_with(&format!("{dir}/")))
}

/// Tracked in-scope `.rs` files, sorted. The tracked tree is the source
/// of truth: untracked files are invisible, and every listed file is
/// accounted for. Panics when git fails: tests run in repositories.
fn git_ls_files(root: &Path) -> Vec<String> {
    let output = std::process::Command::new("git")
        .args(["-c", "core.quotepath=false"])
        .arg("ls-files")
        .arg("-z")
        .arg("--")
        .args(SCOPE_DIRS)
        .args(SCOPE_FILES)
        .env("GIT_PAGER", "cat")
        .current_dir(root)
        .output()
        .expect("spawn git ls-files");
    assert!(
        output.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut out: Vec<String> = output
        .stdout
        .split(|byte| *byte == b'\0')
        .filter(|piece| !piece.is_empty() && piece.ends_with(b".rs"))
        .map(|piece| String::from_utf8(piece.to_vec()).expect("non-UTF8 tracked path"))
        .collect();
    out.sort();
    out
}

/// Newline bytes, exactly `wc -l`.
fn count_lines(bytes: &[u8]) -> usize {
    bytes.iter().filter(|byte| **byte == b'\n').count()
}

/// The `[[file]]` rows of a parsed B0 table: path ceiling map plus
/// violations. Last row wins on duplicates (and the duplicate fails).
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
        let Some(path) = block.fields.get("path") else {
            violations.push(SizeViolation::RowMissingField {
                row: format!("<row {index}>"),
                field: "path".to_owned(),
            });
            continue;
        };
        if path.is_empty() {
            violations.push(SizeViolation::RowEmptyField {
                row: format!("<row {index}>"),
                field: "path".to_owned(),
            });
            continue;
        }
        let Some(max_text) = block.fields.get("max_lines") else {
            violations.push(SizeViolation::RowMissingField {
                row: path.clone(),
                field: "max_lines".to_owned(),
            });
            continue;
        };
        match max_text.parse::<usize>() {
            Ok(max) => {
                if rows.insert(path.clone(), max).is_some() {
                    violations.push(SizeViolation::DuplicateRow {
                        table: "ratchet".to_owned(),
                        path: path.clone(),
                    });
                }
            }
            Err(_) => violations.push(SizeViolation::BadRowInt {
                row: path.clone(),
                field: "max_lines".to_owned(),
            }),
        }
    }
    (rows, violations)
}

/// One parsed exception row: enforced ceiling, optional single item.
struct ExceptionRow {
    max: usize,
    has_item: bool,
}

/// The exception rows of one file: root fields validated, scope checked.
/// Returns the rows keyed by path (last wins) plus violations; rows that
/// fail validation or scope never reach enforcement.
fn read_exception_file(
    root: &Path,
    name: &str,
    rows: &mut BTreeMap<String, ExceptionRow>,
    violations: &mut Vec<SizeViolation>,
) {
    let rel = format!("architecture/size-exceptions.d/{name}");
    let text = match std::fs::read_to_string(root.join(&rel)) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => panic!("read {rel}: {error}"),
    };
    let blocks = parse_toml_doc(&text, &rel);
    check_schema(&blocks, &rel, "p11scope-size-exception/2");
    for block in &blocks {
        if !block.table.is_empty() {
            violations.push(SizeViolation::UnexpectedTable {
                table: block.table.clone(),
            });
        }
    }
    let fields = &blocks[0].fields;
    for field in ["path", "max_lines", "reason", "planned_fix"] {
        if !fields.contains_key(field) {
            violations.push(SizeViolation::RowMissingField {
                row: fields
                    .get("path")
                    .cloned()
                    .unwrap_or_else(|| name.to_owned()),
                field: field.to_owned(),
            });
            return;
        }
    }
    if fields["path"].is_empty() {
        violations.push(SizeViolation::RowEmptyField {
            row: name.to_owned(),
            field: "path".to_owned(),
        });
        return;
    }
    for field in ["reason", "planned_fix"] {
        if fields[field].is_empty() {
            violations.push(SizeViolation::RowEmptyField {
                row: fields["path"].clone(),
                field: field.to_owned(),
            });
        }
    }
    if let Some(item) = fields.get("single_item") {
        if item.is_empty() {
            violations.push(SizeViolation::RowEmptyField {
                row: fields["path"].clone(),
                field: "single_item".to_owned(),
            });
        }
    }
    let path = fields["path"].clone();
    if !in_scope(&path) {
        violations.push(SizeViolation::OutOfScopeRow { path });
        return;
    }
    let max = match fields["max_lines"].parse::<usize>() {
        Ok(max) => max,
        Err(_) => {
            violations.push(SizeViolation::BadRowInt {
                row: path.clone(),
                field: "max_lines".to_owned(),
            });
            return;
        }
    };
    if rows
        .insert(
            path.clone(),
            ExceptionRow {
                max,
                has_item: fields.contains_key("single_item"),
            },
        )
        .is_some()
    {
        violations.push(SizeViolation::DuplicateRow {
            table: "exception".to_owned(),
            path,
        });
    }
}

/// Parse one `git cat-file --batch` transcript. `want` is (sha, path)
/// in request order; returns path line counts. Any protocol deviation
/// panics: git output is fixed-shape, so malformed bytes mean a broken
/// git, never a test verdict.
pub(super) fn parse_batch_blobs(want: &[(String, String)], raw: &[u8]) -> BTreeMap<String, usize> {
    fn header_line(rest: &[u8]) -> (&str, &[u8]) {
        let end = rest
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap_or_else(|| panic!("truncated batch output"));
        let line = std::str::from_utf8(&rest[..end]).expect("non-UTF8 batch header");
        (line, &rest[end + 1..])
    }
    let mut out = BTreeMap::new();
    let mut rest = raw;
    for (sha, path) in want {
        let (header, after) = header_line(rest);
        rest = after;
        let mut parts = header.splitn(3, ' ');
        let got_sha = parts.next().unwrap_or_default();
        let kind = parts.next().unwrap_or_default();
        let size = parts.next().unwrap_or_default();
        if got_sha != sha {
            panic!("batch sha mismatch: want {sha}, got {got_sha}");
        }
        if kind == "missing" {
            panic!("batch object missing: {sha}");
        }
        if kind != "blob" {
            panic!("batch unexpected type: {kind}");
        }
        let size: usize = size
            .parse()
            .unwrap_or_else(|_| panic!("batch bad size: {size}"));
        if rest.len() < size + 1 || rest[size] != b'\n' {
            panic!("truncated batch output");
        }
        out.insert(path.clone(), count_lines(&rest[..size]));
        rest = &rest[size + 1..];
    }
    assert!(rest.is_empty(), "trailing batch output");
    out
}

/// The base ref from `size-base.txt`: exactly one non-empty line.
fn read_size_base(root: &Path) -> Result<String, SizeViolation> {
    let rel = "architecture/size-base.txt";
    let text = match std::fs::read_to_string(root.join(rel)) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(SizeViolation::MissingBase);
        }
        Err(error) => panic!("read {rel}: {error}"),
    };
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != 1 || lines[0].trim().is_empty() {
        return Err(SizeViolation::BadBase);
    }
    Ok(lines[0].trim().to_owned())
}

/// Line counts at the base commit for `paths`: one `ls-tree` for the
/// inventory plus one `cat-file --batch` for the requested blobs. A base
/// that does not resolve fails the gate loudly but keeps every other
/// rule enforced.
fn base_sizes(
    root: &Path,
    base: &str,
    paths: &BTreeSet<String>,
) -> Result<BTreeMap<String, usize>, SizeViolation> {
    let output = std::process::Command::new("git")
        .args(["-c", "core.quotepath=false"])
        .arg("ls-tree")
        .arg("-r")
        .arg("-z")
        .arg("--format=%(objectname) %(path)")
        .arg(base)
        .arg("--")
        .args(SCOPE_DIRS)
        .args(SCOPE_FILES)
        .env("GIT_PAGER", "cat")
        .current_dir(root)
        .output()
        .expect("spawn git ls-tree");
    if !output.status.success() {
        return Err(SizeViolation::BaseUnresolvable {
            base: base.to_owned(),
        });
    }
    let mut shas = BTreeMap::new();
    for record in output.stdout.split(|byte| *byte == b'\0') {
        if record.is_empty() {
            continue;
        }
        let space = record
            .iter()
            .position(|byte| *byte == b' ')
            .unwrap_or_else(|| panic!("bad ls-tree record"));
        let path = String::from_utf8(record[space + 1..].to_vec()).expect("non-UTF8 base path");
        if paths.contains(&path) {
            let sha = String::from_utf8(record[..space].to_vec()).expect("non-UTF8 base sha");
            shas.insert(path, sha);
        }
    }
    let mut child = std::process::Command::new("git")
        .arg("cat-file")
        .arg("--batch")
        .env("GIT_PAGER", "cat")
        .current_dir(root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn git cat-file");
    {
        use std::io::Write as _;
        let stdin = child.stdin.as_mut().expect("batch stdin");
        for path in paths {
            if let Some(sha) = shas.get(path) {
                writeln!(stdin, "{sha}").expect("write batch request");
            }
        }
    }
    let output = child.wait_with_output().expect("read batch output");
    assert!(
        output.status.success(),
        "git cat-file --batch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let want: Vec<(String, String)> = paths
        .iter()
        .filter_map(|path| shas.get(path).map(|sha| (sha.clone(), path.clone())))
        .collect();
    Ok(parse_batch_blobs(&want, &output.stdout))
}

/// (files seen, violations) for the size policy over `root`.
pub(super) fn check_size_tree(root: &Path) -> (usize, Vec<SizeViolation>) {
    let mut violations = Vec::new();
    let listed = git_ls_files(root);
    if listed.is_empty() {
        violations.push(SizeViolation::EmptyScope);
    }
    let mut measured = BTreeMap::new();
    let mut unreadable = BTreeSet::new();
    let mut listed_set = BTreeSet::new();
    for rel in &listed {
        listed_set.insert(rel.clone());
        match std::fs::read(root.join(rel)) {
            Ok(bytes) => {
                measured.insert(rel.clone(), count_lines(&bytes));
            }
            Err(_) => {
                unreadable.insert(rel.clone());
                violations.push(SizeViolation::Unreadable { path: rel.clone() });
            }
        }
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
    let mut exceptions = BTreeMap::new();
    match std::fs::read_dir(&exceptions_dir) {
        Ok(entries) => {
            let mut names = Vec::new();
            for entry in entries {
                match entry {
                    Ok(entry) => names.push(entry.file_name()),
                    Err(_) => violations.push(SizeViolation::Unreadable {
                        path: "architecture/size-exceptions.d".to_owned(),
                    }),
                }
            }
            names.sort();
            for name in names {
                let Some(name) = name.to_str() else {
                    panic!("non-UTF8 exception file name");
                };
                if !name.ends_with(".toml") {
                    continue;
                }
                read_exception_file(root, name, &mut exceptions, &mut violations);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            violations.push(SizeViolation::MissingExceptionsDir);
        }
        Err(error) => panic!("read {}: {error}", exceptions_dir.display()),
    }
    for (rel, lines) in &measured {
        let b0 = b0_rows_map.get(rel);
        let exc = exceptions.get(rel);
        if *lines > SIZE_TARGET && b0.is_none() && exc.is_none() {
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
        if let Some(row) = exc
            && lines > &row.max
        {
            violations.push(SizeViolation::OverCap {
                path: rel.clone(),
                lines: *lines,
                max: row.max,
            });
        }
    }
    for (path, row) in &exceptions {
        if unreadable.contains(path) {
            continue;
        }
        let lines = if let Some(lines) = measured.get(path) {
            Some(*lines)
        } else {
            match std::fs::read(root.join(path)) {
                Ok(bytes) => Some(count_lines(&bytes)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => {
                    violations.push(SizeViolation::Unreadable { path: path.clone() });
                    continue;
                }
            }
        };
        match lines {
            None => violations.push(SizeViolation::Stale { path: path.clone() }),
            Some(lines) if lines <= SIZE_TARGET => {
                violations.push(SizeViolation::Stale { path: path.clone() });
            }
            Some(_) => {}
        }
        if let Some(lines) = measured.get(path)
            && *lines > SIZE_LIMIT
            && !LEGACY_NOT_SPLIT.contains(&path.as_str())
            && !row.has_item
        {
            violations.push(SizeViolation::RowMissingField {
                row: path.clone(),
                field: "single_item".to_owned(),
            });
        }
    }
    let base = match read_size_base(root) {
        Ok(base) => base,
        Err(violation) => {
            violations.push(violation);
            violations.sort();
            violations.dedup();
            return (measured.len(), violations);
        }
    };
    let mut row_paths = BTreeSet::new();
    row_paths.extend(b0_rows_map.keys().cloned());
    row_paths.extend(exceptions.keys().cloned());
    let base_sizes = match base_sizes(root, &base, &row_paths) {
        Ok(sizes) => sizes,
        Err(violation) => {
            violations.push(violation);
            violations.sort();
            violations.dedup();
            return (measured.len(), violations);
        }
    };
    for (path, max) in &b0_rows_map {
        match base_sizes.get(path) {
            Some(base_lines) => {
                if max > base_lines {
                    violations.push(SizeViolation::Raised {
                        path: path.clone(),
                        max: *max,
                        base: *base_lines,
                    });
                }
            }
            None => {
                let present =
                    listed_set.contains(path) || root.join(path).symlink_metadata().is_ok();
                if present {
                    if *max > SIZE_TARGET {
                        violations.push(SizeViolation::OverRecorded {
                            path: path.clone(),
                            max: *max,
                        });
                    }
                } else {
                    violations.push(SizeViolation::DanglingRow { path: path.clone() });
                }
            }
        }
    }
    for (path, row) in &exceptions {
        if let Some(base_lines) = base_sizes.get(path) {
            if row.max > *base_lines {
                violations.push(SizeViolation::RaisedMax {
                    path: path.clone(),
                    max: row.max,
                    base: *base_lines,
                });
            }
        }
    }
    violations.sort();
    violations.dedup();
    (measured.len(), violations)
}
