// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Revision reads: the file set from `git diff --name-status`, contents
//! from `git show`, and the `#[path]`-loaded question from `git grep`.
//!
//! The file set is every `.rs` file the revision range touches, with
//! rename detection off: roots always exist on both sides and children
//! are always new, so a rename entry would only mislabel a heavy split.

use std::collections::{HashMap, HashSet};
use std::process::Command;

use crate::MoveError;
use crate::moves::{FileContent, clean_path};

/// Base and head contents of one revision range.
#[derive(Debug, Default)]
pub struct RevisionFiles {
    /// (path, content) at the base revision.
    pub base: Vec<FileContent>,
    /// (path, content) at the head revision.
    pub head: Vec<FileContent>,
}

/// Read every `.rs` file that differs between `base_rev` and `head_rev`.
pub fn read_revision_files(base_rev: &str, head_rev: &str) -> Result<RevisionFiles, MoveError> {
    let entries = diff_rs_files(base_rev, head_rev)?;
    let mut out = RevisionFiles::default();
    for (status, path) in &entries {
        if *status != 'A' {
            let text = show_file(base_rev, path)?;
            out.base.push(FileContent {
                rel: path.clone(),
                text,
            });
        }
        if *status != 'D' {
            let text = show_file(head_rev, path)?;
            out.head.push(FileContent {
                rel: path.clone(),
                text,
            });
        }
    }
    Ok(out)
}

/// Every `.rs` file of `git diff --name-status --no-renames`, as
/// (status, path). Only added, modified, deleted and type-changed files
/// occur; anything else refuses.
fn diff_rs_files(base_rev: &str, head_rev: &str) -> Result<Vec<(char, String)>, MoveError> {
    let output = run_git(&[
        "diff",
        "--name-status",
        "--no-renames",
        "-z",
        base_rev,
        head_rev,
        "--",
        "*.rs",
    ])?;
    // `-z` separates every field with NUL: `<STATUS>\0<path>\0…`.
    // (Rename detection is off, so no record carries a second path.)
    let fields: Vec<&str> = output.split('\0').collect();
    let mut entries = Vec::new();
    let mut index = 0;
    while index < fields.len() {
        if fields[index].is_empty() {
            index += 1;
            continue;
        }
        let status = fields[index];
        let path = fields.get(index + 1).copied().unwrap_or("");
        if path.is_empty() {
            return Err(MoveError::Git {
                command: "diff --name-status".to_owned(),
                message: format!("status {status:?} without a path"),
            });
        }
        let status = status.chars().next().ok_or_else(|| MoveError::Git {
            command: "diff --name-status".to_owned(),
            message: "empty status".to_owned(),
        })?;
        if !matches!(status, 'A' | 'M' | 'D' | 'T') {
            return Err(MoveError::Git {
                command: "diff --name-status".to_owned(),
                message: format!("unexpected status {status:?} for {path}"),
            });
        }
        if path.ends_with(".rs") {
            entries.push((status, path.to_owned()));
        }
        index += 2;
    }
    Ok(entries)
}

/// The content of `path` at `rev`.
fn show_file(rev: &str, path: &str) -> Result<String, MoveError> {
    let spec = format!("{rev}:{path}");
    run_git(&["show", spec.as_str()])
}

/// The subset of `roots` that a `#[path]` (or a `cfg_attr` carrying
/// `path`) names at `rev`. Two greps cover every root: every `#[path]`
/// line and every `cfg_attr` line, resolved in-process.
pub fn path_loaded_map(head_rev: &str, roots: &[String]) -> Result<HashSet<String>, MoveError> {
    if roots.is_empty() {
        return Ok(HashSet::new());
    }
    let basenames: HashMap<&str, Vec<&str>> = {
        let mut map: HashMap<&str, Vec<&str>> = HashMap::new();
        for root in roots {
            let base = root.rsplit('/').next().unwrap_or(root.as_str());
            map.entry(base).or_default().push(root.as_str());
        }
        map
    };
    let mut loaded = HashSet::new();
    let attr_lines = grep_lines(head_rev, "#[path")?;
    for (file, text) in &attr_lines {
        resolve_path_hits(file, text, &basenames, &mut loaded);
    }
    let cfg_lines = grep_lines(head_rev, "cfg_attr")?;
    for (file, text) in &cfg_lines {
        if text.contains("path") {
            resolve_path_hits(file, text, &basenames, &mut loaded);
        }
    }
    Ok(loaded)
}

/// Run `git grep -n -F <pattern> <rev> -- *.rs`, returning (file, text)
/// per hit. No match (exit 1) is an empty list, not an error.
fn grep_lines(rev: &str, pattern: &str) -> Result<Vec<(String, String)>, MoveError> {
    let output = Command::new("git")
        .args(["grep", "-n", "-F", pattern, rev, "--", "*.rs"])
        .output()
        .map_err(|error| MoveError::Git {
            command: format!("grep -F {pattern}"),
            message: error.to_string(),
        })?;
    if !output.status.success() && output.status.code() != Some(1) {
        return Err(MoveError::Git {
            command: format!("grep -F {pattern}"),
            message: format!(
                "exit {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ),
        });
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut hits = Vec::new();
    for line in stdout.lines() {
        // `<rev>:<file>:<lineno>:<text>`. An unparseable line refuses the
        // whole lookup: guessing could miss a `#[path]` that names a root.
        let Some(rest) = line
            .strip_prefix(rev)
            .and_then(|rest| rest.strip_prefix(':'))
        else {
            return Err(unparseable_grep(pattern, line));
        };
        let Some((file, rest)) = rest.split_once(':') else {
            return Err(unparseable_grep(pattern, line));
        };
        let Some((lineno, text)) = rest.split_once(':') else {
            return Err(unparseable_grep(pattern, line));
        };
        if lineno.is_empty() || !lineno.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(unparseable_grep(pattern, line));
        }
        hits.push((file.to_owned(), text.to_owned()));
    }
    Ok(hits)
}

/// A typed error for a grep line outside the expected shape.
fn unparseable_grep(pattern: &str, line: &str) -> MoveError {
    MoveError::Git {
        command: format!("grep -F {pattern}"),
        message: format!("unparseable hit {line:?}"),
    }
}

/// Resolve every `path = "…"` value on a grep line against the declaring
/// file's directory; mark roots it names as loaded.
fn resolve_path_hits(
    file: &str,
    text: &str,
    basenames: &HashMap<&str, Vec<&str>>,
    loaded: &mut HashSet<String>,
) {
    for value in path_values_in_line(text) {
        let Some(base) = value.rsplit('/').next() else {
            continue;
        };
        let Some(roots) = basenames.get(base) else {
            continue;
        };
        let dir = file.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
        let joined = if dir.is_empty() {
            value.clone()
        } else {
            format!("{dir}/{value}")
        };
        let target = clean_path(&joined);
        for root in roots {
            if target == *root {
                loaded.insert((*root).to_owned());
            }
        }
    }
}

/// Every `path = "…"` value on one line.
fn path_values_in_line(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut values = Vec::new();
    let mut index = 0;
    while index + 4 <= bytes.len() {
        if bytes[index..].starts_with(b"path")
            && (index == 0 || !is_ident_byte(bytes[index - 1]))
            && !is_ident_byte(*bytes.get(index + 4).unwrap_or(&b' '))
        {
            let mut cursor = index + 4;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if bytes.get(cursor) == Some(&b'=') {
                cursor += 1;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if bytes.get(cursor) == Some(&b'"') {
                    cursor += 1;
                    let mut value = String::new();
                    while cursor < bytes.len() && bytes[cursor] != b'"' {
                        if bytes[cursor] == b'\\' && cursor + 1 < bytes.len() {
                            cursor += 1;
                        }
                        value.push(bytes[cursor] as char);
                        cursor += 1;
                    }
                    values.push(value);
                    index = cursor;
                    continue;
                }
            }
        }
        index += 1;
    }
    values
}

/// True for identifier bytes (a `path` with an identifier neighbour is a
/// longer name, not the attribute key).
fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Truncate text to `limit` bytes, backing off to a character boundary.
fn truncate_text(text: &str, limit: usize) -> String {
    let mut end = limit.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Run a git command, returning stdout or a typed error.
fn run_git(args: &[&str]) -> Result<String, MoveError> {
    let output = Command::new("git")
        .args(args)
        .output()
        .map_err(|error| MoveError::Git {
            command: args.join(" "),
            message: error.to_string(),
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = truncate_text(&stderr, 500);
        return Err(MoveError::Git {
            command: args.join(" "),
            message: format!("exit {}: {}", output.status, stderr.trim()),
        });
    }
    String::from_utf8(output.stdout).map_err(|error| MoveError::Git {
        command: args.join(" "),
        message: format!("non-UTF-8 output: {error}"),
    })
}

/// The repository top level for the current directory.
pub fn repo_toplevel() -> Result<String, MoveError> {
    Ok(run_git(&["rev-parse", "--show-toplevel"])?
        .trim()
        .to_owned())
}

/// True when `path` exists at `rev`.
pub fn exists_at(rev: &str, path: &str) -> Result<bool, MoveError> {
    let output = Command::new("git")
        .args(["cat-file", "-e"])
        .arg(format!("{rev}:{path}"))
        .output()
        .map_err(|error| MoveError::Git {
            command: "cat-file -e".to_owned(),
            message: error.to_string(),
        })?;
    Ok(output.status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_values_scan_key_forms() {
        let rows: &[(&str, &[&str])] = &[
            ("#[path = \"a.rs\"]", &["a.rs"]),
            ("#[path=\"a.rs\"]", &["a.rs"]),
            ("#[path  =  \"a.rs\"  ]", &["a.rs"]),
            ("#[path = \"a b.rs\"]", &["a b.rs"]),
            ("#[path = 42]", &[]),
            ("#[path = 'a']", &[]),
            ("apath = \"x\"", &[]),
            ("pathx = \"y\"", &[]),
            ("path = \"v\"", &["v"]),
            ("ab-path=\"\"", &[""]),
            ("abcd = \"v\"", &[]),
            ("#[path = \"a\\\"b\"]", &["a\"b"]),
            ("#[path = \"a\\", &["a\\"]),
            ("#[path = \"abc", &["abc"]),
            ("#[path = \"a\"] #[path = \"b\"]", &["a", "b"]),
            ("#[cfg_attr(unix, path = \"u.rs\")]", &["u.rs"]),
            ("path", &[]),
            ("#[path = \"\"]", &[""]),
            ("#[Path = \"a\"]", &[]),
            ("#[paths = \"a\"]", &[]),
            ("path\t=\t\"v\"", &["v"]),
            ("ab path   ", &[]),
            ("path =   ", &[]),
        ];
        for (index, (text, expected)) in rows.iter().enumerate() {
            assert_eq!(
                path_values_in_line(text),
                *expected,
                "row {index}: {text:?}"
            );
        }
    }

    #[test]
    fn truncate_text_respects_length_and_boundaries() {
        assert_eq!(truncate_text("", 500), "");
        assert_eq!(truncate_text("abc", 500), "abc");
        assert_eq!(truncate_text(&"x".repeat(500), 500), "x".repeat(500));
        assert_eq!(truncate_text(&"x".repeat(501), 500), "x".repeat(500));
        let wide = format!("{}éy", "x".repeat(499));
        assert_eq!(truncate_text(&wide, 500), "x".repeat(499));
    }
}
