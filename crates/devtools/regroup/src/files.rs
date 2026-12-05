//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tree helpers: walking Rust sources, parsing files, line/byte maps.

use std::path::{Path, PathBuf};

use crate::{RegroupError, read_text};

/// Directories never descended into when walking a tree.
pub const SKIP_DIRS: &[&str] = &[
    "target",
    ".git",
    ".worktrees",
    "third-party",
    "node_modules",
    ".hg",
    ".svn",
];

/// True when tree-relative `path` matches `pattern`: `*` matches
/// within one segment, `**` across segments, anything else literally.
/// Used for `guard_exclude`.
pub fn matches_glob(pattern: &str, path: &Path) -> bool {
    let segments: Vec<String> = path
        .components()
        .map(|component| component.as_os_str().to_string_lossy().to_string())
        .collect();
    let parts: Vec<&str> = pattern.split('/').collect();
    glob_parts(&parts, &segments)
}

/// Recursive glob matcher over path segments.
fn glob_parts(pattern: &[&str], segments: &[String]) -> bool {
    if pattern.is_empty() {
        return segments.is_empty();
    }
    if pattern[0] == "**" {
        return (0..=segments.len()).any(|skip| glob_parts(&pattern[1..], &segments[skip..]));
    }
    if segments.is_empty() {
        return false;
    }
    glob_segment(pattern[0], &segments[0]) && glob_parts(&pattern[1..], &segments[1..])
}

/// One segment with `*` wildcards (no `/` inside).
fn glob_segment(pattern: &str, text: &str) -> bool {
    let pattern = pattern.as_bytes();
    let text = text.as_bytes();
    let (mut prefix, mut middle, mut suffix) = (pattern, [].as_slice(), [].as_slice());
    if let Some(star) = pattern.iter().position(|byte| *byte == b'*') {
        prefix = &pattern[..star];
        let rest = &pattern[star + 1..];
        match rest.iter().position(|byte| *byte == b'*') {
            Some(second) => {
                middle = &rest[..second];
                suffix = &rest[second + 1..];
                if suffix.contains(&b'*') {
                    // Three or more stars: fall back to full matching.
                    return glob_segment_multi(pattern, text);
                }
            }
            None => suffix = rest,
        }
    }
    if text.len() < prefix.len() + middle.len() + suffix.len() {
        return false;
    }
    if !text.starts_with(prefix) || !text.ends_with(suffix) {
        return false;
    }
    if middle.is_empty() {
        return true;
    }
    let body = &text[prefix.len()..text.len() - suffix.len()];
    body.windows(middle.len()).any(|window| window == middle)
}

/// Full multi-star segment matching (rarely needed).
fn glob_segment_multi(pattern: &[u8], text: &[u8]) -> bool {
    fn rec(pattern: &[u8], text: &[u8]) -> bool {
        if pattern.is_empty() {
            return text.is_empty();
        }
        if pattern[0] == b'*' {
            return (0..=text.len()).any(|skip| rec(&pattern[1..], &text[skip..]));
        }
        !text.is_empty() && pattern[0] == text[0] && rec(&pattern[1..], &text[1..])
    }
    rec(pattern, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(matches_glob(
            "crates/devtools/**",
            Path::new("crates/devtools/a/b.rs")
        ));
        assert!(matches_glob(
            "crates/devtools/**",
            Path::new("crates/devtools/x.rs")
        ));
        assert!(!matches_glob(
            "crates/devtools/**",
            Path::new("crates/other/x.rs")
        ));
        // Trailing `**` also matches the directory itself.
        assert!(matches_glob(
            "crates/devtools/**",
            Path::new("crates/devtools")
        ));
        assert!(matches_glob("src/*.rs", Path::new("src/a.rs")));
        assert!(!matches_glob("src/*.rs", Path::new("src/a/b.rs")));
        assert!(matches_glob(
            "**/engine.rs",
            Path::new("src/discovery/engine.rs")
        ));
        assert!(matches_glob("src/engine.rs", Path::new("src/engine.rs")));
        assert!(!matches_glob("src/engine.rs", Path::new("src/other.rs")));
        assert!(matches_glob("a*b*c", Path::new("axbyc")));
    }
}

/// Collect every `*.rs` file under `root`, sorted, as root-relative paths.
pub fn rust_files(root: &Path) -> Result<Vec<PathBuf>, RegroupError> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|error| RegroupError::Io {
            file: dir.display().to_string(),
            error,
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| RegroupError::Io {
                file: dir.display().to_string(),
                error,
            })?;
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let file_type = entry.file_type().map_err(|error| RegroupError::Io {
                file: path.display().to_string(),
                error,
            })?;
            if file_type.is_dir() {
                if !SKIP_DIRS.contains(&name.as_ref()) {
                    stack.push(path);
                }
            } else if file_type.is_file() && name.ends_with(".rs") {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|_| RegroupError::Io {
                        file: path.display().to_string(),
                        error: std::io::Error::other("path escapes tree root"),
                    })?
                    .to_path_buf();
                out.push(rel);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// The type-namespace kind of an item, for same-name identity
/// checks (a second `Engine` of any of these kinds breaks the
/// uniqueness proof; modules, functions and values live in other
/// namespaces and can never be a receiver type).
pub fn type_item_kind(item: &syn::Item) -> Option<(&syn::Ident, &'static str)> {
    match item {
        syn::Item::Struct(item) => Some((&item.ident, "struct")),
        syn::Item::Enum(item) => Some((&item.ident, "enum")),
        syn::Item::Union(item) => Some((&item.ident, "union")),
        syn::Item::Trait(item) => Some((&item.ident, "trait")),
        syn::Item::Type(item) => Some((&item.ident, "type alias")),
        _ => None,
    }
}

/// Parse a Rust file with `syn`.
pub fn parse_rs(path: &Path) -> Result<syn::File, RegroupError> {
    let text = read_text(path)?;
    syn::parse_file(&text).map_err(|error| RegroupError::Parse {
        file: path.display().to_string(),
        message: error.to_string(),
    })
}

/// Map between byte offsets and 1-based line numbers.
#[derive(Debug, Clone)]
pub struct LineMap {
    /// Byte offset where each line starts; index 0 is line 1.
    starts: Vec<usize>,
}

impl LineMap {
    /// Build the map for `text`.
    pub fn new(text: &str) -> Self {
        let mut starts = vec![0];
        for (index, byte) in text.bytes().enumerate() {
            if byte == b'\n' {
                starts.push(index + 1);
            }
        }
        Self { starts }
    }

    /// 1-based line number holding `offset`.
    pub fn line_of(&self, offset: usize) -> usize {
        match self.starts.binary_search(&offset) {
            Ok(line) => line + 1,
            Err(line) => line,
        }
    }

    /// Byte offset where 1-based `line` starts. `None` past the end.
    pub fn start_of(&self, line: usize) -> Option<usize> {
        if line == 0 {
            return None;
        }
        self.starts.get(line - 1).copied()
    }

    /// Byte range of 1-based `line` without its line break.
    pub fn line_bytes(&self, text: &str, line: usize) -> Option<(usize, usize)> {
        let start = self.start_of(line)?;
        let mut end = text.len();
        if let Some(next) = self.starts.get(line) {
            end = next.saturating_sub(1);
            if text.as_bytes().get(end.wrapping_sub(1)) == Some(&b'\r') {
                end -= 1;
            }
        }
        Some((start, end.max(start)))
    }

    /// 1-based (line, column) of `offset`; the column counts Unicode
    /// scalar values from the line start.
    pub fn line_col(&self, text: &str, offset: usize) -> (usize, usize) {
        let line = self.line_of(offset);
        let start = self.start_of(line).unwrap_or(0);
        let column = text[start.min(text.len())..offset.min(text.len())]
            .chars()
            .count()
            + 1;
        (line, column)
    }
}

/// The 1-based line span of a `syn` node: (start_line, end_line),
/// inclusive on both ends.
pub fn node_lines<T: quote::ToTokens>(node: &T) -> (usize, usize) {
    let mut start = usize::MAX;
    let mut end = 0;
    for token in node.to_token_stream() {
        let span = token.span();
        start = start.min(span.start().line);
        end = end.max(span.end().line);
    }
    if end == 0 {
        return (1, 1);
    }
    (start.min(end), end)
}

/// First line of an item including its attached attributes and docs:
/// the minimum of the item start and its attribute spans, straight
/// from `syn` (doc comments are attributes; plain `//` comments are
/// region dividers and stay behind). A first line holding code before
/// the attribute keeps the item start: extending would steal that
/// code. Blank-separated attributes belong to the item here (leaving
/// them behind would detach them); callers slice whole lines from
/// the result.
pub fn item_first_line(
    lines: &[&str],
    attrs: &[syn::Attribute],
    item_start: usize,
) -> usize {
    use syn::spanned::Spanned as _;
    let mut first = (item_start, usize::MAX);
    for attr in attrs {
        let start = attr.span().start();
        if (start.line, start.column) < first {
            first = (start.line, start.column);
        }
    }
    if first.0 >= item_start {
        return item_start;
    }
    // Leading whitespace only before the attribute on its line.
    let Some(line) = lines.get(first.0 - 1) else {
        return item_start;
    };
    let Some(prefix) = line.get(..first.1.min(line.len())) else {
        return item_start;
    };
    if prefix.bytes().all(|byte| byte == b' ' || byte == b'\t') {
        first.0
    } else {
        item_start
    }
}
