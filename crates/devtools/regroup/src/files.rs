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

/// Extend `line` upward over consecutive attribute and doc-comment lines
/// (`#[...]`, `///`): the full item extent for moves. Stops at blank lines
/// and other code, including plain `//` comments, which are region
/// dividers and stay where they are.
pub fn extend_up_over_attrs(lines: &[&str], line: usize) -> usize {
    let mut first = line;
    while first > 1 {
        let above = lines[first - 2].trim_start();
        if above.starts_with("#[") || above.starts_with("///") {
            first -= 1;
        } else {
            break;
        }
    }
    first
}
