//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Source-reading contracts over a file that is split into `include!` parts.

use std::path::Path;

/// Reads `path` and puts each `include!("<stem>/part_NNN.rs");` line's file
/// back in its place, so a contract sees the unsplit text.
pub(crate) fn read_joined(path: &str) -> String {
    let path = Path::new(path);
    let read = |path: &Path| {
        std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()))
    };
    let text = read(path);
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("");
    let prefix = format!("include!(\"{stem}/part_");
    let mut joined = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with(&prefix) {
            let part = trimmed
                .trim_start_matches("include!(\"")
                .trim_end_matches("\");");
            joined.push_str(&read(&path.with_file_name(part)));
        } else {
            joined.push_str(line);
        }
    }
    joined
}
