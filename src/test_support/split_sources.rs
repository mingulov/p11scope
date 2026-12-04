//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Test-only split-aware source reader (v0.7.3 wave 1, step 1.1a).
//!
//! Replaces `include_str!` of Rust sources and hand-written production/item
//! cuts so guards keep selecting the same bytes after files are split.
//! See `docs/superpowers/plans/2026-12-03-v073-modularization-execution-plan.md`
//! section 3.4 step 1.1. This module is `#[cfg(test)]` via `test_support`
//! (`src/lib.rs`); production code must never name it (rule H8, guarded in
//! `tests/architecture_guards.rs`).
//!
//! - [`read`] returns a file's text followed by each child listed for it in
//!   `architecture/split-index.tsv` (absent or empty today, so the file alone).
//! - [`production`] returns the same without test modules (per-file head
//!   before the test-module marker, plus stripping of file-backed test
//!   declarations for the post-split tree).
//! - [`item_body`] returns the text after one `item` marker up to the next
//!   top-level item, failing on zero or several matches.
//!
//! The source root is `P11SCOPE_SOURCE_ROOT` when set, else
//! `env!("CARGO_MANIFEST_DIR")`. A missing file panics with its path.
//! No new crate dependency; `std` only.

//! Integration tests include this file via `#[path]` and use a subset of
//! its three functions; unused ones must not warn.
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

/// Marker for an inline or file-backed `mod tests` (plain name).
const MOD_TESTS_MARKER: &str = "#[cfg(test)]\nmod tests";
/// Variant for `engine.rs`, whose test declaration is
/// `#[cfg(test)]` + `#[path = ...]` + `pub(crate) mod tests;`.
const PUB_MOD_TESTS_MARKER: &str = "pub(crate) mod tests";
/// Start-of-item markers for [`item_body`]'s end search (newline + keyword).
const NEXT_ITEM_MARKERS: &[&str] = &[
    "\nfn ",
    "\nimpl",
    "\nmod ",
    "\nstruct ",
    "\nenum ",
    "\nconst ",
    "\nstatic ",
    "\ntype ",
    "\nuse ",
    "\n#[",
];

fn cache() -> &'static Mutex<HashMap<String, &'static str>> {
    static CACHE: OnceLock<Mutex<HashMap<String, &'static str>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn source_root() -> PathBuf {
    if let Ok(root) = std::env::var("P11SCOPE_SOURCE_ROOT") {
        PathBuf::from(root)
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }
}

fn split_index() -> HashMap<String, Vec<String>> {
    static INDEX: OnceLock<HashMap<String, Vec<String>>> = OnceLock::new();
    INDEX
        .get_or_init(|| {
            let mut map: HashMap<String, Vec<String>> = HashMap::new();
            let path = source_root().join("architecture/split-index.tsv");
            let Ok(text) = std::fs::read_to_string(&path) else {
                return map;
            };
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let Some((source, child)) = line.split_once('\t') else {
                    continue;
                };
                map.entry(source.to_string())
                    .or_default()
                    .push(child.to_string());
            }
            map
        })
        .clone()
}

fn load_file(relative: &str) -> String {
    let path = source_root().join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("split_sources: missing file {relative}: {error}"))
}

fn files_for(path: &str) -> Vec<String> {
    let mut files = vec![path.to_string()];
    if let Some(children) = split_index().get(path) {
        files.extend(children.iter().cloned());
    }
    files
}

fn join_texts(texts: &[String]) -> String {
    let mut out = String::new();
    for (index, text) in texts.iter().enumerate() {
        if index > 0 && !out.ends_with('\n') && !text.starts_with('\n') {
            out.push('\n');
        }
        out.push_str(text);
    }
    out
}

/// Strip file-backed test-module declarations from `text`.
///
/// Removes lines like `#[cfg(test)] mod foo;` on one line, and the three-line
/// form `#[cfg(test)]` + `#[path = ...]` + `mod foo;` (with optional `pub`
/// qualifiers). Inline `mod ... { ... }` blocks are left alone: pre-split
/// they are handled by the head cut, and post-split none remain.
fn strip_file_backed_test_mods(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<&str> = Vec::with_capacity(lines.len());
    let mut index = 0;
    while index < lines.len() {
        let trimmed = lines[index].trim_start();
        if trimmed.starts_with("#[cfg(test)]") && trimmed.contains("mod ") && trimmed.ends_with(';') {
            index += 1;
            continue;
        }
        if trimmed == "#[cfg(test)]" {
            let mut cursor = index + 1;
            while cursor < lines.len()
                && lines[cursor].trim_start().starts_with("#[path")
            {
                cursor += 1;
            }
            if cursor < lines.len() {
                let decl = lines[cursor].trim_start();
                let is_mod = decl.starts_with("mod ")
                    || decl.starts_with("pub mod ")
                    || decl.starts_with("pub(crate) mod ")
                    || decl.starts_with("pub(super) mod ");
                if is_mod && decl.ends_with(';') {
                    index = cursor + 1;
                    continue;
                }
            }
        }
        out.push(lines[index]);
        index += 1;
    }
    let mut joined = out.join("\n");
    if text.ends_with('\n') && !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

fn production_of_one(text: &str) -> String {
    let head = if let Some((head, _)) = text.split_once(MOD_TESTS_MARKER) {
        head
    } else if let Some((head, _)) = text.split_once(PUB_MOD_TESTS_MARKER) {
        head
    } else {
        text
    };
    strip_file_backed_test_mods(head)
}

/// Read `path` (relative to the source root) plus its split children.
///
/// Returns `&'static str` (cached and leaked) so `include_str!(P)` becomes
/// `split_sources::read(Q)` with no other token changing.
pub(crate) fn read(path: &str) -> &'static str {
    let key = format!("read:{path}");
    {
        let cached = cache().lock().expect("split_sources cache lock");
        if let Some(&text) = cached.get(&key) {
            return text;
        }
    }
    let files = files_for(path);
    let texts: Vec<String> = files.iter().map(|file| load_file(file)).collect();
    let joined = join_texts(&texts);
    let leaked: &'static str = Box::leak(joined.into_boxed_str());
    cache()
        .lock()
        .expect("split_sources cache lock")
        .insert(key, leaked);
    leaked
}

/// Read `path` plus its children, without test modules.
///
/// Per file, takes the head before the test-module marker (matching the old
/// `split_once("#[cfg(test)]\\nmod tests")` cut, plus the `engine.rs`
/// `pub(crate) mod tests` variant), then strips file-backed test declarations
/// so the post-split tree (with `#[path]` test mods) stays production-only.
pub(crate) fn production(path: &str) -> &'static str {
    let key = format!("production:{path}");
    {
        let cached = cache().lock().expect("split_sources cache lock");
        if let Some(&text) = cached.get(&key) {
            return text;
        }
    }
    let files = files_for(path);
    let texts: Vec<String> = files
        .iter()
        .map(|file| production_of_one(&load_file(file)))
        .collect();
    let joined = join_texts(&texts);
    let leaked: &'static str = Box::leak(joined.into_boxed_str());
    cache()
        .lock()
        .expect("split_sources cache lock")
        .insert(key, leaked);
    leaked
}

/// Return the text after one `item` marker up to the next top-level item.
///
/// Searches the root file plus its split children. Fails (panics) on zero or
/// on more than one match, naming the path, item and count. The returned span
/// starts right after the `item` marker (matching the old
/// `split_once("fn x(").1` + `split_once("\\nfn ")` cuts) and ends before the
/// next top-level item marker or at end of that file.
pub(crate) fn item_body(path: &str, item: &str) -> &'static str {
    let key = format!("item:{path}:{item}");
    {
        let cached = cache().lock().expect("split_sources cache lock");
        if let Some(&text) = cached.get(&key) {
            return text;
        }
    }
    let files = files_for(path);
    let mut hits: Vec<(String, usize)> = Vec::new();
    let mut texts: HashMap<String, String> = HashMap::new();
    for file in &files {
        let text = load_file(file);
        for (at, _) in text.match_indices(item) {
            hits.push((file.clone(), at));
        }
        texts.insert(file.clone(), text);
    }
    if hits.len() != 1 {
        panic!(
            "split_sources: item_body({path:?}, {item:?}) matched {} times, want exactly once",
            hits.len()
        );
    }
    let (file, at) = &hits[0];
    let text = texts.get(file).expect("loaded above");
    let start = at + item.len();
    let tail = &text[start..];
    let mut end = tail.len();
    for marker in NEXT_ITEM_MARKERS {
        if let Some(offset) = tail.find(marker) {
            end = end.min(offset);
        }
    }
    let body = &tail[..end];
    let leaked: &'static str = Box::leak(body.to_owned().into_boxed_str());
    cache()
        .lock()
        .expect("split_sources cache lock")
        .insert(key, leaked);
    leaked
}
