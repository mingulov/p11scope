//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Test-only split-aware source reader (v0.7.3 readers-r1).
//!
//! Children are derived from the files, never from an index: every split
//! child carries a header line naming its parent root, and `read` returns
//! a file plus every file whose header chain leads to it, in path order.
//! `production` does the same but excludes tests-out children (determined
//! structurally from each direct parent's `#[cfg(test)]` module
//! declarations via `syn`, never by filename) and strips test-module
//! heads per file. `item_body` locates one item by path with `syn` and
//! returns exactly its source span (attributes through closing delimiter).
//! `is_child` reports whether a file carries a parent header.
//!
//! Item paths: `"Name"` (free item of any supported kind), `"kind Name"`
//! with `kind` in `fn struct enum mod const static type trait union`,
//! `"impl Type"` (impl blocks for `Type`), `"Type::method"` (methods in
//! `impl` blocks for `Type`, top-level impls only). Zero or several
//! matches panic, naming path, item and match locations. Unsupported
//! shapes (uses, `extern crate`, macro definitions, trait declarations,
//! associated consts/types, nested-module paths) never match, so they
//! fail closed as zero matches.
//!
//! The source root is `P11SCOPE_SOURCE_ROOT` when set, else
//! `env!("CARGO_MANIFEST_DIR")`. A missing file panics with its path; an
//! unparseable file, conflicting or empty parent headers, ambiguous `cfg`
//! on a module, a claimed child with no declaration in its direct
//! parent, or unavailable span locations all panic naming the file. No
//! new main dependencies; `syn` and `proc-macro2/span-locations` are
//! dev-dependencies (test-only code).
//!
//! Header scans read a 4 KiB prefix of each `.rs` file under the root's
//! directory (recursive, symlink-safe: symlinks are never followed).
//! Documentation in `.rs` files must never contain a literal parent
//! header line, or the documented file would claim a parent; spell the
//! form without the doc-marker prefix when describing it. Header validity
//! (form, existing parent, declaration) is enforced by movecheck at split
//! time; the twins below catch any drift on the covered targets.
//!
//! Library unit tests use this module through `test_support` (gated by
//! `#[cfg(test)]`); integration tests include this file via `#[path]` and
//! use a subset of its functions; unused ones must not warn.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use syn::spanned::Spanned as _;

/// Marker for an inline or file-backed `mod tests` (plain name). Kept as a
/// substring cut (not a syn search) so pre-split bytes stay identical to
/// the legacy cut expressions the twins pin.
const MOD_TESTS_MARKER: &str = "#[cfg(test)]\nmod tests";
/// Variant for `engine.rs`, whose test declaration carries `pub(crate)`.
const PUB_MOD_TESTS_MARKER: &str = "pub(crate) mod tests";

/// Process-wide caches, all keyed by resolved source-root string so tests
/// using fake roots (`P11SCOPE_SOURCE_ROOT` overrides) cannot observe each
/// other's entries.
struct Cache {
    files: HashMap<(String, String), &'static str>,
    scans: HashMap<(String, String), Vec<(String, String)>>,
    reads: HashMap<(String, String), &'static str>,
    prods: HashMap<(String, String), &'static str>,
}

fn cache() -> &'static Mutex<Cache> {
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(Cache {
            files: HashMap::new(),
            scans: HashMap::new(),
            reads: HashMap::new(),
            prods: HashMap::new(),
        })
    })
}

fn source_root() -> PathBuf {
    if let Ok(root) = std::env::var("P11SCOPE_SOURCE_ROOT") {
        PathBuf::from(root)
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }
}

fn root_key() -> String {
    source_root().to_string_lossy().into_owned()
}

/// The parent a file header claims: the value of the first doc line
/// that names a parent, among the first ten lines. A second line naming
/// a different parent, or an empty parent, panics (fail closed) instead
/// of silently attaching the file to the wrong root.
fn parse_split_parent(rel: &str, head: &str) -> Option<String> {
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
fn scan_dir_at(root: &std::path::Path, dir: &str) -> Vec<(String, String)> {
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
        entries.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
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
            } else if kind.is_file() && rel.ends_with(".rs") {
                if let Some(parent) = header_parent_at(root, &rel) {
                    out.push((rel, parent));
                }
            }
        }
    }
    out.sort();
    out
}

/// Cached scan of one directory for the current root.
fn scan_cached(dir: &str) -> Vec<(String, String)> {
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
fn scan_dir_of(path: &str) -> &str {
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
fn descendants_of(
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

/// Read one file (no children), cached per root. Panics with its path.
fn file_text(rel: &str) -> &'static str {
    let root = root_key();
    {
        let cached = cache().lock().expect("split_sources cache lock");
        if let Some(&text) = cached.files.get(&(root.clone(), rel.to_string())) {
            return text;
        }
    }
    let path = source_root().join(rel);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("split_sources: missing file {rel}: {error}"));
    let leaked: &'static str = Box::leak(text.into_boxed_str());
    cache()
        .lock()
        .expect("split_sources cache lock")
        .files
        .insert((root, rel.to_string()), leaked);
    leaked
}

/// Matches of `parsed` in one file's text: `(line, from, upto)` per
/// hit. The AST is parsed fresh per call (`syn::File` is not `Sync`, so
/// ASTs are deliberately never cached; file bytes are). An unparseable
/// file panics naming the file and the `syn` error.
fn item_matches_in(rel: &str, text: &str, parsed: &ItemPath) -> Vec<(usize, usize, usize)> {
    let ast = syn::parse_file(text)
        .unwrap_or_else(|error| panic!("split_sources: cannot parse {rel}: {error}"));
    let starts = line_starts(text);
    matches_in_file(rel, &ast, text, &starts, parsed)
}

/// The single match of `parsed` across explicitly loaded files: each
/// `(file, text)` pair contributes its hits, and the winner's file and
/// byte range are returned. Zero or several matches panic naming path,
/// item and match locations. Shared by the cached `item_body` and the
/// explicit-root test core.
fn one_item_span(
    files: &[(&str, &str)],
    path: &str,
    item: &str,
    parsed: &ItemPath,
) -> (String, usize, usize) {
    let mut hits: Vec<(String, usize, usize, usize)> = Vec::new();
    for (file, text) in files {
        for (line, from, upto) in item_matches_in(file, text, parsed) {
            hits.push(((*file).to_string(), line, from, upto));
        }
    }
    if hits.len() != 1 {
        let locations: Vec<String> = hits
            .iter()
            .map(|(file, line, _, _)| format!("{file}:{line}"))
            .collect();
        panic!(
            "split_sources: item_body({path:?}, {item:?}) matched {} times ({}), want exactly once",
            hits.len(),
            if locations.is_empty() {
                "none".to_string()
            } else {
                locations.join(", ")
            }
        );
    }
    let (file, _, from, upto) = hits.into_iter().next().expect("checked above");
    (file, from, upto)
}

/// Byte offsets at which each line starts (line 1 starts at 0).
fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (index, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(index + 1);
        }
    }
    starts
}

/// Convert a `proc-macro2` line-column (1-based line, 0-based column in
/// UTF-8 characters) to a byte offset. `is_end` selects exclusive-end
/// semantics: the end column points just past the last character, so a
/// column equal to the line's character count resolves to the line end
/// (before `\n`). Anything out of range panics naming the file.
fn line_column_to_byte(
    rel: &str,
    text: &str,
    starts: &[usize],
    line: usize,
    column: usize,
    is_end: bool,
) -> usize {
    let start = *starts
        .get(line.wrapping_sub(1))
        .unwrap_or_else(|| panic!("split_sources: {rel}: span line {line} out of range"));
    let next = starts.get(line).copied().unwrap_or(text.len());
    let mut line_text = &text[start..next.min(text.len())];
    line_text = line_text.strip_suffix('\n').unwrap_or(line_text);
    line_text = line_text.strip_suffix('\r').unwrap_or(line_text);
    let chars: Vec<(usize, char)> = line_text.char_indices().collect();
    if column < chars.len() {
        return start + chars[column].0;
    }
    if is_end && column == chars.len() {
        return start + line_text.len();
    }
    panic!("split_sources: {rel}: span column {column} out of range on line {line}");
}

/// Byte range of a span: start inclusive, end exclusive. Dummy spans
/// (line 0, locations unavailable) panic instead of slicing wrong bytes.
fn span_bytes(rel: &str, text: &str, starts: &[usize], span: proc_macro2::Span) -> (usize, usize) {
    let start = span.start();
    let end = span.end();
    if start.line == 0 || end.line == 0 {
        panic!(
            "split_sources: {rel}: span locations unavailable (proc-macro2 span-locations off?)"
        );
    }
    let from = line_column_to_byte(rel, text, starts, start.line, start.column, false);
    let upto = line_column_to_byte(rel, text, starts, end.line, end.column, true);
    if upto < from {
        panic!("split_sources: {rel}: span end before start ({start:?}..{end:?})");
    }
    (from, upto)
}

fn is_rust_ident(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first == '_' || first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// Parsed `item_body` path: a free item (optionally kind-qualified), an
/// impl block, or an impl method.
#[derive(Debug, PartialEq, Eq)]
enum ItemPath {
    Free { kind: Option<String>, name: String },
    Impl { ty: String },
    Method { ty: String, method: String },
}

const ITEM_KINDS: &[&str] = &[
    "fn", "struct", "enum", "mod", "const", "static", "type", "trait", "union",
];

/// Parse an item path, failing closed on empty input, bad identifiers,
/// unknown kind qualifiers and multi-`::` shapes.
fn parse_item_path(item: &str) -> ItemPath {
    if item.trim().is_empty() {
        panic!("split_sources: empty item path");
    }
    if item.contains("::") {
        let squashed: String = item.chars().filter(|c| !c.is_whitespace()).collect();
        let mut parts = squashed.split("::");
        let (Some(ty), Some(method), None) = (parts.next(), parts.next(), parts.next()) else {
            panic!("split_sources: invalid item path {item:?} (want Type::method)");
        };
        if !is_rust_ident(ty) || !is_rust_ident(method) {
            panic!("split_sources: invalid item path {item:?} (bad identifier)");
        }
        return ItemPath::Method {
            ty: ty.to_string(),
            method: method.to_string(),
        };
    }
    let words: Vec<&str> = item.split_whitespace().collect();
    match words.as_slice() {
        [name] => {
            if !is_rust_ident(name) {
                panic!("split_sources: invalid item path {item:?} (bad identifier)");
            }
            ItemPath::Free {
                kind: None,
                name: (*name).to_string(),
            }
        }
        [kind, name] => {
            if *kind == "impl" {
                if !is_rust_ident(name) {
                    panic!("split_sources: invalid item path {item:?} (bad identifier)");
                }
                ItemPath::Impl {
                    ty: (*name).to_string(),
                }
            } else if ITEM_KINDS.contains(kind) {
                if !is_rust_ident(name) {
                    panic!("split_sources: invalid item path {item:?} (bad identifier)");
                }
                ItemPath::Free {
                    kind: Some((*kind).to_string()),
                    name: (*name).to_string(),
                }
            } else {
                panic!("split_sources: invalid item path {item:?} (unknown kind {kind:?})");
            }
        }
        _ => panic!("split_sources: invalid item path {item:?}"),
    }
}

/// Base identifier of an `impl` self type: the last path segment,
/// ignoring generics and qualification. Only plain path types match;
/// references, pointers and other shapes never do (fail closed).
fn self_ty_base(ty: &syn::Type) -> Option<String> {
    if let syn::Type::Path(path) = ty {
        path.path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
    } else {
        None
    }
}

/// Byte range covering attributes plus the item span itself.
fn joined_range(
    rel: &str,
    text: &str,
    starts: &[usize],
    attrs: &[syn::Attribute],
    span: proc_macro2::Span,
) -> (usize, usize) {
    let (mut from, mut upto) = span_bytes(rel, text, starts, span);
    for attr in attrs {
        let (attr_from, attr_upto) = span_bytes(rel, text, starts, attr.span());
        from = from.min(attr_from);
        upto = upto.max(attr_upto);
    }
    (from, upto)
}

/// If `item` is a free item matching (`kind`, `name`), return its
/// attribute spans plus its own span. Top-level items only.
fn free_item_spans(
    item: &syn::Item,
    kind: Option<&str>,
    name: &str,
) -> Option<(Vec<proc_macro2::Span>, proc_macro2::Span)> {
    let (item_kind, ident, attrs, span): (&str, &syn::Ident, &[syn::Attribute], proc_macro2::Span) =
        match item {
            syn::Item::Fn(item) => ("fn", &item.sig.ident, &item.attrs, item.span()),
            syn::Item::Struct(item) => ("struct", &item.ident, &item.attrs, item.span()),
            syn::Item::Enum(item) => ("enum", &item.ident, &item.attrs, item.span()),
            syn::Item::Mod(item) => ("mod", &item.ident, &item.attrs, item.span()),
            syn::Item::Const(item) => ("const", &item.ident, &item.attrs, item.span()),
            syn::Item::Static(item) => ("static", &item.ident, &item.attrs, item.span()),
            syn::Item::Type(item) => ("type", &item.ident, &item.attrs, item.span()),
            syn::Item::Trait(item) => ("trait", &item.ident, &item.attrs, item.span()),
            syn::Item::Union(item) => ("union", &item.ident, &item.attrs, item.span()),
            _ => return None,
        };
    if kind.is_some_and(|wanted| wanted != item_kind) {
        return None;
    }
    if ident != name {
        return None;
    }
    Some((attrs.iter().map(|attr| attr.span()).collect(), span))
}

/// Collect `(file, start_line, from_byte, upto_byte)` for every match of
/// `path` in `rel`'s AST. `text`/`starts` must belong to the same file.
fn matches_in_file(
    rel: &str,
    ast: &syn::File,
    text: &str,
    starts: &[usize],
    path: &ItemPath,
) -> Vec<(usize, usize, usize)> {
    let mut out = Vec::new();
    match path {
        ItemPath::Free { kind, name } => {
            for item in &ast.items {
                if let Some((attr_spans, span)) = free_item_spans(item, kind.as_deref(), name) {
                    let (mut from, mut upto) = span_bytes(rel, text, starts, span);
                    for attr_span in attr_spans {
                        let (attr_from, attr_upto) = span_bytes(rel, text, starts, attr_span);
                        from = from.min(attr_from);
                        upto = upto.max(attr_upto);
                    }
                    let line = span.start().line;
                    out.push((line, from, upto));
                }
            }
        }
        ItemPath::Impl { ty } => {
            for item in &ast.items {
                let syn::Item::Impl(block) = item else {
                    continue;
                };
                if self_ty_base(&block.self_ty).as_deref() != Some(ty.as_str()) {
                    continue;
                }
                let (from, upto) = joined_range(rel, text, starts, &block.attrs, block.span());
                out.push((block.span().start().line, from, upto));
            }
        }
        ItemPath::Method { ty, method } => {
            for item in &ast.items {
                let syn::Item::Impl(block) = item else {
                    continue;
                };
                if self_ty_base(&block.self_ty).as_deref() != Some(ty.as_str()) {
                    continue;
                }
                for member in &block.items {
                    let syn::ImplItem::Fn(func) = member else {
                        continue;
                    };
                    if func.sig.ident != method {
                        continue;
                    }
                    let (from, upto) = joined_range(rel, text, starts, &func.attrs, func.span());
                    out.push((func.span().start().line, from, upto));
                }
            }
        }
    }
    out
}

/// Locate one item by path and return exactly its source span (attributes
/// through closing delimiter). Searches the root plus every file whose
/// header chain leads to it. Zero or several matches panic naming path,
/// item and match locations. Uses, `extern crate`, macro definitions,
/// trait declarations and associated consts/types never match (fail
/// closed as zero).
pub(crate) fn item_body(path: &str, item: &str) -> &'static str {
    let parsed = parse_item_path(item);
    let files = files_for(path);
    let loaded: Vec<(&str, &str)> = files
        .iter()
        .map(|file| (file.as_str(), file_text(file)))
        .collect();
    let (file, from, upto) = one_item_span(&loaded, path, item, &parsed);
    &file_text(&file)[from..upto]
}

/// True when `path` is a split child: its header names a parent.
pub(crate) fn is_child(path: &str) -> bool {
    header_parent_at(&source_root(), path).is_some()
}

/// Join `dir` and a relative `rel` path, normalizing `.` and `..`.
/// Absolute `rel` or escaping above the root panics (fail closed).
fn normalize_join(dir: &str, rel: &str) -> String {
    if rel.starts_with('/') {
        panic!("split_sources: absolute module path {rel:?} unsupported");
    }
    let mut parts: Vec<&str> = Vec::new();
    let joined = format!("{dir}/{rel}");
    for component in joined.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                parts.pop().unwrap_or_else(|| {
                    panic!("split_sources: module path {rel:?} escapes its root")
                });
            }
            normal => parts.push(normal),
        }
    }
    parts.join("/")
}

/// Standard child candidates for plain `mod name;` (no `#[path]`) in
/// `root`: `<base>/name.rs` and `<base>/name/mod.rs`, where `<base>` is
/// the module directory (`.../name` for `.../name.rs`, `...` for
/// `.../mod.rs`).
fn plain_mod_candidates(root: &str, name: &str) -> Vec<String> {
    let (dir, file) = match root.rfind('/') {
        Some(at) => (&root[..at], &root[at + 1..]),
        None => ("", root),
    };
    let base = if file == "mod.rs" {
        dir.to_string()
    } else if let Some(stem) = file.strip_suffix(".rs") {
        if dir.is_empty() {
            stem.to_string()
        } else {
            format!("{dir}/{stem}")
        }
    } else {
        panic!("split_sources: {root}: not a Rust file, cannot resolve mod {name}");
    };
    vec![format!("{base}/{name}.rs"), format!("{base}/{name}/mod.rs")]
}

/// Value of `#[path = "..."]` on a module, if exactly one is present.
/// Several `#[path]` attributes panic (fail closed).
fn mod_path_attr(root: &str, name: &str, attrs: &[syn::Attribute]) -> Option<String> {
    let mut found = None;
    for attr in attrs {
        let syn::Meta::NameValue(named) = &attr.meta else {
            continue;
        };
        if !named.path.is_ident("path") {
            continue;
        }
        let syn::Expr::Lit(literal) = &named.value else {
            panic!("split_sources: {root}: mod {name}: #[path] is not a string");
        };
        let syn::Lit::Str(value) = &literal.lit else {
            panic!("split_sources: {root}: mod {name}: #[path] is not a string");
        };
        if found.is_some() {
            panic!("split_sources: {root}: mod {name}: several #[path] attributes");
        }
        found = Some(value.value());
    }
    found
}

/// True when attributes hold exactly `#[cfg(test)]` and no other
/// `cfg`/`cfg_attr`. Anything else cfg-like panics (fail closed) naming
/// the module, so non-standard test gates cannot silently pass as
/// production children.
fn mod_is_test(root: &str, name: &str, attrs: &[syn::Attribute]) -> bool {
    let mut cfgs = Vec::new();
    for attr in attrs {
        if attr.path().is_ident("cfg") || attr.path().is_ident("cfg_attr") {
            cfgs.push(attr);
        }
    }
    if cfgs.is_empty() {
        return false;
    }
    if cfgs.len() == 1
        && let syn::Meta::List(list) = &cfgs[0].meta
        && list.path.is_ident("cfg")
        && list.tokens.to_string().trim() == "test"
    {
        return true;
    }
    panic!("split_sources: {root}: mod {name}: ambiguous cfg attributes on a module");
}

/// Map every file-backed child module declared in `root` to whether it
/// is a test child: resolved path -> is_test. Inline modules are not
/// children. Conflicting declarations of one path panic.
fn child_mod_map(root: &str) -> HashMap<String, bool> {
    let text = file_text(root);
    let ast = syn::parse_file(text)
        .unwrap_or_else(|error| panic!("split_sources: cannot parse {root}: {error}"));
    child_map_from_ast(root, &ast)
}

/// Pure core of `child_mod_map`: classify declarations in a given AST.
/// Test-only callers use this directly with explicit roots (no cache).
fn child_map_from_ast(root: &str, ast: &syn::File) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    for item in &ast.items {
        let syn::Item::Mod(module) = item else {
            continue;
        };
        if module.content.is_some() {
            continue;
        }
        let name = module.ident.to_string();
        let is_test = mod_is_test(root, &name, &module.attrs);
        let mut resolved = Vec::new();
        if let Some(path) = mod_path_attr(root, &name, &module.attrs) {
            let dir = match root.rfind('/') {
                Some(at) => &root[..at],
                None => "",
            };
            resolved.push(normalize_join(dir, &path));
        } else {
            resolved.extend(plain_mod_candidates(root, &name));
        }
        for child in resolved {
            match map.get(&child) {
                None => {
                    map.insert(child, is_test);
                }
                Some(previous) if *previous == is_test => {}
                Some(_) => {
                    panic!("split_sources: {root}: conflicting declarations for child {child}")
                }
            }
        }
    }
    map
}

fn files_for(path: &str) -> Vec<String> {
    descendants_of(path, &scan_cached(scan_dir_of(path))).0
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

/// Strip file-backed test-module declarations: `#[cfg(test)]` plus
/// optional `#[path = ...]` lines, blank lines and full-line `//`
/// comments, through the closing `mod ...;`. Inline `mod ... { ... }`
/// blocks are left alone (the head cut handles them pre-split).
fn strip_file_backed_test_mods(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<&str> = Vec::with_capacity(lines.len());
    let mut index = 0;
    while index < lines.len() {
        let trimmed = lines[index].trim_start();
        if trimmed.starts_with("#[cfg(test)]") && trimmed.contains("mod ") && trimmed.ends_with(';')
        {
            index += 1;
            continue;
        }
        if trimmed == "#[cfg(test)]" {
            let mut cursor = index + 1;
            while cursor < lines.len() {
                let next = lines[cursor].trim();
                if next.is_empty() || next.starts_with("//") || next.starts_with("#[path") {
                    cursor += 1;
                } else {
                    break;
                }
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

/// True when `text` still holds a file-backed test-module declaration
/// (same shapes `strip_file_backed_test_mods` removes).
fn has_file_backed_test_mod(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().collect();
    let mut index = 0;
    while index < lines.len() {
        let trimmed = lines[index].trim_start();
        if trimmed.starts_with("#[cfg(test)]") && trimmed.contains("mod ") && trimmed.ends_with(';')
        {
            return true;
        }
        if trimmed == "#[cfg(test)]" {
            let mut cursor = index + 1;
            while cursor < lines.len() {
                let next = lines[cursor].trim();
                if next.is_empty() || next.starts_with("//") || next.starts_with("#[path") {
                    cursor += 1;
                } else {
                    break;
                }
            }
            if cursor < lines.len() {
                let decl = lines[cursor].trim_start();
                let is_mod = decl.starts_with("mod ")
                    || decl.starts_with("pub mod ")
                    || decl.starts_with("pub(crate) mod ")
                    || decl.starts_with("pub(super) mod ");
                if is_mod && decl.ends_with(';') {
                    return true;
                }
            }
        }
        index += 1;
    }
    false
}

fn production_of_one(rel: &str, text: &str) -> String {
    let head = if let Some((head, _)) = text.split_once(MOD_TESTS_MARKER) {
        head
    } else if let Some((head, _)) = text.split_once(PUB_MOD_TESTS_MARKER) {
        head
    } else {
        text
    };
    let stripped = strip_file_backed_test_mods(head);
    if has_file_backed_test_mod(&stripped) {
        panic!("split_sources: {rel}: unstripped file-backed test module");
    }
    stripped
}

/// Read `path` (relative to the source root) plus its split children.
///
/// Returns `&'static str` (cached and leaked) so `include_str!(P)` becomes
/// `split_sources::read(Q)` with no other token changing.
pub(crate) fn read(path: &str) -> &'static str {
    let root = root_key();
    let key = (root.clone(), path.to_string());
    {
        let cached = cache().lock().expect("split_sources cache lock");
        if let Some(&text) = cached.reads.get(&key) {
            return text;
        }
    }
    let files = files_for(path);
    if files.len() == 1 {
        return file_text(path);
    }
    let texts: Vec<String> = files
        .iter()
        .map(|file| file_text(file).to_string())
        .collect();
    let joined = join_texts(&texts);
    let leaked: &'static str = Box::leak(joined.into_boxed_str());
    cache()
        .lock()
        .expect("split_sources cache lock")
        .reads
        .insert(key, leaked);
    leaked
}

/// Read `path` plus its production children, without test modules.
///
/// A descendant is excluded when any link of its header chain is declared
/// `#[cfg(test)]` by its direct parent (resolved structurally via `syn`,
/// never by filename); every other claimed child must be declared as a
/// production module or the call panics. Each kept file contributes its
/// head before the test-module marker with file-backed test declarations
/// stripped.
pub(crate) fn production(path: &str) -> &'static str {
    let root = root_key();
    let key = (root, path.to_string());
    {
        let cached = cache().lock().expect("split_sources cache lock");
        if let Some(&text) = cached.prods.get(&key) {
            return text;
        }
    }
    let (files, parent_of) = descendants_of(path, &scan_cached(scan_dir_of(path)));
    let mut modmaps: HashMap<String, HashMap<String, bool>> = HashMap::new();
    let mut texts = vec![production_of_one(path, file_text(path))];
    for file in files.iter().skip(1) {
        let mut excluded = false;
        let mut cursor = file.as_str();
        while cursor != path {
            let parent = parent_of
                .get(cursor)
                .expect("split_sources: broken split-from chain");
            let declared = modmaps
                .entry(parent.clone())
                .or_insert_with(|| child_mod_map(parent));
            match declared.get(cursor) {
                Some(true) => {
                    excluded = true;
                    break;
                }
                Some(false) => {}
                None => panic!(
                    "split_sources: {path}: header child {cursor} has no module declaration in {parent}"
                ),
            }
            cursor = parent;
        }
        if !excluded {
            texts.push(production_of_one(file, file_text(file)));
        }
    }
    let joined = join_texts(&texts);
    let leaked: &'static str = Box::leak(joined.into_boxed_str());
    cache()
        .lock()
        .expect("split_sources cache lock")
        .prods
        .insert(key, leaked);
    leaked
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test-only explicit-root mirrors of the public helpers. They take
    /// the source root as a parameter and keep no global state, so
    /// fake-root tests never touch `P11SCOPE_SOURCE_ROOT` and run fully
    /// parallel-safe. They share all pure cores (`descendants_of`,
    /// `scan_dir_at`, `one_item_span`, `child_map_from_ast`,
    /// `production_of_one`) with the cached public wrappers.
    fn read_file_at(root: &std::path::Path, rel: &str) -> String {
        std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|error| panic!("split_sources: missing file {rel}: {error}"))
    }

    fn read_at(root: &std::path::Path, path: &str) -> String {
        let (files, _) = descendants_of(path, &scan_dir_at(root, scan_dir_of(path)));
        let texts: Vec<String> = files.iter().map(|file| read_file_at(root, file)).collect();
        join_texts(&texts)
    }

    fn production_at(root: &std::path::Path, path: &str) -> String {
        let (files, parent_of) = descendants_of(path, &scan_dir_at(root, scan_dir_of(path)));
        let mut modmaps: HashMap<String, HashMap<String, bool>> = HashMap::new();
        let mut texts = vec![production_of_one(path, &read_file_at(root, path))];
        for file in files.iter().skip(1) {
            let mut excluded = false;
            let mut cursor = file.as_str();
            while cursor != path {
                let parent = parent_of
                    .get(cursor)
                    .expect("split_sources: broken split-from chain");
                let declared = modmaps.entry(parent.clone()).or_insert_with(|| {
                    let text = read_file_at(root, parent);
                    let ast = syn::parse_file(&text).unwrap_or_else(|error| {
                        panic!("split_sources: cannot parse {parent}: {error}")
                    });
                    child_map_from_ast(parent, &ast)
                });
                match declared.get(cursor) {
                    Some(true) => {
                        excluded = true;
                        break;
                    }
                    Some(false) => {}
                    None => panic!(
                        "split_sources: {path}: header child {cursor} has no module declaration in {parent}"
                    ),
                }
                cursor = parent;
            }
            if !excluded {
                texts.push(production_of_one(file, &read_file_at(root, file)));
            }
        }
        join_texts(&texts)
    }

    fn item_body_at(root: &std::path::Path, path: &str, item: &str) -> String {
        let parsed = parse_item_path(item);
        let (files, _) = descendants_of(path, &scan_dir_at(root, scan_dir_of(path)));
        let loaded: Vec<(String, String)> = files
            .iter()
            .map(|file| (file.clone(), read_file_at(root, file)))
            .collect();
        let borrowed: Vec<(&str, &str)> = loaded
            .iter()
            .map(|pair| (pair.0.as_str(), pair.1.as_str()))
            .collect();
        let (file, from, upto) = one_item_span(&borrowed, path, item, &parsed);
        loaded
            .iter()
            .find(|pair| pair.0 == file)
            .expect("winner loaded")
            .1[from..upto]
            .to_string()
    }

    fn write(dir: &tempfile::TempDir, rel: &str, text: &str) {
        let path = dir.path().join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("fake dirs");
        }
        std::fs::write(&path, text).expect("fake file");
    }

    /// A split child fixture: realistic three-line header naming `parent`.
    fn child(parent: &str, body: &str) -> String {
        format!(
            "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: test\n//! split-from: {parent}\n{body}"
        )
    }

    #[test]
    fn item_paths_parse() {
        assert_eq!(
            parse_item_path("capability_tier"),
            ItemPath::Free {
                kind: None,
                name: "capability_tier".to_string()
            }
        );
        assert_eq!(
            parse_item_path("fn Foo"),
            ItemPath::Free {
                kind: Some("fn".to_string()),
                name: "Foo".to_string()
            }
        );
        assert_eq!(
            parse_item_path("impl Engine"),
            ItemPath::Impl {
                ty: "Engine".to_string()
            }
        );
        assert_eq!(
            parse_item_path("Engine::start"),
            ItemPath::Method {
                ty: "Engine".to_string(),
                method: "start".to_string()
            }
        );
        assert_eq!(
            parse_item_path("Engine :: start"),
            ItemPath::Method {
                ty: "Engine".to_string(),
                method: "start".to_string()
            }
        );
    }

    #[test]
    #[should_panic(expected = "empty item path")]
    fn item_path_empty_panics() {
        parse_item_path("   ");
    }

    #[test]
    #[should_panic(expected = "invalid item path")]
    fn item_path_multi_colon_panics() {
        parse_item_path("a::b::c");
    }

    #[test]
    #[should_panic(expected = "unknown kind")]
    fn item_path_unknown_kind_panics() {
        parse_item_path("use foo");
    }

    #[test]
    #[should_panic(expected = "bad identifier")]
    fn item_path_bad_ident_panics() {
        parse_item_path("fn 0bad");
    }

    #[test]
    fn mod_candidates_resolve() {
        assert_eq!(
            plain_mod_candidates("src/foo.rs", "bar"),
            vec![
                "src/foo/bar.rs".to_string(),
                "src/foo/bar/mod.rs".to_string()
            ]
        );
        assert_eq!(
            plain_mod_candidates("src/foo/mod.rs", "bar"),
            vec![
                "src/foo/bar.rs".to_string(),
                "src/foo/bar/mod.rs".to_string()
            ]
        );
        assert_eq!(normalize_join("src/a", "b/c.rs"), "src/a/b/c.rs");
        assert_eq!(normalize_join("src/a", "../b.rs"), "src/b.rs");
    }

    #[test]
    #[should_panic(expected = "escapes its root")]
    fn normalize_join_escape_panics() {
        normalize_join("src", "../../outside.rs");
    }

    #[test]
    fn free_item_span_is_exact() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "fn first() {}\n\n/// Doc for target.\nfn target(x: u8) -> u8 {\n    x\n}\n\nfn last() {}\n",
        );
        let span = item_body_at(dir.path(), "src/foo.rs", "target");
        assert_eq!(
            span,
            "/// Doc for target.\nfn target(x: u8) -> u8 {\n    x\n}"
        );
    }

    #[test]
    fn method_span_excludes_next_method() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "struct Foo;\n\nimpl Foo {\n    fn moved_target(\n        x: u8,\n    ) -> u8 {\n        x\n    }\n\n    fn next_method(&self) {}\n}\n",
        );
        let span = item_body_at(dir.path(), "src/foo.rs", "Foo::moved_target");
        assert_eq!(
            span,
            "fn moved_target(\n        x: u8,\n    ) -> u8 {\n        x\n    }"
        );
        assert!(!span.contains("next_method"));
    }

    #[test]
    fn utf8_before_item_slices_bytes() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "// caf\u{e9} comment with multibyte text\nfn target() {}\n",
        );
        assert_eq!(
            item_body_at(dir.path(), "src/foo.rs", "target"),
            "fn target() {}"
        );
    }

    #[test]
    fn method_in_child_impl_is_found() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "mod part;\n");
        write(
            &dir,
            "src/foo/part.rs",
            &child(
                "src/foo.rs",
                "struct Foo;\n\nimpl Foo {\n    fn moved_target(&self) -> u8 {\n        7\n    }\n}\n",
            ),
        );
        let span = item_body_at(dir.path(), "src/foo.rs", "Foo::moved_target");
        assert_eq!(span, "fn moved_target(&self) -> u8 {\n        7\n    }");
    }

    #[test]
    #[should_panic(expected = "matched 0 times")]
    fn item_body_zero_matches_panics() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn kept() {}\n");
        let _ = item_body_at(dir.path(), "src/foo.rs", "missing_item_xyz");
    }

    #[test]
    #[should_panic(expected = "matched 2 times")]
    fn item_body_several_matches_panics() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "mod a;\nmod b;\n");
        write(&dir, "src/foo/a.rs", &child("src/foo.rs", "fn dup() {}\n"));
        write(&dir, "src/foo/b.rs", &child("src/foo.rs", "fn dup() {}\n"));
        let _ = item_body_at(dir.path(), "src/foo.rs", "dup");
    }

    #[test]
    fn production_excludes_tests_out_child() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "fn production_one() {}\n\nmod production_part;\n\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\n",
        );
        write(
            &dir,
            "src/foo/production_part.rs",
            &child("src/foo.rs", "fn production_two() {}\n"),
        );
        write(
            &dir,
            "src/foo/tests.rs",
            &child(
                "src/foo.rs",
                "use super::*;\n\n#[test]\nfn test_only() {}\n",
            ),
        );
        let prod = production_at(dir.path(), "src/foo.rs");
        assert!(prod.contains("fn production_one() {}"), "{prod:?}");
        assert!(prod.contains("fn production_two() {}"), "{prod:?}");
        assert!(!prod.contains("test_only"), "{prod:?}");
        assert!(!prod.contains("use super::*;"), "{prod:?}");
        let full = read_at(dir.path(), "src/foo.rs");
        assert!(full.contains("test_only"), "{full:?}");
    }

    #[test]
    #[should_panic(expected = "has no module declaration")]
    fn production_undeclared_child_panics() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn production_one() {}\n");
        write(
            &dir,
            "src/foo/orphan.rs",
            &child("src/foo.rs", "fn orphan() {}\n"),
        );
        let _ = production_at(dir.path(), "src/foo.rs");
    }

    #[test]
    #[should_panic(expected = "ambiguous cfg")]
    fn production_ambiguous_cfg_panics() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "#[cfg(all(test, feature = \"x\"))]\n#[path = \"foo/maybe.rs\"]\nmod maybe;\n",
        );
        write(
            &dir,
            "src/foo/maybe.rs",
            &child("src/foo.rs", "fn maybe() {}\n"),
        );
        let _ = production_at(dir.path(), "src/foo.rs");
    }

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
    fn production_excludes_one_line_mover_child() {
        // The mover's canonical one-line tests-out declaration (plan
        // 3.4): attributes and `mod` on a single line.
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "fn production_one() {}\n\nmod production_part;\n\n#[cfg(test)] #[path = \"foo/tests.rs\"] mod tests;\n",
        );
        write(
            &dir,
            "src/foo/production_part.rs",
            &child("src/foo.rs", "fn production_two() {}\n"),
        );
        write(
            &dir,
            "src/foo/tests.rs",
            &child(
                "src/foo.rs",
                "use super::*;\n\n#[test]\nfn test_only() {}\n",
            ),
        );
        let prod = production_at(dir.path(), "src/foo.rs");
        assert!(prod.contains("fn production_one() {}"), "{prod:?}");
        assert!(prod.contains("fn production_two() {}"), "{prod:?}");
        assert!(!prod.contains("test_only"), "{prod:?}");
        assert!(!prod.contains("use super::*;"), "{prod:?}");
        assert!(!prod.contains("mod tests;"), "{prod:?}");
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
    fn production_excludes_deep_test_grandchild() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "mod part;\n");
        write(
            &dir,
            "src/foo/part.rs",
            &child(
                "src/foo.rs",
                "fn part() {}\n\n#[cfg(test)]\nmod part_tests;\n",
            ),
        );
        write(
            &dir,
            "src/foo/part/part_tests.rs",
            &child("src/foo/part.rs", "#[test]\nfn deep_test() {}\n"),
        );
        let prod = production_at(dir.path(), "src/foo.rs");
        assert!(prod.contains("fn part() {}"), "{prod:?}");
        assert!(!prod.contains("deep_test"), "{prod:?}");
        assert!(
            read_at(dir.path(), "src/foo.rs").contains("deep_test"),
            "{prod:?}"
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
    fn real_tree_headers_are_declared() {
        // Every parent header in the real tree names an existing file
        // that its parent declares (vacuous before the first split;
        // guards every split after it).
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        for (file, parent) in scan_dir_at(&root, "") {
            let text = read_file_at(&root, &parent);
            let ast = syn::parse_file(&text).unwrap_or_else(|error| {
                panic!("split_sources: cannot parse {parent}: {error}")
            });
            let declared = child_map_from_ast(&parent, &ast);
            assert!(
                declared.contains_key(&file),
                "split_sources: {file} claims {parent}, which does not declare it"
            );
        }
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

    #[test]
    fn visible_free_function_span_includes_visibility() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "fn first() {}\n\npub(crate) fn target(x: u8) -> u8 {\n    x\n}\n",
        );
        assert_eq!(
            item_body_at(dir.path(), "src/foo.rs", "target"),
            "pub(crate) fn target(x: u8) -> u8 {\n    x\n}"
        );
    }

    #[test]
    fn visible_method_span_includes_visibility() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "struct Foo;\n\nimpl Foo {\n    pub fn method(&self) {}\n}\n",
        );
        assert_eq!(
            item_body_at(dir.path(), "src/foo.rs", "Foo::method"),
            "pub fn method(&self) {}"
        );
    }

    #[test]
    fn unsafe_impl_span_includes_unsafety() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "struct Foo;\n\nunsafe impl Send for Foo {}\n",
        );
        assert_eq!(
            item_body_at(dir.path(), "src/foo.rs", "impl Foo"),
            "unsafe impl Send for Foo {}"
        );
    }

    #[test]
    fn visible_non_function_span_includes_visibility() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "pub struct Target;\n");
        assert_eq!(
            item_body_at(dir.path(), "src/foo.rs", "Target"),
            "pub struct Target;"
        );
    }

    #[test]
    fn prefixed_function_span_includes_qualifiers() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "pub(crate) async unsafe fn combo() {}\n",
        );
        assert_eq!(
            item_body_at(dir.path(), "src/foo.rs", "combo"),
            "pub(crate) async unsafe fn combo() {}"
        );
    }

    #[test]
    fn real_doctor_span() {
        // Exact-span shape on a real file (permanent pin; also asserted
        // by the twin, which additionally records the legacy boundary
        // difference). Uses an explicit manifest root (no env).
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let span = item_body_at(&root, "src/doctor.rs", "capability_tier");
        assert!(
            span.starts_with("fn capability_tier(checks: &[Check]) -> CapabilityTierResult {"),
            "unexpected span start: {:?}",
            span.chars().take(80).collect::<String>()
        );
        assert!(span.ends_with('}'));
        assert!(!span.contains("capability_tier_line"));
        assert!(!span.contains("uretprobe"));
    }
}
