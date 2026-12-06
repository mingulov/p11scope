//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/test_support/split_sources.rs
//! Item spans for the split-aware reader.

use syn::spanned::Spanned as _;

/// Matches of `parsed` in one file's text: `(line, from, upto,
/// inner_from, inner_upto, item_from)` per hit (`item_from` is the
/// item's first token; attributes excluded). The AST is parsed fresh
/// per call (`syn::File` is not `Sync`, so ASTs are deliberately never
/// cached; file bytes are). An unparseable file panics naming the file
/// and the `syn` error.
fn item_matches_in(
    rel: &str,
    text: &str,
    parsed: &ItemPath,
) -> Vec<(usize, usize, usize, usize, usize, usize)> {
    let ast = syn::parse_file(text)
        .unwrap_or_else(|error| panic!("split_sources: cannot parse {rel}: {error}"));
    let starts = line_starts(text);
    matches_in_file(rel, &ast, text, &starts, parsed)
}

/// The single match of `parsed` across explicitly loaded files: each
/// `(file, text)` pair contributes its hits, and the winner's file and
/// byte range are returned. Zero or several matches panic with a typed
/// item-lookup error naming path, item and match locations. Shared by
/// the cached `item_body` and the explicit-root test core.
pub(super) fn one_item_span(
    files: &[(&str, &str)],
    path: &str,
    item: &str,
    parsed: &ItemPath,
) -> (String, usize, usize, usize) {
    let (file, line, from, upto, _, _, _) = one_item_match(files, path, item, parsed);
    (file, line, from, upto)
}

/// The single match's inner byte range (block statements, fields,
/// members, or initializer): the positional-guard search domain.
/// Same unique-or-typed-error rule as `one_item_span`.
pub(super) fn one_item_inner_span(
    files: &[(&str, &str)],
    path: &str,
    item: &str,
    parsed: &ItemPath,
) -> (String, usize, usize) {
    let (file, _, _, _, inner_from, inner_upto, _) = one_item_match(files, path, item, parsed);
    (file, inner_from, inner_upto)
}

/// The single match's signature byte range: from the item's first
/// token (attributes excluded) to its inner text. Same
/// unique-or-typed-error rule as `one_item_span`.
pub(super) fn one_item_sig_span(
    files: &[(&str, &str)],
    path: &str,
    item: &str,
    parsed: &ItemPath,
) -> (String, usize, usize) {
    let (file, _, _, _, inner_from, _, item_from) = one_item_match(files, path, item, parsed);
    let text = files
        .iter()
        .find(|(name, _)| *name == file)
        .expect("winner loaded")
        .1;
    // Brace/paren shapes abut their inner text at the delimiter;
    // expression shapes (const/static/type) and empty shapes already
    // end the signature at the inner start.
    let upto = match text.as_bytes().get(inner_from.wrapping_sub(1)) {
        Some(b'{') | Some(b'(') => inner_from - 1,
        _ => inner_from,
    };
    (file, item_from, upto)
}

/// First token of an item: past attributes and layout whitespace,
/// never past the inner start. Item spans include outer attributes,
/// which are declaration metadata, not signature text.
fn item_content_start(
    rel: &str,
    text: &str,
    starts: &[usize],
    attrs: &[proc_macro2::Span],
    span: proc_macro2::Span,
    inner_from: usize,
) -> usize {
    let (span_from, _) = span_bytes(rel, text, starts, span);
    let mut from = span_from;
    for attr_span in attrs {
        let (_, attr_upto) = span_bytes(rel, text, starts, *attr_span);
        from = from.max(attr_upto);
    }
    let bytes = text.as_bytes();
    while from < inner_from
        && from < bytes.len()
        && bytes[from].is_ascii_whitespace()
    {
        from += 1;
    }
    from.min(inner_from)
}

/// One matched item across explicitly loaded files: `(file, line,
/// from, upto, inner_from, inner_upto)`. Zero or several matches
/// panic with the typed `ItemLookupError`.
fn one_item_match(
    files: &[(&str, &str)],
    path: &str,
    item: &str,
    parsed: &ItemPath,
) -> (String, usize, usize, usize, usize, usize, usize) {
    let mut hits: Vec<(String, usize, usize, usize, usize, usize, usize)> = Vec::new();
    for (file, text) in files {
        for (line, from, upto, inner_from, inner_upto, item_from) in
            item_matches_in(file, text, parsed)
        {
            hits.push((
                (*file).to_string(),
                line,
                from,
                upto,
                inner_from,
                inner_upto,
                item_from,
            ));
        }
    }
    if hits.len() != 1 {
        let locations: Vec<String> = hits
            .iter()
            .map(|(file, line, _, _, _, _, _)| format!("{file}:{line}"))
            .collect();
        let error = if hits.is_empty() {
            ItemLookupError::NotFound {
                path: path.to_string(),
                item: item.to_string(),
            }
        } else {
            ItemLookupError::Ambiguous {
                path: path.to_string(),
                item: item.to_string(),
                locations,
            }
        };
        panic!("split_sources: item lookup invalid: {error}");
    }
    hits.into_iter().next().expect("checked above")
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
pub(super) enum ItemPath {
    Free { kind: Option<String>, name: String },
    Impl { ty: String },
    Method { ty: String, method: String },
}

/// Typed item-lookup failure: the item is absent or not unique. The
/// `Display` form keeps the legacy `matched N times` wording after
/// the kind token so existing pins keep matching.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ItemLookupError {
    NotFound {
        path: String,
        item: String,
    },
    Ambiguous {
        path: String,
        item: String,
        locations: Vec<String>,
    },
}

impl ItemLookupError {
    /// Stable kind token shared with the Python mirror.
    pub(super) fn code(&self) -> &'static str {
        match self {
            ItemLookupError::NotFound { .. } => "not_found",
            ItemLookupError::Ambiguous { .. } => "ambiguous",
        }
    }

    /// Human detail after the kind token.
    pub(super) fn detail(&self) -> String {
        match self {
            ItemLookupError::NotFound { path, item } => {
                format!("item_body({path:?}, {item:?}) matched 0 times (none), want exactly once")
            }
            ItemLookupError::Ambiguous {
                path,
                item,
                locations,
            } => format!(
                "item_body({path:?}, {item:?}) matched {} times ({}), want exactly once",
                locations.len(),
                locations.join(", ")
            ),
        }
    }
}

impl std::fmt::Display for ItemLookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.detail())
    }
}

const ITEM_KINDS: &[&str] = &[
    "fn", "struct", "enum", "mod", "const", "static", "type", "trait", "union",
];

/// Parse an item path, failing closed on empty input, bad identifiers,
/// unknown kind qualifiers and multi-`::` shapes.
pub(super) fn parse_item_path(item: &str) -> ItemPath {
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

/// Inner byte range of one free item: block statements, fields,
/// variants, members, contents, or the initializer/type expression.
/// Delimiter-less shapes (unit structs, file-backed modules,
/// bodiless declarations) have an empty inner range at the span end.
fn free_inner_range(rel: &str, text: &str, starts: &[usize], item: &syn::Item) -> (usize, usize) {
    match item {
        syn::Item::Fn(item) => brace_inner(rel, text, starts, item.block.brace_token.span.join()),
        syn::Item::Struct(item) => match &item.fields {
            syn::Fields::Named(fields) => {
                brace_inner(rel, text, starts, fields.brace_token.span.join())
            }
            syn::Fields::Unnamed(fields) => {
                brace_inner(rel, text, starts, fields.paren_token.span.join())
            }
            syn::Fields::Unit => empty_at_end(rel, text, starts, item.span()),
        },
        syn::Item::Enum(item) => brace_inner(rel, text, starts, item.brace_token.span.join()),
        syn::Item::Union(item) => {
            brace_inner(rel, text, starts, item.fields.brace_token.span.join())
        }
        syn::Item::Trait(item) => brace_inner(rel, text, starts, item.brace_token.span.join()),
        syn::Item::Impl(item) => brace_inner(rel, text, starts, item.brace_token.span.join()),
        syn::Item::Mod(item) => match &item.content {
            Some((braces, _)) => brace_inner(rel, text, starts, braces.span.join()),
            None => empty_at_end(rel, text, starts, item.span()),
        },
        syn::Item::Const(item) => span_bytes(rel, text, starts, item.expr.span()),
        syn::Item::Static(item) => span_bytes(rel, text, starts, item.expr.span()),
        syn::Item::Type(item) => span_bytes(rel, text, starts, item.ty.span()),
        _ => empty_at_end(rel, text, starts, item.span()),
    }
}

/// Content between a delimiter pair's bytes: `{`/`}` and `(`/`)` are
/// ASCII, so the inner range is the joined span shrunk by one byte at
/// each end.
fn brace_inner(rel: &str, text: &str, starts: &[usize], span: proc_macro2::Span) -> (usize, usize) {
    let (from, upto) = span_bytes(rel, text, starts, span);
    (from + 1, upto.saturating_sub(1).max(from + 1))
}

/// Empty inner range at an item span's end (shapes with no inner text).
fn empty_at_end(
    rel: &str,
    text: &str,
    starts: &[usize],
    span: proc_macro2::Span,
) -> (usize, usize) {
    let (_, upto) = span_bytes(rel, text, starts, span);
    (upto, upto)
}

/// Inner byte range of one impl method: its block statements.
fn method_inner_range(
    rel: &str,
    text: &str,
    starts: &[usize],
    func: &syn::ImplItemFn,
) -> (usize, usize) {
    brace_inner(rel, text, starts, func.block.brace_token.span.join())
}

/// Collect `(start_line, from_byte, upto_byte, inner_from,
/// inner_upto, item_from)` for every match of `path` in `rel`'s AST.
/// `text`/`starts` must belong to the same file.
fn matches_in_file(
    rel: &str,
    ast: &syn::File,
    text: &str,
    starts: &[usize],
    path: &ItemPath,
) -> Vec<(usize, usize, usize, usize, usize, usize)> {
    let mut out = Vec::new();
    match path {
        ItemPath::Free { kind, name } => {
            for item in &ast.items {
                if let Some((attr_spans, span)) = free_item_spans(item, kind.as_deref(), name) {
                    let (mut from, mut upto) = span_bytes(rel, text, starts, span);
                    for attr_span in &attr_spans {
                        let (attr_from, attr_upto) = span_bytes(rel, text, starts, *attr_span);
                        from = from.min(attr_from);
                        upto = upto.max(attr_upto);
                    }
                    let line = span.start().line;
                    let (inner_from, inner_upto) = free_inner_range(rel, text, starts, item);
                    let item_from =
                        item_content_start(rel, text, starts, &attr_spans, span, inner_from);
                    out.push((line, from, upto, inner_from, inner_upto, item_from));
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
                let (inner_from, inner_upto) =
                    brace_inner(rel, text, starts, block.brace_token.span.join());
                let attr_spans: Vec<proc_macro2::Span> =
                    block.attrs.iter().map(|attr| attr.span()).collect();
                let item_from =
                    item_content_start(rel, text, starts, &attr_spans, block.span(), inner_from);
                out.push((
                    block.span().start().line,
                    from,
                    upto,
                    inner_from,
                    inner_upto,
                    item_from,
                ));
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
                    let (inner_from, inner_upto) = method_inner_range(rel, text, starts, func);
                    let attr_spans: Vec<proc_macro2::Span> =
                        func.attrs.iter().map(|attr| attr.span()).collect();
                    let item_from =
                        item_content_start(rel, text, starts, &attr_spans, func.span(), inner_from);
                    out.push((
                        func.span().start().line,
                        from,
                        upto,
                        inner_from,
                        inner_upto,
                        item_from,
                    ));
                }
            }
        }
    }
    out
}

/// Match key for locating a parsed path in an enumeration: bare
/// name, kind token (empty when the path leaves the kind open), and
/// optional type. Shared by the cached and explicit-root index.
pub(super) fn match_key(parsed: &ItemPath) -> (String, String, Option<String>) {
    match parsed {
        ItemPath::Free { kind, name } => (name.clone(), kind.clone().unwrap_or_default(), None),
        ItemPath::Impl { ty } => (ty.clone(), "impl".to_string(), Some(ty.clone())),
        ItemPath::Method { ty, method } => (method.clone(), "fn".to_string(), Some(ty.clone())),
    }
}

/// One enumerated item before it is attributed to a file: bare
/// name, kind token, optional type (impl blocks and methods), the
/// span's start line, and the full/inner byte ranges.
pub(super) struct RawItem {
    pub(super) name: String,
    pub(super) kind: &'static str,
    pub(super) ty: Option<String>,
    pub(super) line: usize,
    pub(super) inner_from: usize,
    pub(super) inner_upto: usize,
}

/// True when `ident` can be addressed by an item path: plain Rust
/// identifiers only (raw identifiers never match, fail closed).
fn is_addressable(ident: &syn::Ident) -> bool {
    let text = ident.to_string();
    is_rust_ident(&text)
}

/// Every matchable top-level item of one production-stripped text,
/// in file order. Stripping can leave trailing dangling doc comments
/// or attributes (attached to the cut test module), which never parse:
/// trailing lines are dropped until the remainder parses. Only
/// non-code can dangle (stripping removes whole declarations after
/// complete items), so the bound below fails closed on a genuinely
/// truncated text instead of silently dropping code. Trimming only
/// cuts the tail, so offsets and lines address the shared prefix and
/// stay valid for the original text.
pub(super) fn production_items_in_text(rel: &str, text: &str) -> Vec<RawItem> {
    let mut trimmed = text;
    for _ in 0..200 {
        if let Ok(ast) = syn::parse_file(trimmed) {
            let starts = line_starts(trimmed);
            return items_in_ast(rel, &ast, trimmed, &starts);
        }
        let Some(cut) = trimmed.trim_end().rfind('\n') else {
            break;
        };
        trimmed = &trimmed[..cut + 1];
    }
    panic!("split_sources: cannot parse production text of {rel}");
}

/// Every matchable top-level item of one file's text, in file order:
/// free items (impl blocks included), then each impl block's methods
/// directly after their block. File-backed `mod x;` declarations are
/// structural (no matchable content) and skipped; inline modules are
/// enumerated (their span covers their contents). Uses, `extern
/// crate`, macros, foreign items, associated consts/types, raw
/// identifiers and unresolvable self types never enumerate (fail
/// closed, exactly the shapes `one_item_span` never matches).
pub(super) fn items_in_file(rel: &str, text: &str) -> Vec<RawItem> {
    let ast = syn::parse_file(text)
        .unwrap_or_else(|error| panic!("split_sources: cannot parse {rel}: {error}"));
    let starts = line_starts(text);
    items_in_ast(rel, &ast, text, &starts)
}

/// Enumerate the matchable items of one parsed file. Shared by full
/// and production-stripped enumeration.
fn items_in_ast(rel: &str, ast: &syn::File, text: &str, starts: &[usize]) -> Vec<RawItem> {
    let mut out = Vec::new();
    for item in &ast.items {
        match item {
            syn::Item::Fn(func) if is_addressable(&func.sig.ident) => {
                let (inner_from, inner_upto) = free_inner_range(rel, text, &starts, item);
                out.push(RawItem {
                    name: func.sig.ident.to_string(),
                    kind: "fn",
                    ty: None,
                    line: item.span().start().line,
                    inner_from,
                    inner_upto,
                });
            }
            syn::Item::Struct(st) if is_addressable(&st.ident) => {
                let (inner_from, inner_upto) = free_inner_range(rel, text, &starts, item);
                out.push(RawItem {
                    name: st.ident.to_string(),
                    kind: "struct",
                    ty: None,
                    line: item.span().start().line,
                    inner_from,
                    inner_upto,
                });
            }
            syn::Item::Enum(en) if is_addressable(&en.ident) => {
                let (inner_from, inner_upto) = free_inner_range(rel, text, &starts, item);
                out.push(RawItem {
                    name: en.ident.to_string(),
                    kind: "enum",
                    ty: None,
                    line: item.span().start().line,
                    inner_from,
                    inner_upto,
                });
            }
            syn::Item::Union(un) if is_addressable(&un.ident) => {
                let (inner_from, inner_upto) = free_inner_range(rel, text, &starts, item);
                out.push(RawItem {
                    name: un.ident.to_string(),
                    kind: "union",
                    ty: None,
                    line: item.span().start().line,
                    inner_from,
                    inner_upto,
                });
            }
            syn::Item::Trait(tr) if is_addressable(&tr.ident) => {
                let (inner_from, inner_upto) = free_inner_range(rel, text, &starts, item);
                out.push(RawItem {
                    name: tr.ident.to_string(),
                    kind: "trait",
                    ty: None,
                    line: item.span().start().line,
                    inner_from,
                    inner_upto,
                });
            }
            syn::Item::Const(co) if is_addressable(&co.ident) => {
                let (inner_from, inner_upto) = free_inner_range(rel, text, &starts, item);
                out.push(RawItem {
                    name: co.ident.to_string(),
                    kind: "const",
                    ty: None,
                    line: item.span().start().line,
                    inner_from,
                    inner_upto,
                });
            }
            syn::Item::Static(sta) if is_addressable(&sta.ident) => {
                let (inner_from, inner_upto) = free_inner_range(rel, text, &starts, item);
                out.push(RawItem {
                    name: sta.ident.to_string(),
                    kind: "static",
                    ty: None,
                    line: item.span().start().line,
                    inner_from,
                    inner_upto,
                });
            }
            syn::Item::Type(ty) if is_addressable(&ty.ident) => {
                let (inner_from, inner_upto) = free_inner_range(rel, text, &starts, item);
                out.push(RawItem {
                    name: ty.ident.to_string(),
                    kind: "type",
                    ty: None,
                    line: item.span().start().line,
                    inner_from,
                    inner_upto,
                });
            }
            syn::Item::Mod(mo) if is_addressable(&mo.ident) => {
                if mo.content.is_none() {
                    continue;
                }
                let (inner_from, inner_upto) = free_inner_range(rel, text, &starts, item);
                out.push(RawItem {
                    name: mo.ident.to_string(),
                    kind: "mod",
                    ty: None,
                    line: item.span().start().line,
                    inner_from,
                    inner_upto,
                });
            }
            syn::Item::Impl(block) => {
                let Some(ty) = self_ty_base(&block.self_ty) else {
                    continue;
                };
                if !is_rust_ident(&ty) {
                    continue;
                }
                let (inner_from, inner_upto) =
                    brace_inner(rel, text, &starts, block.brace_token.span.join());
                out.push(RawItem {
                    name: ty.clone(),
                    kind: "impl",
                    ty: Some(ty.clone()),
                    line: block.span().start().line,
                    inner_from,
                    inner_upto,
                });
                for member in &block.items {
                    let syn::ImplItem::Fn(func) = member else {
                        continue;
                    };
                    if !is_addressable(&func.sig.ident) {
                        continue;
                    }
                    let (inner_from, inner_upto) = method_inner_range(rel, text, &starts, func);
                    out.push(RawItem {
                        name: func.sig.ident.to_string(),
                        kind: "fn",
                        ty: Some(ty.clone()),
                        line: func.span().start().line,
                        inner_from,
                        inner_upto,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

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
    fn item_inner_returns_block_statements_only() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "/// Doc for target.\nfn target(x: u8) -> u8 {\n    x\n}\n",
        );
        assert_eq!(
            item_inner_at(dir.path(), "src/foo.rs", "target"),
            "\n    x\n"
        );
    }

    #[test]
    fn item_inner_struct_gives_fields() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "struct Target {\n    kept: u8,\n}\n");
        assert_eq!(
            item_inner_at(dir.path(), "src/foo.rs", "struct Target"),
            "\n    kept: u8,\n"
        );
    }

    #[test]
    fn item_inner_const_gives_initializer() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "const LIMIT: u8 = 7;\n");
        assert_eq!(item_inner_at(dir.path(), "src/foo.rs", "const LIMIT"), "7");
    }

    #[test]
    fn item_inner_impl_gives_members() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "struct Foo;\n\nimpl Foo {\n    fn kept(&self) {}\n}\n",
        );
        let inner = item_inner_at(dir.path(), "src/foo.rs", "impl Foo");
        assert!(inner.contains("fn kept(&self) {}"), "{inner:?}");
        assert!(!inner.contains("struct Foo;"), "{inner:?}");
    }

    #[test]
    fn item_inner_in_child_is_found() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "mod part;\n");
        write(
            &dir,
            "src/foo/part.rs",
            &child("src/foo.rs", "fn moved() {\n    7\n}\n"),
        );
        assert_eq!(
            item_inner_at(dir.path(), "src/foo.rs", "moved"),
            "\n    7\n"
        );
    }

    #[test]
    #[test]
    fn item_sig_returns_the_declaration_without_attrs_or_body() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "/// Doc for target.\nfn target(x: u8) -> u8 {\n    x\n}\n",
        );
        assert_eq!(
            item_sig_at(dir.path(), "src/foo.rs", "target"),
            "fn target(x: u8) -> u8 "
        );
    }

    #[test]
    #[should_panic(expected = "item lookup invalid: not_found:")]
    fn item_inner_zero_matches_is_typed_not_found() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn kept() {}\n");
        let _ = item_inner_at(dir.path(), "src/foo.rs", "missing_item_xyz");
    }

    #[test]
    #[should_panic(expected = "item lookup invalid: ambiguous:")]
    fn item_inner_two_matches_is_typed_ambiguous() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "mod a;\nmod b;\n");
        write(&dir, "src/foo/a.rs", &child("src/foo.rs", "fn dup() {}\n"));
        write(&dir, "src/foo/b.rs", &child("src/foo.rs", "fn dup() {}\n"));
        let _ = item_inner_at(dir.path(), "src/foo.rs", "dup");
    }

    #[test]
    #[should_panic(expected = "item lookup invalid: not_found:")]
    fn item_body_zero_matches_is_typed() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn kept() {}\n");
        let _ = item_body_at(dir.path(), "src/foo.rs", "missing_item_xyz");
    }

    #[test]
    #[should_panic(expected = "item lookup invalid: ambiguous:")]
    fn item_body_two_matches_is_typed() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "mod a;\nmod b;\n");
        write(&dir, "src/foo/a.rs", &child("src/foo.rs", "fn dup() {}\n"));
        write(&dir, "src/foo/b.rs", &child("src/foo.rs", "fn dup() {}\n"));
        let _ = item_body_at(dir.path(), "src/foo.rs", "dup");
    }

    #[test]
    fn item_index_follows_declaration_order() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "mod b_part;\nmod a_part;\nfn root() {}\n",
        );
        write(
            &dir,
            "src/foo/b_part.rs",
            &child("src/foo.rs", "fn bee() {}\n"),
        );
        write(
            &dir,
            "src/foo/a_part.rs",
            &child("src/foo.rs", "fn aye() {}\n"),
        );
        assert_eq!(item_index_at(dir.path(), "src/foo.rs", "root"), 0);
        assert_eq!(item_index_at(dir.path(), "src/foo.rs", "bee"), 1);
        assert_eq!(item_index_at(dir.path(), "src/foo.rs", "aye"), 2);
    }

    #[test]
    #[should_panic(expected = "item lookup invalid: ambiguous:")]
    fn item_index_ambiguous_is_typed() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "mod a;\nmod b;\n");
        write(&dir, "src/foo/a.rs", &child("src/foo.rs", "fn dup() {}\n"));
        write(&dir, "src/foo/b.rs", &child("src/foo.rs", "fn dup() {}\n"));
        let _ = item_index_at(dir.path(), "src/foo.rs", "dup");
    }

    #[test]
    fn items_in_lists_every_item_in_declaration_order() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "mod b_part;\nmod a_part;\nfn root() {}\n",
        );
        write(
            &dir,
            "src/foo/b_part.rs",
            &child("src/foo.rs", "fn bee() {\n    1\n}\n"),
        );
        write(
            &dir,
            "src/foo/a_part.rs",
            &child("src/foo.rs", "fn aye() {}\n"),
        );
        let items = items_in_at(dir.path(), "src/foo.rs");
        let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(names, vec!["root", "bee", "aye"]);
        assert_eq!(items[0].kind, "fn");
        assert_eq!(items[0].file, "src/foo.rs");
        assert_eq!(items[0].line, 3);
        assert_eq!(items[1].file, "src/foo/b_part.rs");
        assert_eq!(items[1].body, "\n    1\n");
    }

    #[test]
    fn items_in_method_carries_its_type() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "struct Foo;\n\nimpl Foo {\n    fn kept(&self) {}\n}\n",
        );
        let items = items_in_at(dir.path(), "src/foo.rs");
        let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(names, vec!["Foo", "Foo", "kept"]);
        assert_eq!(items[2].kind, "fn");
        assert_eq!(items[2].ty.as_deref(), Some("Foo"));
        assert_eq!(items[0].ty, None);
    }

    #[test]
    fn production_items_in_excludes_test_subtree() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "mod part;\nfn root() {}\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\n",
        );
        write(
            &dir,
            "src/foo/part.rs",
            &child("src/foo.rs", "fn kept() {}\n"),
        );
        write(
            &dir,
            "src/foo/tests.rs",
            &child("src/foo.rs", "mod helper;\n#[test]\nfn gated() {}\n"),
        );
        write(
            &dir,
            "src/foo/tests/helper.rs",
            &child("src/foo/tests.rs", "fn deep() {}\n"),
        );
        let items = production_items_in_at(dir.path(), "src/foo.rs");
        let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(names, vec!["root", "kept"]);
    }

    #[test]
    fn production_items_in_tolerates_dangling_trailing_docs() {
        // Stripping leaves the test module's own doc comments
        // dangling at the cut; they are not code and must not break
        // enumeration (killed by the real engine.rs production view).
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "fn root() {}\n\n/// Docs for the cut module.\n/// More docs.\n#[cfg(test)]\nmod tests {\n}\n",
        );
        let items = production_items_in_at(dir.path(), "src/foo.rs");
        let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(names, vec!["root"]);
    }

    #[test]
    fn production_items_in_keeps_inline_test_items() {
        // Inline `#[test]` fns live in production text (only file-backed
        // test modules are stripped), so per-item iteration sees them
        // exactly like the text search it replaces.
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "fn root() {}\n\n#[test]\nfn inline_probe() {}\n",
        );
        let items = production_items_in_at(dir.path(), "src/foo.rs");
        let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(names, vec!["root", "inline_probe"]);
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
