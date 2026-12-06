//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/test_support/split_sources.rs
//! Item spans for the split-aware reader.

use syn::spanned::Spanned as _;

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
pub(super) fn one_item_span(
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
pub(super) enum ItemPath {
    Free { kind: Option<String>, name: String },
    Impl { ty: String },
    Method { ty: String, method: String },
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
