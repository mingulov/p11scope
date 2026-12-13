//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Item and comment collection: one file's text becomes comparable records.
//!
//! [`collect_file`] parses a file with `syn` and produces every item with
//! its [`NormItem`] key material (kind, name, envelope chain, canonical
//! tokens), every non-doc comment ([`collect_comments`]), and every module
//! declaration ([`ModDecl`]). Anything the collector does not model refuses
//! with [`MoveError::Unsupported`]: a `Verbatim` node, a future `syn`
//! variant, or an inline module carrying inner attributes. There is no
//! skip path.

use proc_macro2::{Spacing, TokenTree};
use quote::ToTokens;
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::{MoveError, canon_item, canon_tokens};

/// A container kind in an [`EnvelopeFrame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Container {
    /// An inline `mod name { … }`.
    Mod,
    /// An `impl` block.
    Impl,
    /// An `extern "abi" { … }` block.
    Extern,
    /// A `trait` block.
    Trait,
}

impl Container {
    /// Display word used in chain renderings.
    pub fn word(self) -> &'static str {
        match self {
            Container::Mod => "mod",
            Container::Impl => "impl",
            Container::Extern => "extern",
            Container::Trait => "trait",
        }
    }
}

/// One enclosing container of an item, outer frames first in the chain.
///
/// The `canon` is the container header as canonical tokens: for `mod` the
/// attributes, visibility and name; for `impl` the attributes, `unsafe`,
/// generics, trait path, self type and `where` clause; likewise the full
/// `extern` and `trait` headers. Bodies are never part of a frame. The
/// `vis` is the container's own visibility where it has one (`mod` and
/// `trait` headers; always private for `impl` and `extern`): the facade
/// check reads trait-header visibilities from frames, since non-empty
/// traits have no item of their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeFrame {
    /// Which container this frame is.
    pub container: Container,
    /// Short name: the module, trait or self-type name; the ABI for extern.
    pub name: String,
    /// Canonical header tokens.
    pub canon: String,
    /// The container's own visibility (`mod`/`trait` only).
    pub vis: VisDetail,
}

/// Item kinds. Every `syn::Item`, `syn::ImplItem`, `syn::TraitItem` and
/// `syn::ForeignItem` variant maps to exactly one kind; members of `impl`,
/// `trait` and `extern` blocks are items in their own right.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemKind {
    /// A free function.
    Fn,
    /// A struct declaration.
    Struct,
    /// An enum declaration.
    Enum,
    /// A union declaration.
    Union,
    /// A const item.
    Const,
    /// A static item.
    Static,
    /// A type alias.
    Type,
    /// A trait header (only when the trait has no members; members of a
    /// non-empty trait are items and the header is their chain frame).
    Trait,
    /// A trait function declaration.
    TraitFn,
    /// A trait const declaration.
    TraitConst,
    /// A trait type declaration.
    TraitType,
    /// A macro call inside a trait body.
    TraitMacro,
    /// An impl header (only when the block is empty).
    Impl,
    /// A method.
    Method,
    /// An associated const.
    AssocConst,
    /// An associated type.
    AssocType,
    /// A macro call inside an impl block.
    AssocMacro,
    /// An extern-block header (only when the block is empty).
    Extern,
    /// A foreign function.
    ExternFn,
    /// A foreign static.
    ExternStatic,
    /// A foreign type.
    ExternType,
    /// A macro call inside an extern block.
    ExternMacro,
    /// A macro definition (`macro_rules!` or `macro`) or a macro call.
    Macro,
    /// An `extern crate` item.
    ExternCrate,
    /// A `use` item.
    Use,
    /// A module envelope (inline or declared, body removed).
    Mod,
    /// A trait alias.
    TraitAlias,
    /// A file's inner attributes (`#![…]`) as one entry.
    Inner,
}

impl ItemKind {
    /// The stable display word used in sites and reports.
    pub fn word(self) -> &'static str {
        match self {
            ItemKind::Fn => "fn",
            ItemKind::Struct => "struct",
            ItemKind::Enum => "enum",
            ItemKind::Union => "union",
            ItemKind::Const => "const",
            ItemKind::Static => "static",
            ItemKind::Type => "type",
            ItemKind::Trait => "trait",
            ItemKind::TraitFn => "trait-fn",
            ItemKind::TraitConst => "trait-const",
            ItemKind::TraitType => "trait-type",
            ItemKind::TraitMacro => "trait-macro",
            ItemKind::Impl => "impl",
            ItemKind::Method => "method",
            ItemKind::AssocConst => "assoc-const",
            ItemKind::AssocType => "assoc-type",
            ItemKind::AssocMacro => "assoc-macro",
            ItemKind::Extern => "extern",
            ItemKind::ExternFn => "extern-fn",
            ItemKind::ExternStatic => "extern-static",
            ItemKind::ExternType => "extern-type",
            ItemKind::ExternMacro => "extern-macro",
            ItemKind::Macro => "macro",
            ItemKind::ExternCrate => "extern-crate",
            ItemKind::Use => "use",
            ItemKind::Mod => "mod",
            ItemKind::TraitAlias => "trait-alias",
            ItemKind::Inner => "inner",
        }
    }
}

/// A visibility, classified for the R7 transition check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisDetail {
    /// Private (`pub(self)` folds here).
    Private,
    /// Exactly `pub(super)`.
    Super,
    /// Exactly `pub(crate)`.
    Crate,
    /// `pub(in path)`, with the canonical path text.
    InPath(String),
    /// `pub`.
    Pub,
}

/// True for `pub(kind)` with a single-segment `kind` and no `in`.
fn is_pub_kind(restricted: &syn::VisRestricted, kind: &str) -> bool {
    restricted.in_token.is_none()
        && restricted.path.leading_colon.is_none()
        && restricted.path.segments.len() == 1
        && restricted.path.segments[0].ident == kind
}

/// Classify a visibility.
pub fn vis_detail(vis: &syn::Visibility) -> VisDetail {
    match vis {
        syn::Visibility::Inherited => VisDetail::Private,
        syn::Visibility::Public(_) => VisDetail::Pub,
        syn::Visibility::Restricted(restricted) => {
            if is_pub_kind(restricted, "self") {
                VisDetail::Private
            } else if is_pub_kind(restricted, "super") {
                VisDetail::Super
            } else if is_pub_kind(restricted, "crate") {
                VisDetail::Crate
            } else if restricted.in_token.is_some() {
                VisDetail::InPath(restricted.path.to_token_stream().to_string())
            } else {
                // `pub(kind)` for any other single-segment kind cannot name
                // a real scope; treat it as public so the transition check
                // refuses any widening into it.
                VisDetail::Pub
            }
        }
    }
}

/// Why an item is pinned to its file (the R12 rules movecheck can see).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinReason {
    /// The item calls `module_path!()`.
    ModulePath,
    /// The item calls `file!()`: the source path changes on a move
    /// (`line!`/`column!` are R13-exempt; `file!` is not).
    FileMacro,
    /// The item uses `include!` or a non-root-relative `include_str!` /
    /// `include_bytes!`, with the resolved path (or `(non-literal)`).
    Include(String),
    /// The item carries a fenced doctest.
    Doctest,
}

impl PinReason {
    /// Detail for violation reports, with the resolved include path.
    pub fn detail(&self) -> String {
        match self {
            PinReason::ModulePath => "module_path!".to_owned(),
            PinReason::FileMacro => "file!".to_owned(),
            PinReason::Include(path) => format!("include! {path}"),
            PinReason::Doctest => "doctest".to_owned(),
        }
    }
}

/// One collected item: the key material plus planning fields.
#[derive(Debug, Clone)]
pub struct NormItem {
    /// Item kind.
    pub kind: ItemKind,
    /// Item name (`Owner::member` for members).
    pub name: String,
    /// Full canonical token sequence, visibility included.
    pub norm: String,
    /// Canonical tokens with the item visibility and every struct, enum
    /// and union field visibility stripped.
    pub bare: String,
    /// Classified item visibility.
    pub vis: VisDetail,
    /// Field visibilities in token order (structs, enums, unions).
    pub field_vis: Vec<VisDetail>,
    /// Enclosing containers, outer first.
    pub chain: Vec<EnvelopeFrame>,
    /// Display path for sites.
    pub file: String,
    /// 1-based first line.
    pub line: usize,
    /// 1-based last line.
    pub end_line: usize,
    /// Raw `#[cfg…]` / `#[cfg_attr…]` attribute texts.
    pub attrs_cfg: Vec<String>,
    /// Raw visibility text as written (empty when private).
    pub vis_text: String,
    /// For `macro` items: true for a definition, false for a call.
    pub is_macro_def: bool,
    /// True when the item carries `#[test]`.
    pub is_test: bool,
    /// The pin reason, when the item must not change files.
    pub pin: Option<PinReason>,
    /// First segments of `super::name` paths in the item (plus
    /// `super::name`-shaped string literals), deduped in token order: the
    /// proof behind a root helper import.
    pub super_uses: Vec<String>,
    /// True when the item's tokens hold a parent-denoting `super`: a
    /// `super::` path segment at any depth, or a bare `super` outside the
    /// exact `pub(super)` visibility shape. Recipe moves of such items
    /// refuse: the name rebases to a different scope.
    pub has_super_path: bool,
    /// True when a string literal in the item's tokens may encode a
    /// module path (`super::`, `crate::` or `self::` in its spelling or
    /// value). Macros can interpret such strings as paths, so recipe
    /// moves of such items refuse like direct paths.
    pub has_encoded_path: bool,
    /// Readable one-line form, filled for `use` items only.
    pub extra: String,
    /// Single-segment path idents in the item's impl header (empty
    /// for non-impl positions): names that must resolve in scope
    /// wherever the header lands.
    pub header_names: Vec<String>,
    /// True when an enum item has a visibility qualifier on a
    /// variant field (syn accepts it; rustc rejects it, so the proof
    /// refuses to reason about its visibility transitions).
    pub has_variant_vis: bool,
}

impl NormItem {
    /// The `kind name @ file:line` site with the envelope chain appended
    /// when non-empty (`use` items have no name).
    pub fn describe(&self) -> String {
        let mut text = if self.name.is_empty() {
            format!("{} @ {}:{}", self.kind.word(), self.file, self.line)
        } else {
            format!(
                "{} {} @ {}:{}",
                self.kind.word(),
                self.name,
                self.file,
                self.line
            )
        };
        if !self.chain.is_empty() {
            text.push_str(&format!(" [in {}]", show_chain(&self.chain)));
        }
        text
    }
}

/// Render an envelope chain for sites: `mod a > impl S`.
pub fn show_chain(chain: &[EnvelopeFrame]) -> String {
    if chain.is_empty() {
        return "(root)".to_owned();
    }
    chain
        .iter()
        .map(|frame| format!("{} {}", frame.container.word(), frame.name))
        .collect::<Vec<_>>()
        .join(" > ")
}

/// Key material of the chain for matching: container words and header
/// canons, outer first.
pub fn chain_key(chain: &[EnvelopeFrame]) -> String {
    chain
        .iter()
        .map(|frame| format!("{}:{}", frame.container.word(), frame.canon))
        .collect::<Vec<_>>()
        .join("\x1e")
}

/// One non-doc comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    /// Comment text: the slice from the opener, with leading whitespace of
    /// continuation lines stripped (moves re-indent).
    pub text: String,
    /// 1-based start line.
    pub line: usize,
}

/// Collect every non-doc comment of `text` in order.
///
/// String, character and raw-string spans come from the real tokenizer
/// (`TokenStream::from_str`, the same lexer `syn::parse_file` uses), so a
/// `//` inside a literal is never a comment and a comment after a literal
/// is never missed. Outside literal spans the scan only recognizes `//`
/// (to the newline) and nestable `/* … */`; both are unambiguous there.
/// Doc comments (`///`, `//!`, `/**…*/`, `/*!…*/`) are excluded: they are
/// attributes and part of the item tokens. `////` and `/***…*/` are plain
/// comments, as in rustc.
///
/// A final re-tokenize check blanks the extracted ranges and requires the
/// identical canonical token stream, so a scan bug refuses instead of
/// eating code silently.
pub fn collect_comments(text: &str, rel: &str) -> Result<Vec<Comment>, MoveError> {
    let stream: proc_macro2::TokenStream = text.parse().map_err(|error| MoveError::Parse {
        file: rel.to_owned(),
        message: format!("cannot lex for comments: {error}"),
    })?;
    let line_starts = line_starts_of(text);
    let literals = literal_ranges(&stream, &line_starts);
    let (comments, ranges) = scan_comments(text, &literals);
    verify_comment_ranges(text, &stream, &ranges, rel)?;
    Ok(comments)
}

/// Byte offset of every line start (line 1 starts at offset 0).
fn line_starts_of(text: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (index, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(index + 1);
        }
    }
    starts
}

/// Byte ranges of every literal token (strings, chars, raw strings,
/// numbers), sorted. Columns from `span-locations` are byte offsets, so
/// adding them to the line starts gives byte ranges.
fn literal_ranges(stream: &proc_macro2::TokenStream, line_starts: &[usize]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    literal_ranges_into(stream, line_starts, &mut ranges);
    ranges.sort();
    ranges
}

/// Record literal spans recursively; `to > from` always holds for parsed
/// spans, and the guard keeps a degenerate span from rewinding the scan.
fn literal_ranges_into(
    stream: &proc_macro2::TokenStream,
    line_starts: &[usize],
    out: &mut Vec<(usize, usize)>,
) {
    for tree in stream.clone() {
        match tree {
            TokenTree::Literal(literal) => {
                let span = literal.span();
                let (start, end) = (span.start(), span.end());
                let from = line_starts
                    .get(start.line.saturating_sub(1))
                    .copied()
                    .unwrap_or(0)
                    + start.column;
                let to = line_starts
                    .get(end.line.saturating_sub(1))
                    .copied()
                    .unwrap_or(0)
                    + end.column;
                if to > from {
                    out.push((from, to));
                }
            }
            TokenTree::Group(group) => literal_ranges_into(&group.stream(), line_starts, out),
            _ => {}
        }
    }
}

/// Scan `text` outside `literals`, returning the plain comments and their
/// byte ranges. The range pointer only advances, so overlapping ranges
/// (which parsed spans never produce) still terminate.
fn scan_comments(text: &str, literals: &[(usize, usize)]) -> (Vec<Comment>, Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let mut comments = Vec::new();
    let mut ranges = Vec::new();
    let mut index = 0;
    let mut range_at = 0;
    let mut line = 1;
    while index < bytes.len() {
        while range_at < literals.len() && literals[range_at].1 <= index {
            range_at += 1;
        }
        if range_at < literals.len()
            && literals[range_at].0 <= index
            && index < literals[range_at].1
        {
            let end = literals[range_at].1;
            line += bytes[index..end]
                .iter()
                .filter(|byte| **byte == b'\n')
                .count();
            index = end;
            continue;
        }
        let rest = &bytes[index..];
        if rest.starts_with(b"//") {
            let end = rest
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(bytes.len(), |offset| index + offset);
            let slice = &text[index..end];
            if !is_line_doc(slice) {
                comments.push(Comment {
                    text: slice.strip_suffix('\r').unwrap_or(slice).to_owned(),
                    line,
                });
                ranges.push((index, end));
            }
            index = end;
        } else if rest.starts_with(b"/*") {
            let (end, slice) = scan_block(text, index);
            if !is_block_doc(slice) {
                comments.push(Comment {
                    text: normalize_block(slice),
                    line,
                });
                ranges.push((index, end));
            }
            line += slice.bytes().filter(|byte| *byte == b'\n').count();
            index = end;
        } else {
            if bytes[index] == b'\n' {
                line += 1;
            }
            index += 1;
        }
    }
    (comments, ranges)
}

/// Blanks `ranges` (keeping newlines) and requires the identical canonical
/// token stream: the scan ate no code. Comment ranges are always character
/// boundaries, so blanking cannot break UTF-8; `from_utf8_lossy` still
/// funnels any breakage into the same refusal.
fn verify_comment_ranges(
    text: &str,
    stream: &proc_macro2::TokenStream,
    ranges: &[(usize, usize)],
    rel: &str,
) -> Result<(), MoveError> {
    let unverified = |message: String| MoveError::Unsupported {
        file: rel.to_owned(),
        line: 0,
        kind: format!("comment extraction unverified: {message}"),
    };
    let mut blanked = text.as_bytes().to_vec();
    for (from, to) in ranges {
        for byte in &mut blanked[*from..*to] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    let blanked = String::from_utf8_lossy(&blanked);
    let relexed = blanked
        .parse::<proc_macro2::TokenStream>()
        .map_err(|error| unverified(error.to_string()))?;
    if crate::canon_tokens(&relexed) != crate::canon_tokens(stream) {
        return Err(unverified("token drift".to_owned()));
    }
    Ok(())
}

/// True for `///` / `//!` openers that the tokenizer reads as doc
/// comments: every `//!` opener desugars, while `////` stays plain.
fn is_line_doc(slice: &str) -> bool {
    let bytes = slice.as_bytes();
    if bytes.starts_with(b"///") {
        bytes.get(3) != Some(&b'/')
    } else {
        bytes.starts_with(b"//!")
    }
}

/// True for `/**` / `/*!` openers that the tokenizer reads as doc
/// comments: every `/*!` opener desugars, while `/**` followed by `*` or
/// `/` stays plain.
fn is_block_doc(slice: &str) -> bool {
    let bytes = slice.as_bytes();
    if bytes.starts_with(b"/**") {
        !matches!(bytes.get(3), Some(b'*') | Some(b'/'))
    } else {
        bytes.starts_with(b"/*!")
    }
}

/// Scan a block comment starting at `start` (which holds `/*`), with
/// nesting. Returns the end offset and the comment slice. An unterminated
/// comment runs to the end of the text (the `syn` parse then fails, which
/// is the honest verdict for such input).
fn scan_block(text: &str, start: usize) -> (usize, &str) {
    let bytes = text.as_bytes();
    let mut depth = 0;
    let mut index = start;
    while index < bytes.len() {
        let pair = bytes.get(index + 1).copied();
        if bytes[index] == b'/' && pair == Some(b'*') {
            depth += 1;
            index += 2;
        } else if bytes[index] == b'*' && pair == Some(b'/') {
            depth -= 1;
            index += 2;
            if depth == 0 {
                break;
            }
        } else {
            index += 1;
        }
    }
    (index, &text[start..index])
}

/// Normalize a block comment slice: strip leading spaces and tabs of every
/// continuation line (a move re-indents) and a trailing carriage return.
fn normalize_block(slice: &str) -> String {
    let mut lines = slice.split('\n');
    let mut out = lines.next().unwrap_or("").to_owned();
    for line in lines {
        out.push('\n');
        out.push_str(strip_leading_ws(line));
    }
    out.strip_suffix('\r').unwrap_or(&out).to_owned()
}

/// Strip all leading spaces and tabs.
fn strip_leading_ws(line: &str) -> &str {
    line.trim_start_matches([' ', '\t'])
}

/// One module declaration (`mod name;`, without a body).
#[derive(Debug, Clone)]
pub struct ModDecl {
    /// Declared module name.
    pub name: String,
    /// Enclosing containers, outer first. Only chain-empty declarations
    /// validate as recipe or tests-out declarations of the root; nested
    /// declarations compare through the generic matcher.
    pub chain: Vec<EnvelopeFrame>,
    /// 1-based line of the declaration.
    pub line: usize,
    /// Envelope canon with the trailing `;` stripped, so a declaration
    /// and an inline module with the same attributes, visibility and name
    /// share one envelope.
    pub envelope: String,
    /// Envelope canon with `#[path]` attributes additionally removed: a
    /// tests-out declaration in a `#[path]`-loaded root carries a `#[path]`
    /// the inline module cannot have, and the pair must still prove out.
    pub envelope_bare: String,
    /// True when the declaration is private.
    pub vis_private: bool,
    /// Every `#[path]` value in order, or the reason it cannot name a
    /// file (`non-string`, `empty`).
    pub path_values: Vec<Result<String, &'static str>>,
    /// True when an attribute other than `#[path]` is present.
    pub has_other_attrs: bool,
}

/// Everything collected from one file.
#[derive(Debug, Clone, Default)]
pub struct CollectedFile {
    /// The display path the file was collected under.
    pub rel: String,
    /// Every item, in file order.
    pub items: Vec<NormItem>,
    /// Every non-doc comment, in file order.
    pub comments: Vec<Comment>,
    /// Every module declaration, in file order.
    pub mod_decls: Vec<ModDecl>,
    /// File-level inner attributes as (1-based line, canonical tokens),
    /// in file order: module docs and `#![…]` settings belong to no
    /// item, so they pin separately.
    pub inner_attrs: Vec<(usize, String)>,
}

/// Collect one file's items, comments and declarations.
///
/// `rel` is the display path used in sites; `text` is the file content.
/// New (head-only) files keep their `inner` entry here: the caller drops
/// it after validating the new-file header.
pub fn collect_file(rel: &str, text: &str) -> Result<CollectedFile, MoveError> {
    let file = syn::parse_file(text).map_err(|error| MoveError::Parse {
        file: rel.to_owned(),
        message: error.to_string(),
    })?;
    check_doc_attrs(&file, rel)?;
    let inner_attrs = file
        .attrs
        .iter()
        .map(|attr| (attr.span().start().line, crate::canon_item(attr)))
        .collect();
    let mut collected = CollectedFile {
        rel: rel.to_owned(),
        items: Vec::new(),
        comments: collect_comments(text, rel)?,
        mod_decls: Vec::new(),
        inner_attrs,
    };
    let mut collector = Collector {
        collected: &mut collected,
        file: rel.to_owned(),
        chain: Vec::new(),
        headers: Vec::new(),
    };
    collector.inner_attrs(&file.attrs);
    collector.items(&file.items)?;
    Ok(collected)
}

struct Collector<'a> {
    collected: &'a mut CollectedFile,
    file: String,
    /// Enclosing containers, outer first.
    chain: Vec<EnvelopeFrame>,
    /// Enclosing impl/trait/extern header streams, outer first. A
    /// non-empty header has no NormItem of its own, so every member
    /// scans the headers plus its own tokens as one stream: header
    /// paths, generics, where-clauses and attributes are part of the
    /// member's full token stream. (Inline mod headers need no entry:
    /// the mod item itself always exists and carries them.)
    headers: Vec<proc_macro2::TokenStream>,
}

impl Collector<'_> {
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        kind: ItemKind,
        name: String,
        norm: String,
        bare: String,
        vis: VisDetail,
        field_vis: Vec<VisDetail>,
        attrs: &[syn::Attribute],
        vis_text: String,
        line: usize,
        end_line: usize,
        tokens: &proc_macro2::TokenStream,
    ) {
        let is_test = attrs.iter().any(|attr| attr.path().is_ident("test"));
        // One scan input per item: enclosing header streams plus the
        // item's own tokens. Norms stay leaf-only (matching semantics
        // unchanged); only the fail-closed scans see the full stream.
        // `super_uses` stays leaf-only unlike the scans: header paths
        // refuse before any helper proof is consulted.
        let mut scan_tokens = proc_macro2::TokenStream::new();
        for header in &self.headers {
            scan_tokens.extend(header.clone());
        }
        scan_tokens.extend(tokens.clone());
        let pin = pin_of(&scan_tokens, &self.file);
        let super_uses = super_uses_of(tokens);
        let has_super_path = crate::scan::item_has_super_path(&scan_tokens);
        let has_encoded_path = crate::scan::item_has_encoded_path(&scan_tokens);
        self.collected.items.push(NormItem {
            kind,
            name,
            norm,
            bare,
            vis,
            field_vis,
            chain: self.chain.clone(),
            file: self.file.clone(),
            line,
            end_line,
            attrs_cfg: cfg_attr_texts(attrs),
            vis_text,
            is_macro_def: false,
            is_test,
            pin,
            super_uses,
            has_super_path,
            has_encoded_path,
            extra: String::new(),
            header_names: Vec::new(),
            has_variant_vis: false,
        });
    }

    fn unsupported(&self, kind: &str, line: usize) -> MoveError {
        MoveError::Unsupported {
            file: self.file.clone(),
            line,
            kind: kind.to_owned(),
        }
    }

    /// File inner attributes (`#![…]`) as one `inner` entry named for the
    /// file. The complete list always compares as content.
    fn inner_attrs(&mut self, attrs: &[syn::Attribute]) {
        if attrs.is_empty() {
            return;
        }
        let mut tokens = proc_macro2::TokenStream::new();
        for attr in attrs {
            attr.to_tokens(&mut tokens);
        }
        let norm = canon_tokens(&tokens);
        let line = attrs
            .first()
            .map(|attr| attr.span().start().line)
            .unwrap_or(0);
        let end_line = attrs.last().map(|attr| attr.span().end().line).unwrap_or(0);
        self.push(
            ItemKind::Inner,
            self.file.clone(),
            norm.clone(),
            norm,
            VisDetail::Private,
            Vec::new(),
            attrs,
            String::new(),
            line,
            end_line,
            &tokens,
        );
    }

    /// One `mod` envelope entry plus, for inline blocks, the body items
    /// under the extended chain. The envelope is the declaration shape with
    /// the body removed and the trailing `;` stripped, so an inline module
    /// and its extracted declaration share one envelope. Declarations are
    /// additionally recorded for the declaration-form check.
    fn mod_item(&mut self, item: &syn::ItemMod) -> Result<(), MoveError> {
        let name = item.ident.to_string();
        if item.content.is_some()
            && item
                .attrs
                .iter()
                .any(|attr| matches!(attr.style, syn::AttrStyle::Inner(_)))
        {
            // Inner attributes live inside the braces the envelope removes;
            // refusing beats an invisible comparison context.
            return Err(
                self.unsupported("inline module inner attributes", item.span().start().line)
            );
        }
        let mut envelope = item.clone();
        envelope.content = None;
        let envelope_stream = envelope.to_token_stream();
        let norm = canon_tokens(&envelope_stream);
        let line = item.span().start().line;
        let end_line = item.span().end().line;
        if item.content.is_none() {
            let mut bare_item = envelope.clone();
            bare_item.attrs.retain(|attr| !attr.path().is_ident("path"));
            self.collected.mod_decls.push(ModDecl {
                name: name.clone(),
                chain: self.chain.clone(),
                line,
                envelope: norm.clone(),
                envelope_bare: mod_envelope_canon(&bare_item),
                vis_private: matches!(item.vis, syn::Visibility::Inherited),
                path_values: path_attr_values(&item.attrs),
                has_other_attrs: item.attrs.iter().any(|attr| !attr.path().is_ident("path")),
            });
        }
        self.push(
            ItemKind::Mod,
            name.clone(),
            norm.clone(),
            norm,
            vis_detail(&item.vis),
            Vec::new(),
            &item.attrs,
            vis_text(&item.vis),
            line,
            end_line,
            &envelope_stream,
        );
        if let Some((_, content)) = &item.content {
            self.chain.push(EnvelopeFrame {
                container: Container::Mod,
                name,
                canon: mod_envelope_canon(&envelope),
                vis: vis_detail(&item.vis),
            });
            self.items(content)?;
            self.chain.pop();
        }
        Ok(())
    }

    fn items(&mut self, items: &[syn::Item]) -> Result<(), MoveError> {
        for item in items {
            match item {
                syn::Item::Use(item_use) => {
                    let stream = item_use.to_token_stream();
                    let norm = canon_tokens(&stream);
                    let line = item_use.span().start().line;
                    let end_line = item_use.span().end().line;
                    self.push(
                        ItemKind::Use,
                        String::new(),
                        norm.clone(),
                        norm,
                        VisDetail::Private,
                        Vec::new(),
                        &item_use.attrs,
                        vis_text(&item_use.vis),
                        line,
                        end_line,
                        &stream,
                    );
                    if let Some(last) = self.collected.items.last_mut() {
                        last.extra = stream.to_string();
                    }
                }
                syn::Item::Mod(item_mod) => self.mod_item(item_mod)?,
                syn::Item::Fn(item_fn) => {
                    self.simple_item(
                        ItemKind::Fn,
                        item_fn.sig.ident.to_string(),
                        &item_fn.vis,
                        &item_fn.attrs,
                        canon_item(item_fn),
                        strip_item_vis(item_fn),
                        item_fn.span().start().line,
                        item_fn.span().end().line,
                        &item_fn.to_token_stream(),
                    );
                }
                syn::Item::Struct(item) => {
                    self.simple_item(
                        ItemKind::Struct,
                        item.ident.to_string(),
                        &item.vis,
                        &item.attrs,
                        canon_item(item),
                        strip_struct_vis(item),
                        item.span().start().line,
                        item.span().end().line,
                        &item.to_token_stream(),
                    );
                    if let Some(last) = self.collected.items.last_mut() {
                        last.field_vis = struct_field_vis(item);
                    }
                }
                syn::Item::Enum(item) => {
                    self.simple_item(
                        ItemKind::Enum,
                        item.ident.to_string(),
                        &item.vis,
                        &item.attrs,
                        canon_item(item),
                        strip_enum_vis(item),
                        item.span().start().line,
                        item.span().end().line,
                        &item.to_token_stream(),
                    );
                    if let Some(last) = self.collected.items.last_mut() {
                        last.field_vis = enum_field_vis(item);
                        last.has_variant_vis = item
                            .variants
                            .iter()
                            .flat_map(|variant| variant.fields.iter())
                            .any(|field| !matches!(field.vis, syn::Visibility::Inherited));
                    }
                }
                syn::Item::Union(item) => {
                    self.simple_item(
                        ItemKind::Union,
                        item.ident.to_string(),
                        &item.vis,
                        &item.attrs,
                        canon_item(item),
                        strip_union_vis(item),
                        item.span().start().line,
                        item.span().end().line,
                        &item.to_token_stream(),
                    );
                    if let Some(last) = self.collected.items.last_mut() {
                        last.field_vis = union_field_vis(item);
                    }
                }
                syn::Item::Const(item) => {
                    self.simple_item(
                        ItemKind::Const,
                        item.ident.to_string(),
                        &item.vis,
                        &item.attrs,
                        canon_item(item),
                        strip_item_vis(item),
                        item.span().start().line,
                        item.span().end().line,
                        &item.to_token_stream(),
                    );
                }
                syn::Item::Static(item) => {
                    self.simple_item(
                        ItemKind::Static,
                        item.ident.to_string(),
                        &item.vis,
                        &item.attrs,
                        canon_item(item),
                        strip_item_vis(item),
                        item.span().start().line,
                        item.span().end().line,
                        &item.to_token_stream(),
                    );
                }
                syn::Item::Type(item) => {
                    self.simple_item(
                        ItemKind::Type,
                        item.ident.to_string(),
                        &item.vis,
                        &item.attrs,
                        canon_item(item),
                        strip_item_vis(item),
                        item.span().start().line,
                        item.span().end().line,
                        &item.to_token_stream(),
                    );
                }
                syn::Item::Trait(item) => self.trait_block(item)?,
                syn::Item::TraitAlias(item) => {
                    self.simple_item(
                        ItemKind::TraitAlias,
                        item.ident.to_string(),
                        &item.vis,
                        &item.attrs,
                        canon_item(item),
                        strip_item_vis(item),
                        item.span().start().line,
                        item.span().end().line,
                        &item.to_token_stream(),
                    );
                }
                syn::Item::Impl(item) => self.impl_block(item)?,
                syn::Item::ForeignMod(item) => self.foreign_block(item)?,
                syn::Item::Macro(item) => {
                    let name = item
                        .ident
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| format!("{}!", path_text(&item.mac.path)));
                    let stream = item.to_token_stream();
                    let norm = canon_tokens(&stream);
                    let line = item.span().start().line;
                    let end_line = item.span().end().line;
                    if item.ident.is_some() && !item.mac.path.is_ident("macro_rules") {
                        return Err(self.unsupported(
                            "non-macro_rules! macro definition",
                            item.span().start().line,
                        ));
                    }
                    let is_def = item.ident.is_some();
                    self.push(
                        ItemKind::Macro,
                        name,
                        norm.clone(),
                        norm,
                        VisDetail::Private,
                        Vec::new(),
                        &item.attrs,
                        String::new(),
                        line,
                        end_line,
                        &stream,
                    );
                    if let Some(last) = self.collected.items.last_mut() {
                        last.is_macro_def = is_def;
                    }
                }
                syn::Item::ExternCrate(item) => {
                    let name = item
                        .rename
                        .as_ref()
                        .map(|(_, renamed)| renamed.to_string())
                        .unwrap_or_else(|| item.ident.to_string());
                    self.simple_item(
                        ItemKind::ExternCrate,
                        name,
                        &item.vis,
                        &item.attrs,
                        canon_item(item),
                        strip_item_vis(item),
                        item.span().start().line,
                        item.span().end().line,
                        &item.to_token_stream(),
                    );
                }
                syn::Item::Verbatim(_) => {
                    return Err(self.unsupported(
                        "syn::Item::Verbatim (unmodeled syntax)",
                        item.span().start().line,
                    ));
                }
                _ => {
                    // `syn::Item` is `#[non_exhaustive]`: future variants
                    // refuse rather than compare blindly.
                    return Err(
                        self.unsupported("syn::Item (unhandled variant)", item.span().start().line)
                    );
                }
            }
        }
        Ok(())
    }

    /// One plain item: full canon plus the visibility-stripped canon.
    #[allow(clippy::too_many_arguments)]
    fn simple_item(
        &mut self,
        kind: ItemKind,
        name: String,
        vis: &syn::Visibility,
        attrs: &[syn::Attribute],
        norm: String,
        bare: String,
        line: usize,
        end_line: usize,
        tokens: &proc_macro2::TokenStream,
    ) {
        self.push(
            kind,
            name,
            norm,
            bare,
            vis_detail(vis),
            Vec::new(),
            attrs,
            vis_text(vis),
            line,
            end_line,
            tokens,
        );
    }

    /// One entry per associated item under the impl header frame, plus one
    /// `impl` entry for an empty block.
    ///
    /// The header is the whole [`syn::ItemImpl`] with its items removed,
    /// canonicalized token-wise, so outer attributes, `default`, `unsafe`,
    /// generics, trait polarity and path, self type and the `where` clause
    /// all prove out. Empty blocks (notably marker trait impls) have no
    /// associated item to carry the header, so the block itself is the
    /// entry: deleting one is a missing item.
    fn impl_block(&mut self, item: &syn::ItemImpl) -> Result<(), MoveError> {
        let mut headless = item.clone();
        headless.items = Vec::new();
        let header_stream = headless.to_token_stream();
        let header = canon_tokens(&header_stream);
        let line = item.span().start().line;
        let end_line = item.span().end().line;
        let header_names = impl_header_names(item);
        if item.items.is_empty() {
            self.push(
                ItemKind::Impl,
                impl_block_name(item),
                header.clone(),
                header,
                VisDetail::Private,
                Vec::new(),
                &item.attrs,
                String::new(),
                line,
                end_line,
                &header_stream,
            );
            if let Some(last) = self.collected.items.last_mut() {
                last.header_names = header_names;
            }
            return Ok(());
        }
        let owner = ty_simple_name(&item.self_ty);
        self.chain.push(EnvelopeFrame {
            container: Container::Impl,
            name: owner.clone(),
            canon: header,
            vis: VisDetail::Private,
        });
        self.headers.push(header_stream);
        let pushed_at = self.collected.items.len();
        for associated in &item.items {
            match associated {
                syn::ImplItem::Fn(method) => {
                    self.simple_item(
                        ItemKind::Method,
                        format!("{owner}::{}", method.sig.ident),
                        &method.vis,
                        &method.attrs,
                        canon_item(method),
                        strip_item_vis(method),
                        method.span().start().line,
                        method.span().end().line,
                        &method.to_token_stream(),
                    );
                }
                syn::ImplItem::Const(associated) => {
                    self.simple_item(
                        ItemKind::AssocConst,
                        format!("{owner}::{}", associated.ident),
                        &associated.vis,
                        &associated.attrs,
                        canon_item(associated),
                        strip_item_vis(associated),
                        associated.span().start().line,
                        associated.span().end().line,
                        &associated.to_token_stream(),
                    );
                }
                syn::ImplItem::Type(associated) => {
                    let norm = canon_item(associated);
                    self.simple_item(
                        ItemKind::AssocType,
                        format!("{owner}::{}", associated.ident),
                        &associated.vis,
                        &associated.attrs,
                        norm.clone(),
                        strip_item_vis(associated),
                        associated.span().start().line,
                        associated.span().end().line,
                        &associated.to_token_stream(),
                    );
                }
                syn::ImplItem::Macro(associated) => {
                    let stream = associated.to_token_stream();
                    let norm = canon_tokens(&stream);
                    self.push(
                        ItemKind::AssocMacro,
                        format!("{owner}::{}!", path_text(&associated.mac.path)),
                        norm.clone(),
                        norm,
                        VisDetail::Private,
                        Vec::new(),
                        &associated.attrs,
                        String::new(),
                        associated.span().start().line,
                        associated.span().end().line,
                        &stream,
                    );
                }
                syn::ImplItem::Verbatim(_) => {
                    return Err(self.unsupported(
                        "syn::ImplItem::Verbatim (unmodeled syntax)",
                        associated.span().start().line,
                    ));
                }
                _ => {
                    return Err(self.unsupported(
                        "syn::ImplItem (unhandled variant)",
                        associated.span().start().line,
                    ));
                }
            }
        }
        for member in &mut self.collected.items[pushed_at..] {
            member.header_names = header_names.clone();
        }
        self.chain.pop();
        self.headers.pop();
        Ok(())
    }

    /// One entry per trait member under the trait header frame, plus one
    /// `trait` entry for an empty trait. Trait members carry no
    /// visibility, so their norm and bare forms are equal.
    fn trait_block(&mut self, item: &syn::ItemTrait) -> Result<(), MoveError> {
        let mut headless = item.clone();
        headless.items = Vec::new();
        let header_stream = headless.to_token_stream();
        let header = canon_tokens(&header_stream);
        let line = item.span().start().line;
        let end_line = item.span().end().line;
        if item.items.is_empty() {
            self.simple_item(
                ItemKind::Trait,
                item.ident.to_string(),
                &item.vis,
                &item.attrs,
                header.clone(),
                strip_item_vis(item),
                line,
                end_line,
                &header_stream,
            );
            return Ok(());
        }
        let owner = item.ident.to_string();
        self.chain.push(EnvelopeFrame {
            container: Container::Trait,
            name: owner.clone(),
            canon: header,
            vis: vis_detail(&item.vis),
        });
        self.headers.push(header_stream);
        for member in &item.items {
            match member {
                syn::TraitItem::Fn(method) => {
                    let stream = method.to_token_stream();
                    let norm = canon_tokens(&stream);
                    self.push(
                        ItemKind::TraitFn,
                        format!("{owner}::{}", method.sig.ident),
                        norm.clone(),
                        norm,
                        VisDetail::Private,
                        Vec::new(),
                        &method.attrs,
                        String::new(),
                        method.span().start().line,
                        method.span().end().line,
                        &stream,
                    );
                }
                syn::TraitItem::Const(associated) => {
                    let stream = associated.to_token_stream();
                    let norm = canon_tokens(&stream);
                    self.push(
                        ItemKind::TraitConst,
                        format!("{owner}::{}", associated.ident),
                        norm.clone(),
                        norm,
                        VisDetail::Private,
                        Vec::new(),
                        &associated.attrs,
                        String::new(),
                        associated.span().start().line,
                        associated.span().end().line,
                        &stream,
                    );
                }
                syn::TraitItem::Type(associated) => {
                    let stream = associated.to_token_stream();
                    let norm = canon_tokens(&stream);
                    self.push(
                        ItemKind::TraitType,
                        format!("{owner}::{}", associated.ident),
                        norm.clone(),
                        norm,
                        VisDetail::Private,
                        Vec::new(),
                        &associated.attrs,
                        String::new(),
                        associated.span().start().line,
                        associated.span().end().line,
                        &stream,
                    );
                }
                syn::TraitItem::Macro(associated) => {
                    let stream = associated.to_token_stream();
                    let norm = canon_tokens(&stream);
                    self.push(
                        ItemKind::TraitMacro,
                        format!("{owner}::{}!", path_text(&associated.mac.path)),
                        norm.clone(),
                        norm,
                        VisDetail::Private,
                        Vec::new(),
                        &associated.attrs,
                        String::new(),
                        associated.span().start().line,
                        associated.span().end().line,
                        &stream,
                    );
                }
                syn::TraitItem::Verbatim(_) => {
                    return Err(self.unsupported(
                        "syn::TraitItem::Verbatim (unmodeled syntax)",
                        member.span().start().line,
                    ));
                }
                _ => {
                    return Err(self.unsupported(
                        "syn::TraitItem (unhandled variant)",
                        member.span().start().line,
                    ));
                }
            }
        }
        self.chain.pop();
        self.headers.pop();
        Ok(())
    }

    /// One entry per foreign item under the extern header frame, plus one
    /// `extern` entry for an empty block.
    fn foreign_block(&mut self, item: &syn::ItemForeignMod) -> Result<(), MoveError> {
        let mut headless = item.clone();
        headless.items = Vec::new();
        let header_stream = headless.to_token_stream();
        let header = canon_tokens(&header_stream);
        let line = item.span().start().line;
        let end_line = item.span().end().line;
        if item.items.is_empty() {
            self.push(
                ItemKind::Extern,
                extern_block_name(item),
                header.clone(),
                header,
                VisDetail::Private,
                Vec::new(),
                &item.attrs,
                String::new(),
                line,
                end_line,
                &header_stream,
            );
            return Ok(());
        }
        self.chain.push(EnvelopeFrame {
            container: Container::Extern,
            name: extern_block_name(item),
            canon: header,
            vis: VisDetail::Private,
        });
        self.headers.push(header_stream);
        for foreign in &item.items {
            match foreign {
                syn::ForeignItem::Fn(foreign) => {
                    self.simple_item(
                        ItemKind::ExternFn,
                        foreign.sig.ident.to_string(),
                        &foreign.vis,
                        &foreign.attrs,
                        canon_item(foreign),
                        strip_item_vis(foreign),
                        foreign.span().start().line,
                        foreign.span().end().line,
                        &foreign.to_token_stream(),
                    );
                }
                syn::ForeignItem::Static(foreign) => {
                    self.simple_item(
                        ItemKind::ExternStatic,
                        foreign.ident.to_string(),
                        &foreign.vis,
                        &foreign.attrs,
                        canon_item(foreign),
                        strip_item_vis(foreign),
                        foreign.span().start().line,
                        foreign.span().end().line,
                        &foreign.to_token_stream(),
                    );
                }
                syn::ForeignItem::Type(foreign) => {
                    self.simple_item(
                        ItemKind::ExternType,
                        foreign.ident.to_string(),
                        &foreign.vis,
                        &foreign.attrs,
                        canon_item(foreign),
                        strip_item_vis(foreign),
                        foreign.span().start().line,
                        foreign.span().end().line,
                        &foreign.to_token_stream(),
                    );
                }
                syn::ForeignItem::Macro(foreign) => {
                    let stream = foreign.to_token_stream();
                    let norm = canon_tokens(&stream);
                    self.push(
                        ItemKind::ExternMacro,
                        format!("{}!", path_text(&foreign.mac.path)),
                        norm.clone(),
                        norm,
                        VisDetail::Private,
                        Vec::new(),
                        &foreign.attrs,
                        String::new(),
                        foreign.span().start().line,
                        foreign.span().end().line,
                        &stream,
                    );
                }
                syn::ForeignItem::Verbatim(_) => {
                    return Err(self.unsupported(
                        "syn::ForeignItem::Verbatim (unmodeled syntax)",
                        foreign.span().start().line,
                    ));
                }
                _ => {
                    return Err(self.unsupported(
                        "syn::ForeignItem (unhandled variant)",
                        foreign.span().start().line,
                    ));
                }
            }
        }
        self.chain.pop();
        self.headers.pop();
        Ok(())
    }
}

/// Canonical tokens of a file's inner attributes.
pub fn inner_attrs_canon(attrs: &[syn::Attribute]) -> String {
    let mut tokens = proc_macro2::TokenStream::new();
    for attr in attrs {
        attr.to_tokens(&mut tokens);
    }
    canon_tokens(&tokens)
}

/// Canonical tokens of `item` with its visibility replaced by inherited.
fn strip_item_vis<T: StripVis>(item: &T) -> String {
    item.stripped_canon()
}

/// Items with a plain `vis` field that the R7 check strips.
trait StripVis {
    /// Canonical tokens with the visibility replaced by inherited.
    fn stripped_canon(&self) -> String;
}

macro_rules! strip_vis_impls {
    ($( $ty:ty ),* $(,)?) => {
        $(
            impl StripVis for $ty {
                fn stripped_canon(&self) -> String {
                    let mut bare = self.clone();
                    bare.vis = syn::Visibility::Inherited;
                    canon_item(&bare)
                }
            }
        )*
    };
}

strip_vis_impls!(
    syn::ItemFn,
    syn::ItemConst,
    syn::ItemStatic,
    syn::ItemType,
    syn::ItemTrait,
    syn::ItemTraitAlias,
    syn::ItemExternCrate,
    syn::ImplItemFn,
    syn::ImplItemConst,
    syn::ImplItemType,
    syn::ForeignItemFn,
    syn::ForeignItemStatic,
    syn::ForeignItemType,
);

/// Canonical tokens of a struct with its visibility and every field
/// visibility replaced by inherited.
fn strip_struct_vis(item: &syn::ItemStruct) -> String {
    let mut bare = item.clone();
    bare.vis = syn::Visibility::Inherited;
    for field in bare.fields.iter_mut() {
        field.vis = syn::Visibility::Inherited;
    }
    canon_item(&bare)
}

/// Canonical tokens of an enum with its visibility and every variant
/// field visibility replaced by inherited.
fn strip_enum_vis(item: &syn::ItemEnum) -> String {
    let mut bare = item.clone();
    bare.vis = syn::Visibility::Inherited;
    for variant in &mut bare.variants {
        for field in variant.fields.iter_mut() {
            field.vis = syn::Visibility::Inherited;
        }
    }
    canon_item(&bare)
}

/// Canonical tokens of a union with its visibility and every field
/// visibility replaced by inherited.
fn strip_union_vis(item: &syn::ItemUnion) -> String {
    let mut bare = item.clone();
    bare.vis = syn::Visibility::Inherited;
    for field in bare.fields.named.iter_mut() {
        field.vis = syn::Visibility::Inherited;
    }
    canon_item(&bare)
}

/// Single-segment path idents in an impl header that must resolve
/// in scope: self type, trait path and where-clause bounds, minus
/// the impl's own generic parameters. Multi-segment paths
/// (`super::`, `crate::`, module-relative) and qualified-self paths
/// (the associated tail is not a scope name) are skipped, as are
/// const-generic expressions beyond single paths. Callers compare
/// source against target scope, so prelude, extern and `Self` names
/// never fire (absent from both sides).
fn impl_header_names(item: &syn::ItemImpl) -> Vec<String> {
    let mut params = Vec::new();
    for param in &item.generics.params {
        match param {
            syn::GenericParam::Type(typed) => params.push(typed.ident.to_string()),
            syn::GenericParam::Const(named) => params.push(named.ident.to_string()),
            syn::GenericParam::Lifetime(_) => {}
        }
    }
    let mut names = Vec::new();
    push_header_ty(&item.self_ty, &params, &mut names);
    if let Some((_, path, _)) = &item.trait_ {
        push_header_path(path, &params, &mut names);
    }
    if let Some(clause) = &item.generics.where_clause {
        for predicate in &clause.predicates {
            match predicate {
                syn::WherePredicate::Type(typed) => {
                    push_header_ty(&typed.bounded_ty, &params, &mut names);
                    for bound in &typed.bounds {
                        push_header_bound(bound, &params, &mut names);
                    }
                }
                syn::WherePredicate::Lifetime(_) => {}
                _ => {}
            }
        }
    }
    names
}

/// One header ident, deduped in first-seen order.
fn push_header_ident(name: &str, params: &[String], names: &mut Vec<String>) {
    if !params.iter().any(|param| param == name) && !names.iter().any(|seen| seen == name) {
        names.push(name.to_owned());
    }
}

/// Single-segment idents in a path: a lone segment counts (its
/// generic arguments recurse); longer paths contribute only their
/// arguments.
fn push_header_path(path: &syn::Path, params: &[String], names: &mut Vec<String>) {
    if path.segments.len() == 1 {
        let segment = &path.segments[0];
        push_header_ident(&segment.ident.to_string(), params, names);
        push_header_args(&segment.arguments, params, names);
    } else {
        for segment in &path.segments {
            push_header_args(&segment.arguments, params, names);
        }
    }
}

/// Idents in generic arguments (types, bounds and single-path const
/// expressions recurse).
fn push_header_args(args: &syn::PathArguments, params: &[String], names: &mut Vec<String>) {
    match args {
        syn::PathArguments::None => {}
        syn::PathArguments::AngleBracketed(bracketed) => {
            for arg in &bracketed.args {
                match arg {
                    syn::GenericArgument::Lifetime(_) => {}
                    syn::GenericArgument::Type(typed) => push_header_ty(typed, params, names),
                    syn::GenericArgument::Const(expr) => push_header_const(expr, params, names),
                    syn::GenericArgument::AssocType(binding) => {
                        push_header_ty(&binding.ty, params, names);
                    }
                    syn::GenericArgument::AssocConst(equal) => {
                        push_header_const(&equal.value, params, names);
                    }
                    syn::GenericArgument::Constraint(constraint) => {
                        for bound in &constraint.bounds {
                            push_header_bound(bound, params, names);
                        }
                    }
                    _ => {}
                }
            }
        }
        syn::PathArguments::Parenthesized(grouped) => {
            for input in &grouped.inputs {
                push_header_ty(input, params, names);
            }
            if let syn::ReturnType::Type(_, output) = &grouped.output {
                push_header_ty(output, params, names);
            }
        }
    }
}

/// A single-path const expression contributes its ident; anything
/// else is out of textual scope.
fn push_header_const(expr: &syn::Expr, params: &[String], names: &mut Vec<String>) {
    if let syn::Expr::Path(candidate) = expr
        && candidate.qself.is_none()
        && candidate.path.segments.len() == 1
    {
        push_header_ident(&candidate.path.segments[0].ident.to_string(), params, names);
    }
}

/// Idents in a type, recursing through wrappers (qualified-self
/// paths contribute only the self type).
fn push_header_ty(typed: &syn::Type, params: &[String], names: &mut Vec<String>) {
    match typed {
        syn::Type::Path(candidate) => {
            if let Some(qself) = &candidate.qself {
                push_header_ty(&qself.ty, params, names);
            } else {
                push_header_path(&candidate.path, params, names);
            }
        }
        syn::Type::Reference(shared) => push_header_ty(&shared.elem, params, names),
        syn::Type::Ptr(raw) => push_header_ty(&raw.elem, params, names),
        syn::Type::Slice(slice) => push_header_ty(&slice.elem, params, names),
        syn::Type::Array(array) => {
            push_header_ty(&array.elem, params, names);
            push_header_const(&array.len, params, names);
        }
        syn::Type::Tuple(tuple) => {
            for elem in &tuple.elems {
                push_header_ty(elem, params, names);
            }
        }
        syn::Type::Paren(grouped) => push_header_ty(&grouped.elem, params, names),
        syn::Type::Group(grouped) => push_header_ty(&grouped.elem, params, names),
        syn::Type::TraitObject(bounded) => {
            for bound in &bounded.bounds {
                push_header_bound(bound, params, names);
            }
        }
        syn::Type::ImplTrait(bounded) => {
            for bound in &bounded.bounds {
                push_header_bound(bound, params, names);
            }
        }
        syn::Type::BareFn(func) => {
            for input in &func.inputs {
                push_header_ty(&input.ty, params, names);
            }
            if let syn::ReturnType::Type(_, output) = &func.output {
                push_header_ty(output, params, names);
            }
        }
        syn::Type::Infer(_)
        | syn::Type::Macro(_)
        | syn::Type::Never(_)
        | syn::Type::Verbatim(_) => {}
        _ => {}
    }
}

/// Idents in a bound (trait paths only; lifetimes never name scope).
fn push_header_bound(bound: &syn::TypeParamBound, params: &[String], names: &mut Vec<String>) {
    if let syn::TypeParamBound::Trait(bounded) = bound {
        push_header_path(&bounded.path, params, names);
    }
}

/// Field visibilities of a struct in token order.
fn struct_field_vis(item: &syn::ItemStruct) -> Vec<VisDetail> {
    item.fields
        .iter()
        .map(|field| vis_detail(&field.vis))
        .collect()
}

/// Field visibilities of an enum in token order (variants in order, each
/// variant's fields in order).
fn enum_field_vis(item: &syn::ItemEnum) -> Vec<VisDetail> {
    item.variants
        .iter()
        .flat_map(|variant| variant.fields.iter().map(|field| vis_detail(&field.vis)))
        .collect()
}

/// Field visibilities of a union in token order.
fn union_field_vis(item: &syn::ItemUnion) -> Vec<VisDetail> {
    item.fields
        .named
        .iter()
        .map(|field| vis_detail(&field.vis))
        .collect()
}

/// Envelope canon of a body-less `mod` item, so declarations and inline
/// modules with the same attributes, visibility and name share one
/// envelope. (`syn` emits no trailing `;` for either form, so no
/// stripping is needed; the declaration/inline test pins the equality.)
fn mod_envelope_canon(envelope: &syn::ItemMod) -> String {
    debug_assert!(envelope.content.is_none());
    canon_item(envelope)
}

/// Every `#[path]` value of a declaration in order, or the reason it
/// cannot name a file.
fn path_attr_values(attrs: &[syn::Attribute]) -> Vec<Result<String, &'static str>> {
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("path"))
        .map(|attr| match &attr.meta {
            syn::Meta::NameValue(named) => match &named.value {
                syn::Expr::Lit(literal) => match &literal.lit {
                    syn::Lit::Str(text) => {
                        let value = text.value();
                        if value.is_empty() {
                            Err("empty")
                        } else {
                            Ok(value)
                        }
                    }
                    _ => Err("non-string"),
                },
                _ => Err("non-string"),
            },
            _ => Err("non-string"),
        })
        .collect()
}

/// Raw texts of the `#[cfg…]` / `#[cfg_attr…]` attributes, for planning.
fn cfg_attr_texts(attrs: &[syn::Attribute]) -> Vec<String> {
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg") || attr.path().is_ident("cfg_attr"))
        .map(|attr| attr.to_token_stream().to_string())
        .collect()
}

/// Raw visibility text as written (empty when private: an inherited
/// visibility renders no tokens).
fn vis_text(vis: &syn::Visibility) -> String {
    vis.to_token_stream().to_string()
}

/// The pin reason for an item's tokens and attributes, if the item must
/// not change files: a `module_path!` call, an `include!` / non-movable
/// `include_str!` / `include_bytes!` call, or a fenced doctest. Every
/// include invocation is resolved on its own argument shape: an unrelated
/// `CARGO_MANIFEST_DIR` elsewhere in the item exempts nothing.
fn pin_of(tokens: &proc_macro2::TokenStream, file: &str) -> Option<PinReason> {
    if let Some(reason) = macro_pin_of(tokens, file) {
        return Some(reason);
    }
    // The tokenizer desugars every doc comment into `#[doc]` tokens —
    // including comments inside macro streams — so one token scan
    // covers outer attributes and all nested positions (fields,
    // variants, union fields, everything).
    if crate::scan::has_doc_fence_anywhere(tokens) {
        return Some(PinReason::Doctest);
    }
    None
}

/// The first macro pin in token order: `module_path!` or `file!` (any
/// shape), `include!` (any shape: R12 pins every `include!`), or an
/// `include_str!` / `include_bytes!` that is neither the exact R16 form
/// nor a single absolute-path literal.
fn macro_pin_of(tokens: &proc_macro2::TokenStream, file: &str) -> Option<PinReason> {
    let flat: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        if let TokenTree::Group(group) = &flat[index] {
            if let Some(name) = call_name_at(&flat, index) {
                match name.as_str() {
                    "module_path" => return Some(PinReason::ModulePath),
                    "file" => return Some(PinReason::FileMacro),
                    "include" => {
                        return Some(PinReason::Include(resolve_include_arg(group, file)));
                    }
                    "include_str" | "include_bytes" if !include_may_move(group) => {
                        return Some(PinReason::Include(resolve_include_arg(group, file)));
                    }
                    _ => {}
                }
            }
            if let Some(reason) = macro_pin_of(&group.stream(), file) {
                return Some(reason);
            }
        }
        index += 1;
    }
    None
}

/// The invoked name when `flat[index]` (a group) completes `name!`: the
/// `!` is `Alone` (a group, not punctuation, follows). The `macro_rules`
/// keyword itself is never an invocation.
fn call_name_at(flat: &[TokenTree], index: usize) -> Option<String> {
    if index < 2 {
        return None;
    }
    match (&flat[index - 2], &flat[index - 1]) {
        (TokenTree::Ident(named), TokenTree::Punct(mark))
            if named != "macro_rules"
                && mark.as_char() == '!'
                && mark.spacing() == Spacing::Alone =>
        {
            Some(named.to_string())
        }
        _ => None,
    }
}

/// True for the movable `include_str!` / `include_bytes!` shapes: the exact
/// R16 `concat!(env!("CARGO_MANIFEST_DIR"), "/…")` form, or a single
/// absolute-path literal (R12 pins only relative paths).
fn include_may_move(group: &proc_macro2::Group) -> bool {
    let flat: Vec<TokenTree> = group.stream().into_iter().collect();
    if is_r16_concat(&flat) {
        return true;
    }
    if let [TokenTree::Literal(literal)] = flat.as_slice() {
        return lit_str_value(literal).is_some_and(|value| value.starts_with('/'));
    }
    false
}

/// True for exactly `concat!(env!("CARGO_MANIFEST_DIR"), "/…", …)`: one
/// `concat!` call with parens, first argument `env!("CARGO_MANIFEST_DIR")`
/// with parens, then at least one `/`-led string literal, with an optional
/// trailing comma. Anything else pins.
fn is_r16_concat(flat: &[TokenTree]) -> bool {
    let [head, bang, group] = flat else {
        return false;
    };
    let (TokenTree::Ident(name), TokenTree::Punct(mark), TokenTree::Group(inner)) =
        (head, bang, group)
    else {
        return false;
    };
    if name != "concat"
        || mark.as_char() != '!'
        || mark.spacing() != Spacing::Alone
        || inner.delimiter() != proc_macro2::Delimiter::Parenthesis
    {
        return false;
    }
    let args: Vec<TokenTree> = inner.stream().into_iter().collect();
    let [env, env_bang, env_group, comma, rest @ ..] = args.as_slice() else {
        return false;
    };
    let (
        TokenTree::Ident(env_name),
        TokenTree::Punct(env_mark),
        TokenTree::Group(env_inner),
        TokenTree::Punct(sep),
    ) = (env, env_bang, env_group, comma)
    else {
        return false;
    };
    if env_name != "env"
        || env_mark.as_char() != '!'
        || env_mark.spacing() != Spacing::Alone
        || env_inner.delimiter() != proc_macro2::Delimiter::Parenthesis
        || sep.as_char() != ','
    {
        return false;
    }
    let env_args: Vec<TokenTree> = env_inner.stream().into_iter().collect();
    let [TokenTree::Literal(env_lit)] = env_args.as_slice() else {
        return false;
    };
    if lit_str_value(env_lit).as_deref() != Some("CARGO_MANIFEST_DIR") {
        return false;
    }
    if rest.is_empty() {
        return false;
    }
    // Literal (`,` literal)* with an optional trailing comma.
    let mut expect_lit = true;
    for tree in rest {
        if expect_lit {
            let TokenTree::Literal(literal) = tree else {
                return false;
            };
            let Some(value) = lit_str_value(literal) else {
                return false;
            };
            if !value.starts_with('/') {
                return false;
            }
            expect_lit = false;
        } else {
            let TokenTree::Punct(next) = tree else {
                return false;
            };
            if next.as_char() != ',' {
                return false;
            }
            expect_lit = true;
        }
    }
    true
}

/// The string value of a literal, through the real lexer (escapes
/// resolved). Raw strings decode too; byte strings and numbers are not
/// string paths.
fn lit_str_value(literal: &proc_macro2::Literal) -> Option<String> {
    let parsed: syn::Lit = syn::parse_str(&literal.to_string()).ok()?;
    match parsed {
        syn::Lit::Str(text) => Some(text.value()),
        _ => None,
    }
}

/// The resolved include path for pin details: a lone string literal
/// against the file's directory (absolute values as written), else
/// `(non-literal)`.
fn resolve_include_arg(group: &proc_macro2::Group, file: &str) -> String {
    let flat: Vec<TokenTree> = group.stream().into_iter().collect();
    if let [TokenTree::Literal(literal)] = flat.as_slice()
        && let Some(value) = lit_str_value(literal)
    {
        if value.starts_with('/') {
            return value;
        }
        let dir = file.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
        let joined = if dir.is_empty() {
            value
        } else {
            format!("{dir}/{value}")
        };
        return crate::moves::clean_path(&joined);
    }
    "(non-literal)".to_owned()
}

/// Refuse `#[doc = …]` values that are not string literals (and carry
/// no include): their text, and any fence in it, is unprovable. List and
/// meta `#[doc(…)]` forms carry no text. Include forms pin through the
/// item-token walk instead of refusing.
fn check_doc_attrs(file: &syn::File, rel: &str) -> Result<(), MoveError> {
    struct DocCheck {
        error: Option<(usize, String)>,
    }
    impl<'ast> syn::visit::Visit<'ast> for DocCheck {
        fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
            if self.error.is_some() {
                return;
            }
            if !node.path().is_ident("doc") {
                return;
            }
            let syn::Meta::NameValue(named) = &node.meta else {
                return;
            };
            if matches!(&named.value, syn::Expr::Lit(expr) if matches!(&expr.lit, syn::Lit::Str(_)))
            {
                return;
            }
            if stream_mentions_include(&named.value.to_token_stream()) {
                return;
            }
            self.error = Some((
                node.span().start().line,
                "non-literal #[doc] value (text unprovable)".to_owned(),
            ));
        }
    }
    let mut check = DocCheck { error: None };
    check.visit_file(file);
    match check.error {
        Some((line, kind)) => Err(MoveError::Unsupported {
            file: rel.to_owned(),
            line,
            kind,
        }),
        None => Ok(()),
    }
}

/// True when a token stream holds an `include!` / `include_str!` /
/// `include_bytes!` call shape.
fn stream_mentions_include(tokens: &proc_macro2::TokenStream) -> bool {
    let flat: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        if let TokenTree::Group(group) = &flat[index] {
            if let Some(name) = call_name_at(&flat, index)
                && matches!(name.as_str(), "include" | "include_str" | "include_bytes")
            {
                return true;
            }
            if stream_mentions_include(&group.stream()) {
                return true;
            }
        }
        index += 1;
    }
    false
}

/// First segments of `super::name` paths in token order, deduped: the
/// proof behind a root helper import. Plain `super::name` token paths
/// count, plus `super::name`-shaped string literals (for `serde(with)`-style
/// encoded paths). Turbofish `super::<…>` paths are not followed.
fn super_uses_of(tokens: &proc_macro2::TokenStream) -> Vec<String> {
    let mut names = Vec::new();
    super_uses_into(tokens, &mut names);
    names
}

fn super_uses_into(tokens: &proc_macro2::TokenStream, out: &mut Vec<String>) {
    let flat: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        match &flat[index] {
            TokenTree::Group(group) => super_uses_into(&group.stream(), out),
            TokenTree::Literal(literal) => {
                if let Some(name) = super_name_in_literal(literal) {
                    push_unique(out, name);
                }
            }
            TokenTree::Ident(head) if head == "super" => {
                if let Some(name) = super_path_at(&flat, index) {
                    push_unique(out, name);
                }
            }
            _ => {}
        }
        index += 1;
    }
}

/// The `name` in `super :: name` starting at `index` (the `super`): the
/// first colon is joint, the second alone, and an identifier follows.
fn super_path_at(flat: &[TokenTree], index: usize) -> Option<String> {
    let (first, second, name) = (
        flat.get(index + 1)?,
        flat.get(index + 2)?,
        flat.get(index + 3)?,
    );
    match (first, second, name) {
        (TokenTree::Punct(first), TokenTree::Punct(second), TokenTree::Ident(named))
            if first.as_char() == ':'
                && first.spacing() == Spacing::Joint
                && second.as_char() == ':'
                && second.spacing() == Spacing::Alone =>
        {
            Some(named.to_string())
        }
        _ => None,
    }
}

/// The `name` in a `"super::name…"` plain string literal value, if shaped
/// so. Escaped or non-identifier contents safely reject.
fn super_name_in_literal(literal: &proc_macro2::Literal) -> Option<String> {
    let text = literal.to_string();
    let inner = text.strip_prefix('"')?.strip_suffix('"')?;
    let rest = inner.strip_prefix("super::")?;
    let first = rest.split("::").next().unwrap_or("");
    let mut chars = first.chars();
    let head = chars.next()?;
    if !(head == '_' || head.is_alphabetic())
        || !chars.all(|cell| cell.is_alphanumeric() || cell == '_')
    {
        return None;
    }
    Some(first.to_owned())
}

fn push_unique(out: &mut Vec<String>, name: String) {
    if !out.contains(&name) {
        out.push(name);
    }
}

pub(crate) fn path_text(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

/// Display name of an empty impl block: the trait (with `!` polarity)
/// and self type, or the self type for an inherent block. Generic
/// arguments are dropped here; they still prove out through the header
/// tokens, so two headers for one name compare as changed, not as a match.
pub(crate) fn impl_block_name(item: &syn::ItemImpl) -> String {
    let owner = ty_simple_name(&item.self_ty);
    match &item.trait_ {
        Some((polarity, path, _)) => {
            let negative = if polarity.is_some() { "!" } else { "" };
            format!("{negative}{} for {owner}", path_text(path))
        }
        None => format!("inherent {owner}"),
    }
}

/// Display name of an empty extern block: the ABI when written, else bare
/// `extern`. Unsafety and attributes still prove out through the header
/// tokens.
pub(crate) fn extern_block_name(item: &syn::ItemForeignMod) -> String {
    match item.abi.name.as_ref() {
        Some(abi) => format!("extern {}", abi.value()),
        None => "extern".to_owned(),
    }
}

/// The shortest readable name of a self type: the last path segment, or
/// the full canonical type when it is not a plain path.
fn ty_simple_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(typed) if typed.qself.is_none() => typed
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_else(|| canon_item(ty)),
        syn::Type::Reference(reference) => ty_simple_name(&reference.elem),
        _ => canon_item(ty),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The parse-driven comment extractor over tricky inputs: escapes,
    /// raw strings with interior quotes, lifetimes against characters, byte
    /// forms, nesting, doc boundaries and exact line numbers. `None` rows
    /// do not lex (the collector refuses them before comparing).
    #[test]
    #[allow(clippy::type_complexity)]
    fn comment_table() {
        let rows: &[(&str, Option<&[(&str, usize)]>)] = &[
            (
                "fn f<'a>(x: &'a str) -> &'static str {\n    let s = \"// not /* a\";\n    let c = '/';\n    let b = b'\"';\n    \"// comment\"\n}\n// real\n",
                Some(&[("// real", 7)]),
            ),
            (
                "fn f() -> &'static str {\n    r#\"// x\"#\n}\n/* real */\n",
                Some(&[("/* real */", 4)]),
            ),
            (
                "fn f() -> &'static str {\n    br##\"a\"#b\"##\n}\n",
                Some(&[]),
            ),
            // A comment after a raw string with extra closing hashes is a
            // real comment: the first hash run terminates the literal.
            ("foo!(r#\"a\"##); // safety\n", Some(&[("// safety", 1)])),
            (
                "/// doc\n//! inner\n/** doc */\n/*! doc */\n/* a /* b */ c */\n//// plain\n/*** plain */\n",
                Some(&[
                    ("/* a /* b */ c */", 5),
                    ("//// plain", 6),
                    ("/*** plain */", 7),
                ]),
            ),
            (
                "/* multi\n       line\n\t tab */\n",
                Some(&[("/* multi\nline\ntab */", 1)]),
            ),
            (
                "/* a\nb */\nfn f() {\n    let s = \"x\";\n}\n// here\n",
                Some(&[("/* a\nb */", 1), ("// here", 6)]),
            ),
            // Strings: escapes and adjacency.
            ("let s = \"a\\\"b\"; // c\n", Some(&[("// c", 1)])),
            ("let s = \"a\\\\b\"; // c\n", Some(&[("// c", 1)])),
            ("\"\"; // c\n", Some(&[("// c", 1)])),
            // The skip ends exactly at the literal end: an adjacent
            // comment still counts.
            ("\"a\"// c\n", Some(&[("// c", 1)])),
            ("\"a\" \"b\"; // c\n", Some(&[("// c", 1)])),
            ("\"/*\"; // c\n", Some(&[("// c", 1)])),
            // A newline inside a string literal: the tokenizer accepts it
            // as one literal (invalid Rust, refused earlier by the file
            // parse), so the scan finds no comments.
            ("\"abc\n// c\ndef\"\n", Some(&[])),
            ("\"abc", None),
            // Characters and lifetimes.
            ("let c = '\\''; // c2\n", Some(&[("// c2", 1)])),
            ("let c = '\\x41'; // c\n", Some(&[("// c", 1)])),
            ("let c = '\"'; // c\n", Some(&[("// c", 1)])),
            ("let c = '\\\"'; // c\n", Some(&[("// c", 1)])),
            ("let c = '\\u{41}'; // c\n", Some(&[("// c", 1)])),
            ("br\"a//b\"; // c\n", Some(&[("// c", 1)])),
            ("fn f<'_>(x: &'_ u8) // c\n", Some(&[("// c", 1)])),
            ("'static // c\n", Some(&[("// c", 1)])),
            ("'_ // c\n", Some(&[("// c", 1)])),
            ("'a1_b2 // c\n", Some(&[("// c", 1)])),
            ("'rr\"a\\\"b\" // c\n", Some(&[("// c", 1)])),
            ("'a'; // c\n", Some(&[("// c", 1)])),
            ("\"'a'\"; // c\n", Some(&[("// c", 1)])),
            // Byte forms.
            ("let b = b'x'; // c\n", Some(&[("// c", 1)])),
            ("let b = b'\\n'; // c\n", Some(&[("// c", 1)])),
            ("let b = b\"a//b\"; // c\n", Some(&[("// c", 1)])),
            ("let b = br\"a//b\"; // c\n", Some(&[("// c", 1)])),
            ("xb'a' // c\n", Some(&[("// c", 1)])),
            // Raw strings: hashes, interior quotes, near-miss closers.
            ("let s = r\"\"; // c\n", Some(&[("// c", 1)])),
            ("let s = r\"a//b\"; // c\n", Some(&[("// c", 1)])),
            ("let s = r#\"a//b\"#; // c\n", Some(&[("// c", 1)])),
            ("let s = r#\"a\"b\"#; // c\n", Some(&[("// c", 1)])),
            ("let s = r##\"a\"#b\"##; // c\n", Some(&[("// c", 1)])),
            ("foo!(r\"a\"#); // c\n", Some(&[("// c", 1)])),
            // `r#` must open a raw identifier or string: a lex error.
            ("r#; // c\n", None),
            ("r; // c\n", Some(&[("// c", 1)])),
            ("br; // c\n", Some(&[("// c", 1)])),
            ("return x; // c\n", Some(&[("// c", 1)])),
            ("1#\"a\" // c\n", Some(&[("// c", 1)])),
            ("let s = r\"a\nb\";\n// c\n", Some(&[("// c", 3)])),
            // The old lexer read `"a"##` as a longer opener; the tokenizer
            // terminates the raw string at the first hash run, leaving
            // invalid tokens behind.
            ("let s = r#\"a\"##b\"#; // c\n", None),
            ("let s = r\"abc", None),
            ("let s = br##\"a", None),
            // Blocks: nesting, termination, doc boundaries.
            (
                "/* a /* b */ c */ // d\n",
                Some(&[("/* a /* b */ c */", 1), ("// d", 1)]),
            ),
            ("/* unterminated", None),
            ("/*/", None),
            ("/**/ // c\n", Some(&[("/**/", 1), ("// c", 1)])),
            ("/***a*/ // c\n", Some(&[("/***a*/", 1), ("// c", 1)])),
            ("/***/ // c\n", Some(&[("/***/", 1), ("// c", 1)])),
            // `/*!*/` desugars to an empty doc attribute in the token
            // stream, so the scan skips it as documentation.
            ("/*!*/ // c\n", Some(&[("// c", 1)])),
            ("/*!/ x */ // c\n", Some(&[("// c", 1)])),
            ("/*// */ // c\n", Some(&[("/*// */", 1), ("// c", 1)])),
            ("/** doc */ // c\n", Some(&[("// c", 1)])),
            ("/*! doc */ // c\n", Some(&[("// c", 1)])),
            (
                "/* \"a\" 'b' */ // c\n",
                Some(&[("/* \"a\" 'b' */", 1), ("// c", 1)]),
            ),
            // Line comments: doc boundaries, EOF, CR.
            ("//// x // c\n", Some(&[("//// x // c", 1)])),
            ("/// doc // c\n", Some(&[])),
            ("//! doc // c\n", Some(&[])),
            // `//!!` desugars to a doc attribute in the token stream.
            ("//!! x\n", Some(&[])),
            // So does `//!/`: every `//!` opener desugars.
            ("//!/ x\n", Some(&[])),
            ("//!x // c\n", Some(&[])),
            ("///x // c\n", Some(&[])),
            ("// c", Some(&[("// c", 1)])),
            ("// c\r\n// d\n", Some(&[("// c", 1), ("// d", 2)])),
            ("", Some(&[])),
            ("fn f() {}\n", Some(&[])),
            // Numbers are literals too.
            ("let x = 0x1F; // c\n", Some(&[("// c", 1)])),
        ];
        for (index, (text, expected)) in rows.iter().enumerate() {
            let result = collect_comments(text, "case.rs");
            match expected {
                None => assert!(result.is_err(), "row {index}: {text:?} lexed but must not"),
                Some(wanted) => {
                    let comments = result
                        .unwrap_or_else(|error| panic!("row {index}: {text:?} refused: {error}"));
                    let actual: Vec<(&str, usize)> = comments
                        .iter()
                        .map(|comment| (comment.text.as_str(), comment.line))
                        .collect();
                    assert_eq!(actual, *wanted, "row {index}: {text:?}");
                }
            }
        }
    }

    #[test]
    fn line_starts_mark_each_line() {
        assert_eq!(line_starts_of(""), vec![0]);
        assert_eq!(line_starts_of("a\nb\n"), vec![0, 2, 4]);
        assert_eq!(line_starts_of("\n\n"), vec![0, 1, 2]);
    }

    #[test]
    fn literal_ranges_drop_empty_spans() {
        // Call-site spans are empty; they must not become skip ranges.
        let mut stream = proc_macro2::TokenStream::new();
        stream.extend([TokenTree::Literal(proc_macro2::Literal::string("x"))]);
        assert!(literal_ranges(&stream, &[0]).is_empty());
        let stream: proc_macro2::TokenStream = "let s = \"a\";".parse().unwrap();
        assert_eq!(literal_ranges(&stream, &[0]), vec![(8, 11)]);
    }

    #[test]
    fn call_name_at_rejects_non_calls() {
        let flat_of = |text: &str| {
            text.parse::<proc_macro2::TokenStream>()
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>()
        };
        let flat = flat_of("foo ! (x)");
        assert_eq!(call_name_at(&flat, 2), Some("foo".to_owned()));
        // `=` is not `!`; `macro_rules` itself is never an invocation.
        let flat = flat_of("foo = (x)");
        assert_eq!(call_name_at(&flat, 2), None);
        let flat = flat_of("macro_rules ! (x)");
        assert_eq!(call_name_at(&flat, 2), None);
        // Too short to complete a call.
        let flat = flat_of("(x)");
        assert_eq!(call_name_at(&flat, 0), None);
    }

    #[test]
    fn doc_classification_matches_the_tokenizer() {
        // Every boundary the extractor can meet: doc only where the
        // tokenizer desugars (a doc verdict on plain text would drop the
        // comment from both comparisons).
        assert!(is_line_doc("/// x"));
        assert!(!is_line_doc("//// x"));
        assert!(!is_line_doc("// x"));
        assert!(is_line_doc("//! x"));
        assert!(is_line_doc("//!! x"));
        assert!(is_line_doc("//!/ x"));
        assert!(is_block_doc("/** x */"));
        assert!(!is_block_doc("/*** x */"));
        assert!(!is_block_doc("/**/"));
        assert!(!is_block_doc("/* x */"));
        assert!(is_block_doc("/*! x */"));
        assert!(is_block_doc("/*!*/"));
        assert!(is_block_doc("/*!/ x */"));
        assert!(!is_block_doc("/*// */"));
    }

    #[test]
    fn member_scans_include_header_stream() {
        // A method's scan input is its enclosing header plus its own
        // tokens: header paths, encoded strings and doctests all land
        // on the member.
        let collected = collect_file(
            "a.rs",
            "impl super::Row {\n    fn f() -> u32 {\n        1\n    }\n}\n",
        )
        .unwrap();
        assert_eq!(collected.items.len(), 1);
        assert!(collected.items[0].has_super_path);
        assert!(!collected.items[0].has_encoded_path);
        let collected = collect_file(
            "a.rs",
            "#[serde(with = \"super::as_str\")]\nimpl Row {\n    fn f() -> u32 {\n        1\n    }\n}\n",
        )
        .unwrap();
        assert!(collected.items[0].has_encoded_path);
        let collected = collect_file(
            "a.rs",
            "/// ```\n/// let x = 1;\n/// ```\nimpl Row {\n    fn f() -> u32 {\n        1\n    }\n}\n",
        )
        .unwrap();
        assert!(collected.items[0].pin.is_some());
        // A plain header contributes nothing.
        let collected = collect_file(
            "a.rs",
            "impl Row {\n    fn f() -> u32 {\n        1\n    }\n}\n",
        )
        .unwrap();
        assert!(!collected.items[0].has_super_path);
        assert!(!collected.items[0].has_encoded_path);
        assert!(collected.items[0].pin.is_none());
    }

    #[test]
    fn doc_desugar_reaches_macro_streams() {
        // The tokenizer desugars every doc comment into `#[doc]`
        // tokens, even inside macro token streams — so the token
        // fence scan (and item norms) see doc text everywhere.
        let stream: proc_macro2::TokenStream = "foo! {\n    /// ```\n    bar\n}\n".parse().unwrap();
        assert!(stream.to_string().contains("doc"));
        assert!(crate::scan::has_doc_fence_anywhere(&stream));
    }

    #[test]
    fn scan_block_runs_to_eof_when_unterminated() {
        // Unreachable through `collect_comments` (unterminated blocks do
        // not lex); pinned direct so the fallback stays total.
        assert_eq!(scan_block("/* x", 0), (4, "/* x"));
    }

    #[test]
    fn verify_comment_ranges_refuses_tampered_ranges() {
        // A range covering code re-lexes to different tokens.
        let text = "fn f() {}\n";
        let stream: proc_macro2::TokenStream = text.parse().unwrap();
        let error = verify_comment_ranges(text, &stream, &[(0, 2)], "t.rs").unwrap_err();
        assert!(error.to_string().contains("token drift"), "{error}");
        // A range splitting a literal breaks the re-lex.
        let text = "let s = \"a\"; // c\n";
        let stream: proc_macro2::TokenStream = text.parse().unwrap();
        let error = verify_comment_ranges(text, &stream, &[(10, 11)], "t.rs").unwrap_err();
        assert!(
            error.to_string().contains("comment extraction unverified"),
            "{error}"
        );
        // Honest ranges verify.
        let text = "fn f() {} // c\n";
        let stream: proc_macro2::TokenStream = text.parse().unwrap();
        verify_comment_ranges(text, &stream, &[(10, 14)], "t.rs").unwrap();
    }

    #[test]
    fn decl_and_inline_share_one_envelope() {
        let decl = collect_file("a.rs", "#[cfg(test)]\nmod tests;\n").unwrap();
        let inline = collect_file("a.rs", "#[cfg(test)]\nmod tests {\n    fn f() {}\n}\n").unwrap();
        let decl_env = &decl.items[0].norm;
        let inline_env = &inline.items[0].norm;
        assert_eq!(decl.items[0].kind, ItemKind::Mod);
        assert_eq!(inline.items[0].kind, ItemKind::Mod);
        assert_eq!(decl_env, inline_env);
    }

    #[test]
    fn bare_decl_records_path_values() {
        let collected = collect_file("a.rs", "#[path = \"b/c.rs\"]\nmod c;\n").unwrap();
        assert_eq!(collected.mod_decls.len(), 1);
        assert_eq!(
            collected.mod_decls[0].path_values,
            [Ok("b/c.rs".to_owned())]
        );
        assert!(!collected.mod_decls[0].has_other_attrs);
        let collected = collect_file("a.rs", "#[path = 1]\nmod c;\n").unwrap();
        assert_eq!(collected.mod_decls[0].path_values, [Err("non-string")]);
        let collected = collect_file("a.rs", "#[cfg(test)]\nmod c;\n").unwrap();
        assert!(collected.mod_decls[0].has_other_attrs);
    }

    #[test]
    fn vis_classification_folds_self_and_rejects_unknown_kinds() {
        let vis: syn::Visibility = syn::parse_str("pub(self)").unwrap();
        assert_eq!(vis_detail(&vis), VisDetail::Private);
        let vis: syn::Visibility = syn::parse_str("pub(super)").unwrap();
        assert_eq!(vis_detail(&vis), VisDetail::Super);
        let vis: syn::Visibility = syn::parse_str("pub(crate)").unwrap();
        assert_eq!(vis_detail(&vis), VisDetail::Crate);
        let vis: syn::Visibility = syn::parse_str("pub(in crate::engine)").unwrap();
        assert_eq!(
            vis_detail(&vis),
            VisDetail::InPath("crate :: engine".to_owned())
        );
        let vis: syn::Visibility = syn::parse_str("pub").unwrap();
        assert_eq!(vis_detail(&vis), VisDetail::Pub);
    }

    #[test]
    fn field_vis_follows_token_order() {
        let collected = collect_file(
            "a.rs",
            "pub struct S {\n    a: u32,\n    pub(crate) b: u32,\n}\n",
        )
        .unwrap();
        assert_eq!(
            collected.items[0].field_vis,
            vec![VisDetail::Private, VisDetail::Crate]
        );
        let collected = collect_file(
            "a.rs",
            "pub enum E {\n    V { pub(super) x: u32 },\n    W(u32),\n}\n",
        )
        .unwrap();
        assert_eq!(
            collected.items[0].field_vis,
            vec![VisDetail::Super, VisDetail::Private]
        );
        let collected = collect_file("a.rs", "pub union U {\n    a: u32,\n}\n").unwrap();
        assert_eq!(collected.items[0].field_vis, vec![VisDetail::Private]);
    }

    #[test]
    fn variant_vis_flag_marks_qualified_variant_fields() {
        let collected = collect_file(
            "a.rs",
            "pub enum E {\n    V { pub(super) x: u32 },\n    W(u32),\n}\n",
        )
        .unwrap();
        assert!(collected.items[0].has_variant_vis);
        let collected = collect_file("a.rs", "pub enum E {\n    V { x: u32 },\n}\n").unwrap();
        assert!(!collected.items[0].has_variant_vis);
        let collected = collect_file("a.rs", "pub union U {\n    pub(super) x: u32,\n}\n").unwrap();
        assert!(!collected.items[0].has_variant_vis);
        let collected = collect_file(
            "a.rs",
            "pub struct S;\n\nimpl S {\n    pub fn f(&self) -> u32 {\n        1\n    }\n}\n",
        )
        .unwrap();
        assert_eq!(collected.items[1].header_names, vec!["S".to_owned()]);
        let collected = collect_file(
            "a.rs",
            "pub struct S;\n\nimpl<T> Store<T> where T: Clone {\n}\n",
        )
        .unwrap();
        assert_eq!(
            collected.items[1].header_names,
            vec!["Store".to_owned(), "Clone".to_owned()]
        );
    }

    #[test]
    fn self_type_names_prefer_plain_segments() {
        let ty: syn::Type = syn::parse_str("&S").unwrap();
        assert_eq!(ty_simple_name(&ty), "S");
        let ty: syn::Type = syn::parse_str("<S as T>::Out").unwrap();
        let name = ty_simple_name(&ty);
        assert!(
            name.contains('S'),
            "qualified names keep the prefix: {name}"
        );
        assert_ne!(name, "Out");
    }

    #[test]
    fn pin_detection_names_module_path_include_and_doctest() {
        let collected =
            collect_file("a.rs", "fn f() -> &'static str {\n    module_path!()\n}\n").unwrap();
        assert_eq!(collected.items[0].pin, Some(PinReason::ModulePath));
        let collected = collect_file("a.rs", "fn f() {\n    include!(\"x\");\n}\n").unwrap();
        assert_eq!(
            collected.items[0].pin,
            Some(PinReason::Include("x".to_owned()))
        );
        let collected = collect_file(
            "src/a.rs",
            "fn f() -> &'static str {\n    include_str!(\"../x\")\n}\n",
        )
        .unwrap();
        assert_eq!(
            collected.items[0].pin,
            Some(PinReason::Include("x".to_owned()))
        );
        let collected =
            collect_file("a.rs", "/// ```\n/// let x = 1;\n/// ```\npub fn f() {}\n").unwrap();
        assert_eq!(collected.items[0].pin, Some(PinReason::Doctest));
        // The R16 root-relative form and lookalike identifiers do not pin.
        let collected = collect_file(
            "a.rs",
            "fn f() -> &'static str {\n    include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/x\"))\n}\n",
        )
        .unwrap();
        assert_eq!(collected.items[0].pin, None);
        let collected = collect_file("a.rs", "fn included() -> u32 {\n    1\n}\n").unwrap();
        assert_eq!(collected.items[0].pin, None);
    }

    #[test]
    fn pin_matrix_resolves_each_invocation_shape() {
        // (body, expected pin): every include spelling pins or moves on
        // its own argument shape; an unrelated `CARGO_MANIFEST_DIR`
        // elsewhere exempts nothing.
        let rows: &[(&str, Option<PinReason>)] = &[
            (
                "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/x\"))",
                None,
            ),
            (
                "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/x\",))",
                None,
            ),
            (
                "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/a\", \"/b\"))",
                None,
            ),
            ("include_str!(\"/abs/x.txt\")", None),
            (
                "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\")))",
                Some(PinReason::Include("(non-literal)".to_owned())),
            ),
            (
                "include_str!(concat!(env!(\"OTHER\"), \"/x\"))",
                Some(PinReason::Include("(non-literal)".to_owned())),
            ),
            (
                "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"x\"))",
                Some(PinReason::Include("(non-literal)".to_owned())),
            ),
            (
                "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/x\", 1))",
                Some(PinReason::Include("(non-literal)".to_owned())),
            ),
            (
                "include_str!(concat!{env!(\"CARGO_MANIFEST_DIR\"), \"/x\"})",
                Some(PinReason::Include("(non-literal)".to_owned())),
            ),
            // Single-failure R16 shapes: each pins on its own clause.
            (
                "include_str!(concot!(env!(\"CARGO_MANIFEST_DIR\"), \"/x\"))",
                Some(PinReason::Include("(non-literal)".to_owned())),
            ),
            (
                "include_str!(concat? (env!(\"CARGO_MANIFEST_DIR\"), \"/x\"))",
                Some(PinReason::Include("(non-literal)".to_owned())),
            ),
            (
                "include_str!(concat!(environ!(\"CARGO_MANIFEST_DIR\"), \"/x\"))",
                Some(PinReason::Include("(non-literal)".to_owned())),
            ),
            (
                "include_str!(concat!(env? (\"CARGO_MANIFEST_DIR\"), \"/x\"))",
                Some(PinReason::Include("(non-literal)".to_owned())),
            ),
            (
                "include_str!(concat!(env!{\"CARGO_MANIFEST_DIR\"}, \"/x\"))",
                Some(PinReason::Include("(non-literal)".to_owned())),
            ),
            (
                "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"); \"/x\"))",
                Some(PinReason::Include("(non-literal)".to_owned())),
            ),
            (
                "include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/x\"))",
                None,
            ),
            (
                "include_bytes!(\"x\")",
                Some(PinReason::Include("src/x".to_owned())),
            ),
            (
                "include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/x\"))",
                Some(PinReason::Include("(non-literal)".to_owned())),
            ),
            (
                "include!(\"/abs/x\")",
                Some(PinReason::Include("/abs/x".to_owned())),
            ),
            (
                "let _m = env!(\"CARGO_MANIFEST_DIR\"); include_str!(\"../x\")",
                Some(PinReason::Include("x".to_owned())),
            ),
            (
                "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/x\")); include_str!(\"y\")",
                Some(PinReason::Include("src/y".to_owned())),
            ),
        ];
        for (index, (body, expected)) in rows.iter().enumerate() {
            let source = format!("fn f() {{\n    {body}\n}}\n");
            let collected = collect_file("src/a.rs", &source).unwrap();
            assert_eq!(collected.items[0].pin, *expected, "row {index}: {body}");
        }
        // `include_str!` without a call is not an invocation.
        let collected = collect_file("src/a.rs", "fn include_str() {}\n").unwrap();
        assert_eq!(collected.items[0].pin, None);
        // A path-qualified `module_path!` still pins.
        let collected = collect_file("src/a.rs", "fn f() {\n    a::module_path!()\n}\n").unwrap();
        assert_eq!(collected.items[0].pin, Some(PinReason::ModulePath));
        // Fence-lookalikes outside doc attributes do not pin.
        let collected =
            collect_file("src/a.rs", "fn f() -> &'static str {\n    \"```\"\n}\n").unwrap();
        assert_eq!(collected.items[0].pin, None);
        let collected = collect_file("src/a.rs", "fn f() {}\n// ```\n").unwrap();
        assert_eq!(collected.items[0].pin, None);
        // An indented fence in a doc comment still pins.
        let collected = collect_file(
            "src/a.rs",
            "///     ```\n///     x\n///     ```\nfn f() {}\n",
        )
        .unwrap();
        assert_eq!(collected.items[0].pin, Some(PinReason::Doctest));
    }

    #[test]
    fn doc_attrs_refuse_unprovable_text() {
        // A computed doc value could hide a fence: refuse.
        let error =
            collect_file("a.rs", "#[doc = concat!(\"a\", \"b\")]\nfn f() {}\n").unwrap_err();
        assert!(error.to_string().contains("non-literal #[doc]"), "{error}");
        // List and meta forms carry no text; literal forms are readable.
        collect_file("a.rs", "#[doc(hidden)]\nfn f() {}\n").unwrap();
        collect_file("a.rs", "#[doc = \"plain\"]\nfn f() {}\n").unwrap();
        // An include in the value pins through the token walk instead.
        let collected =
            collect_file("a.rs", "#[doc = include_str!(\"x.md\")]\nfn f() {}\n").unwrap();
        assert_eq!(
            collected.items[0].pin,
            Some(PinReason::Include("x.md".to_owned()))
        );
    }

    #[test]
    fn file_macro_pins_but_line_macros_do_not() {
        let collected = collect_file("a.rs", "fn f() -> &'static str {\n    file!()\n}\n").unwrap();
        assert_eq!(collected.items[0].pin, Some(PinReason::FileMacro));
        // `line!` and `column!` are R13-exempt position markers.
        let collected =
            collect_file("a.rs", "fn f() -> u32 {\n    line!() + column!()\n}\n").unwrap();
        assert_eq!(collected.items[0].pin, None);
    }

    #[test]
    fn super_uses_cover_paths_and_encoded_literals() {
        let collected = collect_file(
            "a.rs",
            "fn f() -> u32 {\n    super::top() + super::deep::x\n}\n",
        )
        .unwrap();
        assert_eq!(collected.items[0].super_uses, vec!["top", "deep"]);
        // `pub(super)`, the facade glob and lookalike idents prove nothing.
        let collected = collect_file(
            "a.rs",
            "pub(super) fn f() -> u32 {\n    1\n}\nuse super::*;\nfn g() {\n    let super_x = 1;\n}\n",
        )
        .unwrap();
        assert!(collected.items[0].super_uses.is_empty());
        assert!(collected.items[1].super_uses.is_empty());
        assert!(collected.items[2].super_uses.is_empty());
        // A `serde(with)`-style encoded path counts.
        let collected =
            collect_file("a.rs", "#[serde(with = \"super::as_str\")]\nstruct S;\n").unwrap();
        assert_eq!(collected.items[0].super_uses, vec!["as_str"]);
        // Malformed or non-plain encodings do not count.
        for body in [
            "#[x = \"super::\"]\nstruct S;\n",
            "#[x = \"super::1a\"]\nstruct S;\n",
            "#[x = \"super::a-b\"]\nstruct S;\n",
            "#[x = r\"super::a\"]\nstruct S;\n",
            "fn super_() {}\n",
        ] {
            let collected = collect_file("a.rs", body).unwrap();
            assert!(
                collected.items[0].super_uses.is_empty(),
                "over-matched: {body:?} -> {:?}",
                collected.items[0].super_uses
            );
        }
    }

    #[test]
    fn super_path_at_rejects_turbofish() {
        // `super::<T>` does not parse as Rust, so the rejection is pinned
        // on token streams direct.
        let stream: proc_macro2::TokenStream = "super :: < T > :: f".parse().unwrap();
        let flat: Vec<TokenTree> = stream.into_iter().collect();
        assert_eq!(super_path_at(&flat, 0), None);
        let stream: proc_macro2::TokenStream = "super :: f".parse().unwrap();
        let flat: Vec<TokenTree> = stream.into_iter().collect();
        assert_eq!(super_path_at(&flat, 0), Some("f".to_owned()));
        let stream: proc_macro2::TokenStream = "super".parse().unwrap();
        let flat: Vec<TokenTree> = stream.into_iter().collect();
        assert_eq!(super_path_at(&flat, 0), None);
        // Single-failure separators: a spaced, wrong or trailing pair is
        // not `::`.
        for text in ["super : : f", "super ;: f", "super :; f"] {
            let stream: proc_macro2::TokenStream = text.parse().unwrap();
            let flat: Vec<TokenTree> = stream.into_iter().collect();
            assert_eq!(super_path_at(&flat, 0), None, "{text}");
        }
    }

    #[test]
    fn macro_def_and_call_are_distinguished() {
        let collected =
            collect_file("a.rs", "macro_rules! foo {\n    () => {};\n}\nfoo!(1);\n").unwrap();
        assert_eq!(collected.items.len(), 2);
        assert!(collected.items[0].is_macro_def);
        assert_eq!(collected.items[0].name, "foo");
        assert!(!collected.items[1].is_macro_def);
        assert_eq!(collected.items[1].name, "foo!");
    }

    #[test]
    fn verbatim_arms_refuse() {
        // `parse_file` never yields `Verbatim`, so these arms are driven
        // directly: unmodeled syntax refuses, never compares.
        let tokens: proc_macro2::TokenStream = "\"a  b\"".parse().unwrap();
        let mut collected = CollectedFile {
            rel: "a.rs".to_owned(),
            items: Vec::new(),
            comments: Vec::new(),
            mod_decls: Vec::new(),
            inner_attrs: Vec::new(),
        };
        let mut collector = Collector {
            collected: &mut collected,
            file: "a.rs".to_owned(),
            chain: Vec::new(),
            headers: Vec::new(),
        };
        let error = collector
            .items(&[syn::Item::Verbatim(tokens.clone())])
            .unwrap_err();
        assert!(error.to_string().contains("Verbatim"), "{error}");
        let mut block: syn::ItemImpl = syn::parse_str("impl S {}").unwrap();
        block.items = vec![syn::ImplItem::Verbatim(tokens.clone())];
        let error = collector.impl_block(&block).unwrap_err();
        assert!(error.to_string().contains("Verbatim"), "{error}");
        let foreign: syn::ItemForeignMod = syn::parse_str("extern \"C\" {}").unwrap();
        let mut foreign = foreign;
        foreign.items = vec![syn::ForeignItem::Verbatim(tokens.clone())];
        let error = collector.foreign_block(&foreign).unwrap_err();
        assert!(error.to_string().contains("Verbatim"), "{error}");
        let shape: syn::ItemTrait = syn::parse_str("pub trait T {}").unwrap();
        let mut shape = shape;
        shape.items = vec![syn::TraitItem::Verbatim(tokens)];
        let error = collector.trait_block(&shape).unwrap_err();
        assert!(error.to_string().contains("Verbatim"), "{error}");
    }
}
