// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Item and comment collection: one file's text becomes comparable records.
//!
//! [`collect_file`] parses a file with `syn` and produces every item with
//! its [`NormItem`] key material (kind, name, envelope chain, canonical
//! tokens), every non-doc comment ([`collect_comments`]), and every module
//! declaration ([`ModDecl`]). Anything the collector does not model refuses
//! with [`MoveError::Unsupported`]: a `Verbatim` node, a future `syn`
//! variant, or an inline module carrying inner attributes. There is no
//! skip path.

use quote::ToTokens;
use syn::spanned::Spanned;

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
/// `extern` and `trait` headers. Bodies are never part of a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeFrame {
    /// Which container this frame is.
    pub container: Container,
    /// Short name: the module, trait or self-type name; the ABI for extern.
    pub name: String,
    /// Canonical header tokens.
    pub canon: String,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinReason {
    /// The item calls `module_path!()`.
    ModulePath,
    /// The item uses `include!` or a non-root-relative `include_str!` /
    /// `include_bytes!`.
    Include,
    /// The item carries a fenced doctest.
    Doctest,
}

impl PinReason {
    /// Display word for violation details.
    pub fn word(self) -> &'static str {
        match self {
            PinReason::ModulePath => "module_path!",
            PinReason::Include => "include!",
            PinReason::Doctest => "doctest",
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
    /// Readable one-line form, filled for `use` items only.
    pub extra: String,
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
/// Line comments run from `//` to the end of the line; block comments nest.
/// Strings, character literals, byte strings and raw strings are skipped so
/// a `//` inside a literal is not a comment. Doc comments (`///`, `//!`,
/// `/**…*/`, `/*!…*/`) are excluded: they are attributes and part of the
/// item tokens. `////` and `/***…*/` are plain comments, as in rustc.
pub fn collect_comments(text: &str) -> Vec<Comment> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    let mut line = 1;
    while index < bytes.len() {
        let rest = &bytes[index..];
        if rest.starts_with(b"//") {
            let end = rest
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(bytes.len(), |offset| index + offset);
            let slice = &text[index..end];
            if !is_line_doc(slice) {
                out.push(Comment {
                    text: slice.strip_suffix('\r').unwrap_or(slice).to_owned(),
                    line,
                });
            }
            index = end;
        } else if rest.starts_with(b"/*") {
            let (end, slice) = scan_block(text, index);
            if !is_block_doc(slice) {
                out.push(Comment {
                    text: normalize_block(slice),
                    line,
                });
            }
            line += slice.bytes().filter(|byte| *byte == b'\n').count();
            index = end;
        } else if rest.starts_with(b"\"") {
            index = scan_string(bytes, index);
        } else if is_raw_string_start(rest) {
            let from = index;
            index = scan_raw_string(bytes, index);
            line += bytes[from..index]
                .iter()
                .filter(|byte| **byte == b'\n')
                .count();
        } else if rest[0] == b'\'' {
            index = scan_lifetime_or_char(bytes, index);
        } else {
            if rest[0] == b'\n' {
                line += 1;
            }
            index += 1;
        }
    }
    out
}

/// True for `///` / `//!` openers that rustc reads as doc comments.
fn is_line_doc(slice: &str) -> bool {
    let bytes = slice.as_bytes();
    if bytes.starts_with(b"///") {
        bytes.get(3) != Some(&b'/')
    } else if bytes.starts_with(b"//!") {
        !matches!(bytes.get(3), Some(b'!') | Some(b'/'))
    } else {
        false
    }
}

/// True for `/**` / `/*!` openers that rustc reads as doc comments.
fn is_block_doc(slice: &str) -> bool {
    let bytes = slice.as_bytes();
    if bytes.starts_with(b"/**") || bytes.starts_with(b"/*!") {
        !matches!(bytes.get(3), Some(b'*') | Some(b'/'))
    } else {
        false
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

/// Scan a `"` string starting at `start`, honouring backslash escapes.
/// A newline ends the scan at itself (only invalid input reaches it), so
/// the caller still counts the line.
fn scan_string(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'"' => return index + 1,
            b'\n' => return index,
            _ => index += 1,
        }
    }
    index
}

/// True when `rest` may open a raw string (`r"`, `br"`, `r#`, `br#`).
/// A lone `r` or `b` falls through: [`scan_raw_string`] advances one byte
/// when no quote follows the hashes.
fn is_raw_string_start(rest: &[u8]) -> bool {
    rest.starts_with(b"r\"")
        || rest.starts_with(b"br\"")
        || rest.first() == Some(&b'r') && rest.get(1) == Some(&b'#')
        || rest.starts_with(b"br#")
}

/// Scan a raw string starting at `start` (`r`, `br`, then `#`* then `"`).
fn scan_raw_string(bytes: &[u8], start: usize) -> usize {
    let mut index = start;
    if bytes[index] == b'b' {
        index += 1;
    }
    index += 1; // the `r`
    let mut hashes = 0;
    while bytes.get(index) == Some(&b'#') {
        hashes += 1;
        index += 1;
    }
    if bytes.get(index) != Some(&b'"') {
        return start + 1;
    }
    index += 1;
    while index < bytes.len() {
        if bytes[index] == b'"' && raw_close_is_terminator(bytes, index + 1, hashes) {
            return index + 1 + hashes;
        }
        index += 1;
    }
    index
}

/// True when a `"` at `at - 1` closes a raw string opened with `hashes`
/// hashes: any quote closes a hash-less string, otherwise the quote must
/// be followed by exactly the opening count (a longer run belongs to a
/// longer opener, not to this one).
fn raw_close_is_terminator(bytes: &[u8], at: usize, hashes: usize) -> bool {
    if hashes == 0 {
        return true;
    }
    bytes
        .get(at..at + hashes)
        .is_some_and(|run| run.iter().all(|byte| *byte == b'#'))
        && bytes.get(at + hashes) != Some(&b'#')
}

/// One module declaration (`mod name;`, without a body).
#[derive(Debug, Clone)]
pub struct ModDecl {
    /// Declared module name.
    pub name: String,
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
    let mut collected = CollectedFile {
        rel: rel.to_owned(),
        items: Vec::new(),
        comments: collect_comments(text),
        mod_decls: Vec::new(),
    };
    let mut collector = Collector {
        collected: &mut collected,
        file: rel.to_owned(),
        chain: Vec::new(),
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
    ) {
        let is_test = attrs.iter().any(|attr| attr.path().is_ident("test"));
        let pin = pin_reason(&norm);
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
            extra: String::new(),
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
        let norm = inner_attrs_canon(attrs);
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
        let norm = mod_envelope_canon(&envelope);
        let line = item.span().start().line;
        let end_line = item.span().end().line;
        if item.content.is_none() {
            let mut bare_item = envelope.clone();
            bare_item.attrs.retain(|attr| !attr.path().is_ident("path"));
            self.collected.mod_decls.push(ModDecl {
                name: name.clone(),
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
            VisDetail::Private,
            Vec::new(),
            &item.attrs,
            vis_text(&item.vis),
            line,
            end_line,
        );
        if let Some((_, content)) = &item.content {
            self.chain.push(EnvelopeFrame {
                container: Container::Mod,
                name,
                canon: mod_envelope_canon(&envelope),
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
                    let norm = canon_item(item_use);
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
                    );
                    if let Some(last) = self.collected.items.last_mut() {
                        last.extra = item_use.to_token_stream().to_string();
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
                    );
                    if let Some(last) = self.collected.items.last_mut() {
                        last.field_vis = enum_field_vis(item);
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
                    let norm = canon_item(item);
                    let line = item.span().start().line;
                    let end_line = item.span().end().line;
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
        let header = canon_item(&headless);
        let line = item.span().start().line;
        let end_line = item.span().end().line;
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
            );
            return Ok(());
        }
        let owner = ty_simple_name(&item.self_ty);
        self.chain.push(EnvelopeFrame {
            container: Container::Impl,
            name: owner.clone(),
            canon: header,
        });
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
                    );
                }
                syn::ImplItem::Macro(associated) => {
                    let norm = canon_item(associated);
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
        self.chain.pop();
        Ok(())
    }

    /// One entry per trait member under the trait header frame, plus one
    /// `trait` entry for an empty trait. Trait members carry no
    /// visibility, so their norm and bare forms are equal.
    fn trait_block(&mut self, item: &syn::ItemTrait) -> Result<(), MoveError> {
        let mut headless = item.clone();
        headless.items = Vec::new();
        let header = canon_item(&headless);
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
            );
            return Ok(());
        }
        let owner = item.ident.to_string();
        self.chain.push(EnvelopeFrame {
            container: Container::Trait,
            name: owner.clone(),
            canon: header,
        });
        for member in &item.items {
            match member {
                syn::TraitItem::Fn(method) => {
                    let norm = canon_item(method);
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
                    );
                }
                syn::TraitItem::Const(associated) => {
                    let norm = canon_item(associated);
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
                    );
                }
                syn::TraitItem::Type(associated) => {
                    let norm = canon_item(associated);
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
                    );
                }
                syn::TraitItem::Macro(associated) => {
                    let norm = canon_item(associated);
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
        Ok(())
    }

    /// One entry per foreign item under the extern header frame, plus one
    /// `extern` entry for an empty block.
    fn foreign_block(&mut self, item: &syn::ItemForeignMod) -> Result<(), MoveError> {
        let mut headless = item.clone();
        headless.items = Vec::new();
        let header = canon_item(&headless);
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
            );
            return Ok(());
        }
        self.chain.push(EnvelopeFrame {
            container: Container::Extern,
            name: extern_block_name(item),
            canon: header,
        });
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
                    );
                }
                syn::ForeignItem::Macro(foreign) => {
                    let norm = canon_item(foreign);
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

/// Envelope canon of a body-less `mod` item with the trailing `;`
/// stripped, so declarations and inline modules with the same attributes,
/// visibility and name share one envelope.
fn mod_envelope_canon(envelope: &syn::ItemMod) -> String {
    debug_assert!(envelope.content.is_none());
    let mut stream = envelope.to_token_stream();
    strip_trailing_semi(&mut stream);
    canon_tokens(&stream)
}

/// Drop one trailing `;` token from `stream`, if present.
fn strip_trailing_semi(stream: &mut proc_macro2::TokenStream) {
    let mut trees: Vec<proc_macro2::TokenTree> = stream.clone().into_iter().collect();
    let trailing_semi =
        matches!(trees.last(), Some(proc_macro2::TokenTree::Punct(semi)) if semi.as_char() == ';');
    if trailing_semi {
        trees.pop();
        *stream = trees.into_iter().collect();
    }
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

/// The pin reason for canonical tokens, if the item must not change files:
/// a `module_path!` call, an `include!` / non-root-relative `include_str!`
/// / `include_bytes!` call, or a fenced doctest. Matching runs on canon
/// parts (`i:module_path` followed by `p:!`), never on substrings, so an
/// identifier that merely contains `include` does not pin.
fn pin_reason(norm: &str) -> Option<PinReason> {
    // A `concat!(env!("CARGO_MANIFEST_DIR"), …)` include is the R16
    // root-relative form: it may move.
    const MANIFEST: &str = "CARGO_MANIFEST_DIR";
    // `name!(…)` lexes the `!` as Alone: a group, not punctuation, follows.
    const BANG: &str = "p:!a";
    let parts: Vec<&str> = norm.split('\x1f').collect();
    let mut index = 0;
    while index + 1 < parts.len() {
        if parts[index + 1] == BANG
            && matches!(
                parts[index],
                "i:module_path" | "i:include" | "i:include_str" | "i:include_bytes"
            )
        {
            let reason = if parts[index] == "i:module_path" {
                PinReason::ModulePath
            } else {
                PinReason::Include
            };
            if reason == PinReason::ModulePath || !norm.contains(MANIFEST) {
                return Some(reason);
            }
        }
        index += 1;
    }
    if norm.contains("```") {
        return Some(PinReason::Doctest);
    }
    None
}

fn path_text(path: &syn::Path) -> String {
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
fn impl_block_name(item: &syn::ItemImpl) -> String {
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
fn extern_block_name(item: &syn::ItemForeignMod) -> String {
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

/// Scan a `'…'` character literal starting at the quote.
fn scan_char(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    if bytes.get(index) == Some(&b'\\') {
        index += 1;
        // Skip the escaped character or `\u{…}` payload.
        if bytes.get(index) == Some(&b'u') {
            while index < bytes.len() && bytes[index] != b'\'' && bytes[index] != b'\n' {
                index += 1;
            }
        } else {
            index += 1;
        }
    } else {
        index += 1;
    }
    if bytes.get(index) == Some(&b'\'') {
        index + 1
    } else {
        start + 1
    }
}

/// Scan a lifetime (`'a`) or character literal (`'x'`) starting at the
/// quote. A quote begins a character literal exactly when the next
/// character is a backslash or is followed by a closing quote.
fn scan_lifetime_or_char(bytes: &[u8], start: usize) -> usize {
    let next = bytes.get(start + 1).copied();
    let after = bytes.get(start + 2).copied();
    let is_char = match next {
        Some(b'\\') => true,
        Some(byte) if byte != b'\'' && byte != b'\n' && byte != b'\r' => after == Some(b'\''),
        _ => false,
    };
    if is_char {
        scan_char(bytes, start)
    } else {
        let mut index = start + 1;
        while index < bytes.len() && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
        {
            index += 1;
        }
        index.max(start + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The comment lexer over tricky inputs: escapes, raw strings with
    /// interior quotes, lifetimes against characters, byte forms, nesting,
    /// doc boundaries, unterminated input and exact line numbers. Rows
    /// marked INVALID are not valid Rust (the parser rejects the file
    /// first); the lexer must still terminate deterministically there.
    #[test]
    fn lexer_table() {
        let rows: &[(&str, &[(&str, usize)])] = &[
            (
                "fn f<'a>(x: &'a str) -> &'static str {\n    let s = \"// not /* a\";\n    let c = '/';\n    let b = b'\"';\n    \"// comment\"\n}\n// real\n",
                &[("// real", 7)],
            ),
            (
                "fn f() -> &'static str {\n    r#\"// x\"#\n}\n/* real */\n",
                &[("/* real */", 4)],
            ),
            ("fn f() -> &'static str {\n    br##\"a\"#b\"##\n}\n", &[]),
            (
                "/// doc\n//! inner\n/** doc */\n/*! doc */\n/* a /* b */ c */\n//// plain\n/*** plain */\n",
                &[
                    ("/* a /* b */ c */", 5),
                    ("//// plain", 6),
                    ("/*** plain */", 7),
                ],
            ),
            (
                "/* multi\n       line\n\t tab */\n",
                &[("/* multi\nline\ntab */", 1)],
            ),
            (
                "/* a\nb */\nfn f() {\n    let s = \"x\";\n}\n// here\n",
                &[("/* a\nb */", 1), ("// here", 6)],
            ),
            // Strings: escapes, adjacency, newline (INVALID), EOF.
            ("let s = \"a\\\"b\"; // c\n", &[("// c", 1)]),
            ("let s = \"a\\\\b\"; // c\n", &[("// c", 1)]),
            ("\"abc\n// c\ndef\"\n", &[("// c", 2)]),
            ("\"abc", &[]),
            ("\"\"; // c\n", &[("// c", 1)]),
            ("\"a\" \"b\"; // c\n", &[("// c", 1)]),
            ("\"/*\"; // c\n", &[("// c", 1)]),
            // Characters and lifetimes.
            ("let c = '\\''; // c2\n", &[("// c2", 1)]),
            ("let c = '\\x41'; // c\n", &[("// c", 1)]),
            ("let c = '\"'; // c\n", &[("// c", 1)]),
            ("fn f<'_>(x: &'_ u8) // c\n", &[("// c", 1)]),
            ("let x = ''; // c\n", &[("// c", 1)]),
            ("'", &[]),
            ("'a", &[]),
            ("let x = 'ab'; // c\n", &[("// c", 1)]),
            ("'static // c\n", &[("// c", 1)]),
            ("'_ // c\n", &[("// c", 1)]),
            ("'a1_b2 // c\n", &[("// c", 1)]),
            ("'rr\"a\\\"b\" // c\n", &[("// c", 1)]),
            ("'a'; // c\n", &[("// c", 1)]),
            ("\"'a'\"; // c\n", &[("// c", 1)]),
            // Byte forms (lexed through re-dispatch, without a prefix arm).
            ("let b = b'x'; // c\n", &[("// c", 1)]),
            ("let b = b'\\n'; // c\n", &[("// c", 1)]),
            ("let b = b\"a//b\"; // c\n", &[("// c", 1)]),
            ("let b = br\"a//b\"; // c\n", &[("// c", 1)]),
            ("b'a // c\n", &[("// c", 1)]),
            ("xb'a' // c\n", &[("// c", 1)]),
            // Raw strings: hashes, interior quotes, near-miss closers.
            ("let s = r\"\"; // c\n", &[("// c", 1)]),
            ("let s = r\"a//b\"; // c\n", &[("// c", 1)]),
            ("let s = r#\"a//b\"#; // c\n", &[("// c", 1)]),
            ("let s = r#\"a\"b\"#; // c\n", &[("// c", 1)]),
            ("let s = r##\"a\"#b\"##; // c\n", &[("// c", 1)]),
            ("let s = r#\"a\"##b\"#; // c\n", &[("// c", 1)]),
            ("foo!(r\"a\"#); // c\n", &[("// c", 1)]),
            ("r#; // c\n", &[("// c", 1)]),
            ("r; // c\n", &[("// c", 1)]),
            ("br; // c\n", &[("// c", 1)]),
            ("let s = r\"abc", &[]),
            ("let s = br##\"a", &[]),
            ("return x; // c\n", &[("// c", 1)]),
            ("1#\"a\" // c\n", &[("// c", 1)]),
            ("let s = r\"a\nb\";\n// c\n", &[("// c", 3)]),
            ("'\n'; // c\n", &[("// c", 2)]),
            // Blocks: nesting, termination, doc boundaries.
            (
                "/* a /* b */ c */ // d\n",
                &[("/* a /* b */ c */", 1), ("// d", 1)],
            ),
            ("/* unterminated", &[("/* unterminated", 1)]),
            ("/*/", &[("/*/", 1)]),
            ("/**/ // c\n", &[("/**/", 1), ("// c", 1)]),
            ("/***a*/ // c\n", &[("/***a*/", 1), ("// c", 1)]),
            ("/***/ // c\n", &[("/***/", 1), ("// c", 1)]),
            ("/*!*/ // c\n", &[("/*!*/", 1), ("// c", 1)]),
            ("/** doc */ // c\n", &[("// c", 1)]),
            ("/*! doc */ // c\n", &[("// c", 1)]),
            (
                "/* \"a\" 'b' */ // c\n",
                &[("/* \"a\" 'b' */", 1), ("// c", 1)],
            ),
            // Line comments: doc boundaries, EOF, CR.
            ("//// x // c\n", &[("//// x // c", 1)]),
            ("/// doc // c\n", &[]),
            ("//! doc // c\n", &[]),
            ("//!! x\n", &[("//!! x", 1)]),
            ("//!/ x\n", &[("//!/ x", 1)]),
            ("//!x // c\n", &[]),
            ("///x // c\n", &[]),
            ("// c", &[("// c", 1)]),
            ("// c\r\n// d\n", &[("// c", 1), ("// d", 2)]),
            ("", &[]),
            ("fn f() {}\n", &[]),
            // INVALID: comment-like text inside a char escape span.
            ("let x = '\\u{ // x }'; // real\n", &[("// real", 1)]),
        ];
        for (index, (text, expected)) in rows.iter().enumerate() {
            let comments = collect_comments(text);
            let actual: Vec<(&str, usize)> = comments
                .iter()
                .map(|comment| (comment.text.as_str(), comment.line))
                .collect();
            assert_eq!(actual, *expected, "row {index}: {text:?}");
        }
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
        assert_eq!(collected.items[0].pin, Some(PinReason::Include));
        let collected = collect_file(
            "a.rs",
            "fn f() -> &'static str {\n    include_str!(\"x\")\n}\n",
        )
        .unwrap();
        assert_eq!(collected.items[0].pin, Some(PinReason::Include));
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
        };
        let mut collector = Collector {
            collected: &mut collected,
            file: "a.rs".to_owned(),
            chain: Vec::new(),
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
