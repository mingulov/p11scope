//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! cutscan library: syn-based syntax queries for `scripts/dev/cut-items.py`.
//!
//! The cutter needs exact item spans and R7 visibility rewrites. Doing
//! that with regular expressions corrupts string literals, misses raw
//! strings, and mistakes nested functions for methods, so all syntax
//! decisions live here, on top of `syn`. This binary answers three
//! stateless queries as JSON; the Python side keeps recipe parsing,
//! file assembly and root rewriting, which are pure text operations.
//!
//! - `cutscan items <file>`: every top-level item with its span.
//! - `cutscan members <file> <start> <end>`: members of the block
//!   starting at `<start>` (`impl`, `trait` or inline `mod`).
//! - `cutscan widen <file> <pub-super-to> <span...>`: R7 visibility
//!   edits for moved spans (`start:end`, 1-based, inclusive).
//! - `cutscan check <file> <span...>`: span-boundary validation only.
//! - `cutscan mods <file>`: file-backed `mod` declarations.
//! - `cutscan depcheck <source-root> <crate-root> <depinfo> [--cfg NAME]...`:
//!   cross-check the naive resolver file set for a crate against rustc
//!   dep-info EXACTLY (typed refusal naming every unexplained file).
//!
//! Spans include leading trivia (doc comments, attributes, `//` and
//! `/* */` comment lines directly above, blank separators excluded).
//! A freestanding `/* */` block is not trivia the cutter moves: it
//! stays behind while the item span stays exact. Line numbers are
//! 1-based; edit columns are 0-based UTF-8 byte offsets for slicing.
//!
//! Anything unrecognized fails closed with a message on stderr and a
//! nonzero exit: unparseable files, spans cutting through an item, an
//! unknown member container, a multi-line visibility qualifier.

pub mod mods;

use std::path::Path;

use quote::ToTokens;
use serde::Serialize;
use syn::spanned::Spanned;

/// One syntactic unit: item or member.
#[derive(Serialize, Clone, Debug)]
pub struct Unit {
    pub start: u32,
    pub end: u32,
    pub kind: String,
    pub name: String,
    pub vis: String,
    pub cfg: Vec<String>,
    pub first: String,
}

/// One single-line visibility rewrite.
#[derive(Serialize, Clone, Debug)]
pub struct Edit {
    pub line: u32,
    pub start: u32,
    pub end: u32,
    pub old: String,
    pub new: String,
    pub item: String,
}

/// Parsed file plus its lines for trivia walks.
struct SourceFile {
    lines: Vec<String>,
    file: syn::File,
}

impl SourceFile {
    fn parse(path: &str) -> Result<SourceFile, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read {path}: {error}"))?;
        let file: syn::File =
            syn::parse_file(&text).map_err(|error| format!("cannot parse {path}: {error}"))?;
        let lines: Vec<String> = text.split('\n').map(str::to_string).collect();
        Ok(SourceFile { lines, file })
    }

    /// File-header end (exclusive, 0-based): leading `//!`, `#![...]`
    /// and blank lines never belong to the first item.
    fn header_end(&self) -> usize {
        let mut end = 0;
        for line in &self.lines {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("//!") || trimmed.starts_with("#!") {
                end += 1;
            } else {
                break;
            }
        }
        end
    }

    /// Walk up over trivia (blank, attribute, comment-only lines) from
    /// a 1-based item start; returns the 1-based trivia start. Leading
    /// blanks of the run are separators and stay behind.
    fn trivia_start(&self, item_start: usize, floor: usize) -> usize {
        let mut first = item_start;
        while first > floor + 1 && is_trivia_line(&self.lines[first - 2]) {
            first -= 1;
        }
        while first < item_start && self.lines[first - 1].trim().is_empty() {
            first += 1;
        }
        first
    }
}

/// True for blank lines, attribute lines and comment-only lines. A
/// `/*`- or `*`-led line only counts when no code follows the comment
/// close on the same line.
fn is_trivia_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("#[") {
        return true;
    }
    if trimmed.starts_with("//") {
        return true;
    }
    for marker in ["/*", "*"] {
        if let Some(rest) = trimmed.strip_prefix(marker) {
            return match rest.find("*/") {
                None => true,
                Some(close) => rest[close + 2..].trim().is_empty(),
            };
        }
    }
    if let Some(rest) = trimmed.strip_prefix("*/") {
        return rest.trim().is_empty();
    }
    trimmed == "*/"
}

/// Cross-check the naive resolver file set for the crate rooted at
/// `crate_root` (relative to `source_root`) against the dep-info file
/// at `depinfo_path` EXACTLY. `active_cfgs` states the dep-info unit's
/// cfg universe for pruning (e.g. `test` for a lib-test unit);
/// `out_dirs` are the unit's supplied OUT_DIR candidates for
/// `concat!(env!("OUT_DIR"), ...)` targets (typed provenance);
/// `allow` authorizes data-only mappings by site (every data row
/// must fire). Returns the mapped file count; any unexplained entry
/// (either side, any extension) is a typed refusal naming the file.
pub fn depcheck(
    source_root: &str,
    crate_root: &str,
    depinfo_path: &str,
    active_cfgs: &[String],
    out_dirs: &[std::path::PathBuf],
    allow: &mods::Allowlist,
) -> Result<usize, String> {
    let text = std::fs::read_to_string(depinfo_path)
        .map_err(|error| format!("cannot read {depinfo_path}: {error}"))?;
    let is_active = |flag: &str| active_cfgs.iter().any(|active| active == flag);
    mods::depcheck(
        Path::new(source_root),
        crate_root,
        &text,
        &is_active,
        out_dirs,
        allow,
    )
}

/// Every top-level item of a file with its span.
pub fn items(path: &str) -> Result<Vec<Unit>, String> {
    let source = SourceFile::parse(path)?;
    let header_end = source.header_end();
    let mut items = Vec::new();
    for item in &source.file.items {
        items.push(describe_item(&source, item, header_end)?);
    }
    Ok(items)
}

/// Members of the `impl`/`trait`/inline-`mod` block spanning `start`-`end`.
pub fn members(path: &str, start: u32, end: u32) -> Result<Vec<Unit>, String> {
    let source = SourceFile::parse(path)?;
    let mut found = None;
    for item in &source.file.items {
        let (item_start, item_end) = span_lines(item);
        if item_start == start && item_end == end {
            found = Some(item);
            break;
        }
    }
    let Some(item) = found else {
        return Err(format!("no top-level item spans exactly {start}-{end}"));
    };
    let members = match item {
        syn::Item::Impl(block) => block
            .items
            .iter()
            .map(|member| describe_impl_member(&source, member))
            .collect::<Result<Vec<_>, _>>()?,
        syn::Item::Trait(block) => block
            .items
            .iter()
            .map(|member| describe_trait_member(&source, member))
            .collect::<Result<Vec<_>, _>>()?,
        syn::Item::Mod(module) => {
            let (_, content) = module.content.as_ref().ok_or_else(|| {
                format!(
                    "`mod {}` at line {start} is a declaration, not a block",
                    module.ident
                )
            })?;
            content
                .iter()
                .map(|member| describe_nested_item(&source, member))
                .collect::<Result<Vec<_>, _>>()?
        }
        other => {
            return Err(format!(
                "members() supports impl/trait/mod blocks, not {}",
                item_kind(other).unwrap_or("?")
            ));
        }
    };
    let _ = end;
    Ok(members)
}

/// 1-based inclusive span lines of an item.
fn span_lines(item: &syn::Item) -> (u32, u32) {
    let span = item.span();
    (span.start().line as u32, span.end().line as u32)
}

/// Render a visibility the way the cutter reports it.
fn render_vis(vis: &syn::Visibility) -> String {
    match vis {
        syn::Visibility::Inherited => "-".to_string(),
        syn::Visibility::Public(_) => "pub".to_string(),
        syn::Visibility::Restricted(restricted) => {
            if restricted.in_token.is_none() {
                format!("pub({})", compact_tokens(&restricted.path))
            } else {
                format!("pub(in {})", compact_tokens(&restricted.path))
            }
        }
    }
}

/// Tokens on one line, single-spaced, `::` tightened.
fn compact_tokens(tokens: &impl ToTokens) -> String {
    tokens
        .to_token_stream()
        .to_string()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(" :: ", "::")
        .replace(" ::", "::")
        .replace(":: ", "::")
}

/// `#[cfg(...)]` attribute texts of an item, spacing normalized.
fn cfg_attrs(attrs: &[syn::Attribute]) -> Vec<String> {
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg"))
        .map(|attr| {
            let inner = compact_tokens(&attr.meta)
                .replace("( ", "(")
                .replace(" )", ")")
                .replace(" (", "(")
                .replace(" ,", ",")
                .replace(", ", ",");
            format!("#[{inner}]")
        })
        .collect()
}

/// Kind tag for an item; macro definitions keep their historical tag.
fn item_kind(item: &syn::Item) -> Result<&'static str, String> {
    match item {
        syn::Item::Fn(_) => Ok("fn"),
        syn::Item::Struct(_) => Ok("struct"),
        syn::Item::Enum(_) => Ok("enum"),
        syn::Item::Union(_) => Ok("union"),
        syn::Item::Impl(_) => Ok("impl"),
        syn::Item::Trait(_) => Ok("trait"),
        syn::Item::Mod(_) => Ok("mod"),
        syn::Item::Use(_) => Ok("use"),
        syn::Item::Const(_) => Ok("const"),
        syn::Item::Static(_) => Ok("static"),
        syn::Item::Type(_) => Ok("type"),
        syn::Item::ForeignMod(_) => Ok("extern"),
        syn::Item::ExternCrate(_) => Ok("externcrate"),
        syn::Item::Macro(item) => {
            if item.mac.path.is_ident("macro_rules") {
                Ok("macro_rules")
            } else {
                Ok("macro")
            }
        }
        syn::Item::Verbatim(_) => Err("unparsed item (syn Verbatim)".to_string()),
        _ => Err("unknown item shape".to_string()),
    }
}

/// Display name for an item (informational; spans are authoritative).
fn item_name(item: &syn::Item) -> String {
    match item {
        syn::Item::Fn(item) => item.sig.ident.to_string(),
        syn::Item::Struct(item) => item.ident.to_string(),
        syn::Item::Enum(item) => item.ident.to_string(),
        syn::Item::Union(item) => item.ident.to_string(),
        syn::Item::Trait(item) => item.ident.to_string(),
        syn::Item::Mod(item) => item.ident.to_string(),
        syn::Item::Const(item) => item.ident.to_string(),
        syn::Item::Static(item) => item.ident.to_string(),
        syn::Item::Type(item) => item.ident.to_string(),
        syn::Item::ExternCrate(item) => item.ident.to_string(),
        syn::Item::Impl(item) => {
            let target = compact_tokens(&item.self_ty);
            match &item.trait_ {
                None => target,
                Some((_, path, _)) => format!("{} for {}", compact_tokens(path), target),
            }
        }
        syn::Item::Use(item) => compact_tokens(&item.tree).chars().take(60).collect(),
        syn::Item::ForeignMod(item) => compact_tokens(&item.abi),
        syn::Item::Macro(item) => item
            .ident
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| compact_tokens(&item.mac.path)),
        syn::Item::Verbatim(_) => String::new(),
        _ => String::new(),
    }
}

/// Visibility of an item; blocks without one report private.
fn item_vis(item: &syn::Item) -> String {
    match item {
        syn::Item::Fn(item) => render_vis(&item.vis),
        syn::Item::Struct(item) => render_vis(&item.vis),
        syn::Item::Enum(item) => render_vis(&item.vis),
        syn::Item::Union(item) => render_vis(&item.vis),
        syn::Item::Trait(item) => render_vis(&item.vis),
        syn::Item::Mod(item) => render_vis(&item.vis),
        syn::Item::Use(item) => render_vis(&item.vis),
        syn::Item::Const(item) => render_vis(&item.vis),
        syn::Item::Static(item) => render_vis(&item.vis),
        syn::Item::Type(item) => render_vis(&item.vis),
        syn::Item::ExternCrate(item) => render_vis(&item.vis),
        syn::Item::Impl(_)
        | syn::Item::ForeignMod(_)
        | syn::Item::Macro(_)
        | syn::Item::Verbatim(_) => "-".to_string(),
        _ => "-".to_string(),
    }
}

/// Outer attributes of an item (empty for blocks without any).
fn item_attrs(item: &syn::Item) -> Vec<syn::Attribute> {
    match item {
        syn::Item::Fn(item) => item.attrs.clone(),
        syn::Item::Struct(item) => item.attrs.clone(),
        syn::Item::Enum(item) => item.attrs.clone(),
        syn::Item::Union(item) => item.attrs.clone(),
        syn::Item::Trait(item) => item.attrs.clone(),
        syn::Item::Mod(item) => item.attrs.clone(),
        syn::Item::Use(item) => item.attrs.clone(),
        syn::Item::Const(item) => item.attrs.clone(),
        syn::Item::Static(item) => item.attrs.clone(),
        syn::Item::Type(item) => item.attrs.clone(),
        syn::Item::Impl(item) => item.attrs.clone(),
        syn::Item::ForeignMod(item) => item.attrs.clone(),
        syn::Item::ExternCrate(item) => item.attrs.clone(),
        syn::Item::Macro(item) => item.attrs.clone(),
        syn::Item::Verbatim(_) => Vec::new(),
        _ => Vec::new(),
    }
}

/// First source line of a span, trimmed and truncated.
fn first_line(source: &SourceFile, line: u32) -> String {
    source
        .lines
        .get(line.saturating_sub(1) as usize)
        .map(|text| text.trim().chars().take(100).collect())
        .unwrap_or_default()
}

fn describe_item(source: &SourceFile, item: &syn::Item, header_end: usize) -> Result<Unit, String> {
    let (start, end) = span_lines(item);
    let attrs = item_attrs(item);
    let start = source.trivia_start(attr_span_start(&attrs, start as usize), header_end) as u32;
    Ok(Unit {
        start,
        end,
        kind: item_kind(item)?.to_string(),
        name: item_name(item),
        vis: item_vis(item),
        cfg: cfg_attrs(&attrs),
        first: first_line(source, start),
    })
}

/// Earliest line of an item's attributes and span (attributes first).
fn attr_span_start(attrs: &[syn::Attribute], span_start: usize) -> usize {
    let mut top = span_start;
    for attr in attrs {
        top = top.min(attr.span().start().line);
    }
    top
}

fn describe_impl_member(source: &SourceFile, member: &syn::ImplItem) -> Result<Unit, String> {
    let (kind, name, vis, attrs, span) = match member {
        syn::ImplItem::Fn(item) => (
            "fn",
            item.sig.ident.to_string(),
            render_vis(&item.vis),
            item.attrs.clone(),
            item.span(),
        ),
        syn::ImplItem::Const(item) => (
            "const",
            item.ident.to_string(),
            render_vis(&item.vis),
            item.attrs.clone(),
            item.span(),
        ),
        syn::ImplItem::Type(item) => (
            "type",
            item.ident.to_string(),
            render_vis(&item.vis),
            item.attrs.clone(),
            item.span(),
        ),
        syn::ImplItem::Macro(item) => (
            "macro",
            compact_tokens(&item.mac.path),
            "-".to_string(),
            item.attrs.clone(),
            item.span(),
        ),
        syn::ImplItem::Verbatim(_) => return Err("unparsed impl member".to_string()),
        _ => return Err("unknown impl member shape".to_string()),
    };
    Ok(describe_member_span(source, span, kind, name, vis, attrs))
}

fn describe_trait_member(source: &SourceFile, member: &syn::TraitItem) -> Result<Unit, String> {
    let (kind, name, attrs, span) = match member {
        syn::TraitItem::Fn(item) => (
            "fn",
            item.sig.ident.to_string(),
            item.attrs.clone(),
            item.span(),
        ),
        syn::TraitItem::Const(item) => (
            "const",
            item.ident.to_string(),
            item.attrs.clone(),
            item.span(),
        ),
        syn::TraitItem::Type(item) => (
            "type",
            item.ident.to_string(),
            item.attrs.clone(),
            item.span(),
        ),
        syn::TraitItem::Macro(item) => (
            "macro",
            compact_tokens(&item.mac.path),
            item.attrs.clone(),
            item.span(),
        ),
        syn::TraitItem::Verbatim(_) => return Err("unparsed trait member".to_string()),
        _ => return Err("unknown trait member shape".to_string()),
    };
    Ok(describe_member_span(
        source,
        span,
        kind,
        name,
        "-".to_string(),
        attrs,
    ))
}

fn describe_nested_item(source: &SourceFile, item: &syn::Item) -> Result<Unit, String> {
    let (start, end) = span_lines(item);
    let attrs = item_attrs(item);
    // Nested items share the file header floor of 0: trivia never
    // crosses the enclosing block open because that line is code.
    let start = source.trivia_start(attr_span_start(&attrs, start as usize), 0) as u32;
    Ok(Unit {
        start,
        end,
        kind: item_kind(item)?.to_string(),
        name: item_name(item),
        vis: item_vis(item),
        cfg: cfg_attrs(&attrs),
        first: first_line(source, start),
    })
}

fn describe_member_span(
    source: &SourceFile,
    span: proc_macro2::Span,
    kind: &str,
    name: String,
    vis: String,
    attrs: Vec<syn::Attribute>,
) -> Unit {
    let start = source.trivia_start(attr_span_start(&attrs, span.start().line), 0) as u32;
    let end = span.end().line as u32;
    Unit {
        start,
        end,
        kind: kind.to_string(),
        name,
        vis,
        cfg: cfg_attrs(&attrs),
        first: first_line(source, start),
    }
}

/// A widening under construction: (line, start, end, old, item label).
type SiteBuild = Result<Option<(u32, u32, u32, String, String)>, String>;

/// A requested span: 1-based inclusive lines.
#[derive(Clone, Copy, Debug)]
pub struct Span {
    pub start: u32,
    pub end: u32,
}

/// Validate that spans align with item and container boundaries,
/// without producing edits. Children that take no visibility widening
/// still get their spans checked through this query.
pub fn check_spans(path: &str, spans: &[Span]) -> Result<(), String> {
    let source = SourceFile::parse(path)?;
    for span in spans {
        check_span(path, span, &source)?;
    }
    Ok(())
}

/// R7 visibility edits for moved spans. Items inside a whole-moved
/// inline module keep their visibility: the module preserves their
/// nesting, so the cross-file move needs no re-expression there.
pub fn widen(path: &str, pub_super_to: &str, spans: &[Span]) -> Result<Vec<Edit>, String> {
    let source = SourceFile::parse(path)?;
    // Collect every widenable site with its enclosing unit span.
    let mut sites: Vec<Site> = Vec::new();
    for item in &source.file.items {
        collect_item_sites(item, &mut sites)?;
    }
    // Coverage: every requested boundary must align with a unit
    // boundary; a span cutting through a unit is an error, except
    // through containers (impl/trait/mod), whose members widen alone.
    for span in spans {
        check_span(path, span, &source)?;
    }
    // Inline modules moved whole: their interior keeps its nesting,
    // so interior sites are skipped (the `mod` line itself still
    // widens by the standard rule).
    let mut preserved: Vec<(u32, u32)> = Vec::new();
    for item in &source.file.items {
        collect_preserved_mods(item, spans, &mut preserved);
    }
    let mut edits = Vec::new();
    for site in &sites {
        let moved = spans
            .iter()
            .any(|span| span.start <= site.unit_start && site.unit_end <= span.end);
        let interior = preserved
            .iter()
            .any(|(start, end)| *start < site.unit_start && site.unit_end < *end);
        if moved && !interior {
            edits.push(site.edit(pub_super_to)?);
        }
    }
    edits.sort_by_key(|edit| (edit.line, edit.start));
    Ok(edits)
}

/// Record inline `mod` items fully inside the moved spans, recursing
/// into nested inline contents.
fn collect_preserved_mods(item: &syn::Item, spans: &[Span], out: &mut Vec<(u32, u32)>) {
    if let syn::Item::Mod(module) = item
        && let Some((_, members)) = &module.content
    {
        let span = item.span();
        let (start, end) = (span.start().line as u32, span.end().line as u32);
        if spans
            .iter()
            .any(|span| span.start <= start && end <= span.end)
        {
            out.push((start, end));
        }
        for member in members {
            collect_preserved_mods(member, spans, out);
        }
    }
}

/// One visibility position: the unit span that must move wholly for
/// the edit to apply, plus the single-line replacement itself.
struct Site {
    unit_start: u32,
    unit_end: u32,
    line: u32,
    start: u32,
    end: u32,
    old: String,
    item: String,
}

impl Site {
    fn edit(&self, pub_super_to: &str) -> Result<Edit, String> {
        let new = if self.old == "pub(super)" {
            pub_super_to.to_string()
        } else if self.old.is_empty() {
            "pub(super) ".to_string()
        } else {
            return Err(format!(
                "internal: unexpected widening shape on line {}",
                self.line
            ));
        };
        Ok(Edit {
            line: self.line,
            start: self.start,
            end: self.end,
            old: self.old.clone(),
            new,
            item: self.item.clone(),
        })
    }
}

/// Byte columns of a span known to sit on one line.
fn single_line(span: proc_macro2::Span, what: &str) -> Result<(u32, u32, u32), String> {
    let (start, end) = (span.start(), span.end());
    if start.line != end.line {
        return Err(format!("{what} spans lines; refusing to widen"));
    }
    Ok((start.line as u32, start.column as u32, end.column as u32))
}

/// Widening for one visibility: private inserts `pub(super)`, an
/// existing `pub(super)` is replaced by the caller target, anything
/// wider is left alone. Returns the (line, start, end, old) tuple.
fn vis_edit(
    vis: &syn::Visibility,
    at: proc_macro2::Span,
    what: &str,
) -> Result<Option<(u32, u32, u32, String)>, String> {
    match vis {
        syn::Visibility::Inherited => {
            let (line, col, _) = single_line(at, what)?;
            Ok(Some((line, col, col, String::new())))
        }
        syn::Visibility::Restricted(restricted) if restricted.in_token.is_none() => {
            let rendered = render_vis(vis);
            if rendered == "pub(super)" {
                let (line, start, end) = single_line(vis.span(), what)?;
                Ok(Some((line, start, end, "pub(super)".to_string())))
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

/// Insertion point for a function-like item: before any qualifier,
/// including an `extern "C"` ABI prefix.
fn fn_insert_span(sig: &syn::Signature) -> proc_macro2::Span {
    // Earliest of abi/asyncness/constness/unsafety/fn on the same line;
    // syn joins them, so compare starts and take the minimum line/col.
    let mut spans = vec![sig.fn_token.span];
    if let Some(abi) = &sig.abi {
        spans.push(abi.extern_token.span);
    }
    if let Some(value) = &sig.asyncness {
        spans.push(value.span);
    }
    if let Some(value) = &sig.constness {
        spans.push(value.span);
    }
    if let Some(value) = &sig.unsafety {
        spans.push(value.span);
    }
    spans
        .into_iter()
        .min_by_key(|span| (span.start().line, span.start().column))
        .expect("fn token always present")
}

fn collect_item_sites(item: &syn::Item, sites: &mut Vec<Site>) -> Result<(), String> {
    match item {
        syn::Item::Fn(item) => {
            if let Some(site) = fn_site(&item.vis, &item.sig, &item.sig.ident.to_string())? {
                sites.push(with_unit(site, item.span()));
            }
        }
        syn::Item::Struct(item) => {
            if let Some(site) =
                plain_item_site(&item.vis, item.struct_token.span, &item.ident.to_string())?
            {
                sites.push(with_unit(site, item.span()));
            }
            collect_fields_sites(&item.fields, &item.ident.to_string(), sites)?;
        }
        syn::Item::Enum(item) => {
            if let Some(site) =
                plain_item_site(&item.vis, item.enum_token.span, &item.ident.to_string())?
            {
                sites.push(with_unit(site, item.span()));
            }
            // Variant fields inherit the enum visibility: nothing to do.
        }
        syn::Item::Union(item) => {
            if let Some(site) =
                plain_item_site(&item.vis, item.union_token.span, &item.ident.to_string())?
            {
                sites.push(with_unit(site, item.span()));
            }
            // Unions only have named fields (typed so by syn).
            collect_named_fields_sites(&item.fields, &item.ident.to_string(), sites)?;
        }
        syn::Item::Const(item) => {
            if let Some(site) =
                plain_item_site(&item.vis, item.const_token.span, &item.ident.to_string())?
            {
                sites.push(with_unit(site, item.span()));
            }
        }
        syn::Item::Static(item) => {
            if let Some(site) =
                plain_item_site(&item.vis, item.static_token.span, &item.ident.to_string())?
            {
                sites.push(with_unit(site, item.span()));
            }
        }
        syn::Item::Type(item) => {
            if let Some(site) =
                plain_item_site(&item.vis, item.type_token.span, &item.ident.to_string())?
            {
                sites.push(with_unit(site, item.span()));
            }
        }
        syn::Item::Mod(item) => {
            if let Some(site) =
                plain_item_site(&item.vis, item.mod_token.span, &item.ident.to_string())?
            {
                sites.push(with_unit(site, item.span()));
            }
            // Inline contents widen with their own spans when moved.
            if let Some((_, members)) = &item.content {
                for member in members {
                    collect_item_sites(member, sites)?;
                }
            }
        }
        syn::Item::Trait(item) => {
            if let Some(site) =
                plain_item_site(&item.vis, item.trait_token.span, &item.ident.to_string())?
            {
                sites.push(with_unit(site, item.span()));
            }
            // Trait members take no visibility: nothing to widen.
        }
        syn::Item::Impl(item) => {
            // Inherent impl members widen; trait impl members must not.
            if item.trait_.is_none() {
                for member in &item.items {
                    collect_impl_member_sites(member, sites)?;
                }
            }
        }
        syn::Item::ForeignMod(block) => {
            for member in &block.items {
                match member {
                    syn::ForeignItem::Fn(item) => {
                        if let Some(site) =
                            fn_site(&item.vis, &item.sig, &item.sig.ident.to_string())?
                        {
                            sites.push(with_unit(site, member.span()));
                        }
                    }
                    syn::ForeignItem::Static(item) => {
                        if let Some(site) = plain_item_site(
                            &item.vis,
                            item.static_token.span,
                            &item.ident.to_string(),
                        )? {
                            sites.push(with_unit(site, member.span()));
                        }
                    }
                    syn::ForeignItem::Type(item) => {
                        if let Some(site) = plain_item_site(
                            &item.vis,
                            item.type_token.span,
                            &item.ident.to_string(),
                        )? {
                            sites.push(with_unit(site, member.span()));
                        }
                    }
                    _ => {}
                }
            }
        }
        syn::Item::ExternCrate(item) => {
            if let Some(site) =
                plain_item_site(&item.vis, item.extern_token.span, &item.ident.to_string())?
            {
                sites.push(with_unit(site, item.span()));
            }
        }
        // Imports never widen; macros take no visibility.
        syn::Item::Use(_) | syn::Item::Macro(_) | syn::Item::Verbatim(_) => {}
        _ => {}
    }
    Ok(())
}

/// Attach the enclosing unit span to a site.
fn with_unit(site: (u32, u32, u32, String, String), span: proc_macro2::Span) -> Site {
    let (line, start, end, old, item) = site;
    Site {
        unit_start: span.start().line as u32,
        unit_end: span.end().line as u32,
        line,
        start,
        end,
        old,
        item,
    }
}

fn fn_site(vis: &syn::Visibility, sig: &syn::Signature, name: &str) -> SiteBuild {
    let at = fn_insert_span(sig);
    Ok(vis_edit(vis, at, &format!("fn {name}"))?
        .map(|(line, start, end, old)| (line, start, end, old, format!("fn {name}"))))
}

fn plain_item_site(vis: &syn::Visibility, at: proc_macro2::Span, name: &str) -> SiteBuild {
    Ok(vis_edit(vis, at, &format!("item {name}"))?
        .map(|(line, start, end, old)| (line, start, end, old, format!("item {name}"))))
}

fn collect_fields_sites(
    fields: &syn::Fields,
    owner: &str,
    sites: &mut Vec<Site>,
) -> Result<(), String> {
    match fields {
        syn::Fields::Named(fields) => {
            return collect_named_fields_sites(fields, owner, sites);
        }
        syn::Fields::Unnamed(fields) => {
            for field in &fields.unnamed {
                if let Some(site) = ty_site(&field.vis, &field.ty, owner)? {
                    sites.push(with_unit(site, field.span()));
                }
            }
        }
        syn::Fields::Unit => {}
    }
    Ok(())
}

fn collect_named_fields_sites(
    fields: &syn::FieldsNamed,
    owner: &str,
    sites: &mut Vec<Site>,
) -> Result<(), String> {
    for field in &fields.named {
        let name = field
            .ident
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let at = field
            .ident
            .as_ref()
            .map(syn::spanned::Spanned::span)
            .unwrap_or_else(|| field.ty.span());
        if let Some(site) = vis_edit(&field.vis, at, &format!("{owner}::{name}"))?
            .map(|(line, start, end, old)| (line, start, end, old, format!("{owner}::{name}")))
        {
            sites.push(with_unit(site, field.span()));
        }
    }
    Ok(())
}

fn ty_site(vis: &syn::Visibility, ty: &syn::Type, owner: &str) -> SiteBuild {
    Ok(vis_edit(vis, ty.span(), &format!("{owner} tuple field"))?
        .map(|(line, start, end, old)| (line, start, end, old, format!("{owner} tuple field"))))
}

fn collect_impl_member_sites(member: &syn::ImplItem, sites: &mut Vec<Site>) -> Result<(), String> {
    match member {
        syn::ImplItem::Fn(item) => {
            if let Some(site) = fn_site(&item.vis, &item.sig, &item.sig.ident.to_string())? {
                sites.push(with_unit(site, member.span()));
            }
        }
        syn::ImplItem::Const(item) => {
            if let Some(site) =
                plain_item_site(&item.vis, item.const_token.span, &item.ident.to_string())?
            {
                sites.push(with_unit(site, member.span()));
            }
        }
        syn::ImplItem::Type(item) => {
            if let Some(site) =
                plain_item_site(&item.vis, item.type_token.span, &item.ident.to_string())?
            {
                sites.push(with_unit(site, member.span()));
            }
        }
        syn::ImplItem::Macro(_) | syn::ImplItem::Verbatim(_) => {}
        _ => {}
    }
    Ok(())
}

/// A requested span must align with unit boundaries, except through
/// containers (impl/trait/mod), whose members widen individually.
fn check_span(path: &str, span: &Span, source: &SourceFile) -> Result<(), String> {
    // Gather unit spans: items plus impl/trait members plus inline contents.
    let mut units: Vec<(u32, u32, bool)> = Vec::new();
    for item in &source.file.items {
        let (start, end) = span_lines(item);
        let container = matches!(
            item,
            syn::Item::Impl(_) | syn::Item::Trait(_) | syn::Item::Mod(_)
        );
        units.push((start, end, container));
        match item {
            syn::Item::Impl(block) => {
                for member in &block.items {
                    let span = member.span();
                    units.push((span.start().line as u32, span.end().line as u32, false));
                }
            }
            syn::Item::Trait(block) => {
                for member in &block.items {
                    let span = member.span();
                    units.push((span.start().line as u32, span.end().line as u32, false));
                }
            }
            syn::Item::Mod(module) => {
                if let Some((_, members)) = &module.content {
                    for member in members {
                        let (start, end) = span_lines(member);
                        units.push((start, end, false));
                    }
                }
            }
            _ => {}
        }
    }
    for (start, end, container) in &units {
        if *container {
            // A span may take a container whole or cut strictly between
            // members, but taking one boundary line without the other
            // would orphan a brace: refuse it.
            let overlaps = span.start <= *end && *start <= span.end;
            if overlaps {
                let header_in = span.start <= *start && *start <= span.end;
                let close_in = span.start <= *end && *end <= span.end;
                if header_in != close_in {
                    return Err(format!(
                        "{path}: span {}:{} takes one boundary of lines {start}-{end} without the other",
                        span.start, span.end
                    ));
                }
            }
            continue;
        }
        let cut_start = *start < span.start && span.start <= *end;
        let cut_end = *start <= span.end && span.end < *end;
        if cut_start || cut_end {
            return Err(format!(
                "{path}: span {}:{} cuts through lines {start}-{end}",
                span.start, span.end
            ));
        }
    }
    Ok(())
}
