//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Real Rust parses feeding the caller inventory.
//!
//! The compiler-rename probe (`callers_probe.py`) resolves callers
//! through `rustc` diagnostics, but the scans around it (cfg
//! regions, refusal rows, pattern-position consts, module edges,
//! import entries, declaration spans) used to reimplement Rust
//! syntax as text scans, and the text kept missing shapes
//! (method scope, `let ... else`, macro opacity, `cfg(not(test))`).
//! This module parses every file with `syn` and emits machine
//! facts as JSON; the probe consumes them instead of scanning
//! text. Anything the extractor cannot classify lands in
//! [`FileFacts::unclassified`] (a typed refusal downstream), never
//! a silent drop.
//!
//! Byte offsets are trusted only after verification: every emitted
//! offset is sliced against the source text and must equal the
//! expected identifier, otherwise the site is unclassified. Line
//! numbers come straight from `syn` spans (newline counting is
//! byte-independent). The same functions serve fixtures
//! in-process and the real tree through the [`dump_tree_facts`]
//! test; [`facts_dump_matches_in_process`] pins the two paths
//! equal by spawning the test binary.

use std::collections::{BTreeMap, HashSet};

use syn::spanned::Spanned as _;
use syn::visit::Visit as _;

/// Facts schema carried in every dump.
pub(crate) const FACTS_SCHEMA: &str = "p11scope-parse-facts/1";

/// A mirrored method: bare identifier plus its full mirror item.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct MethodMirror {
    pub(crate) ident: String,
    pub(crate) item: String,
}

/// The mirrored sets the extractor filters occurrences by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MirroredIdents {
    /// Bare items (`Handle`, `LIMIT`, `helper`).
    pub(crate) bare: Vec<String>,
    /// Method mirrors (`state` -> `UseCoverage::state`).
    pub(crate) methods: Vec<MethodMirror>,
}

impl MirroredIdents {
    /// Validated sets: non-empty idents, unique, disjoint.
    pub(crate) fn new(bare: Vec<String>, methods: Vec<MethodMirror>) -> Result<Self, String> {
        for ident in &bare {
            if ident.is_empty() || !is_ident(ident) {
                return Err(format!("bad bare ident {ident:?}"));
            }
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for ident in &bare {
            if !seen.insert(ident.as_str()) {
                return Err(format!("duplicate bare ident {ident:?}"));
            }
        }
        for method in &methods {
            if method.ident.is_empty() || !is_ident(&method.ident) {
                return Err(format!("bad method ident {:?}", method.ident));
            }
            if !method.item.contains("::") {
                return Err(format!("method item has no scope {:?}", method.item));
            }
            if !seen.insert(method.ident.as_str()) {
                return Err(format!("method ident collides {:?}", method.ident));
            }
        }
        let mut bare = bare;
        bare.sort();
        let mut methods = methods;
        methods.sort_by(|a, b| a.ident.cmp(&b.ident));
        Ok(Self { bare, methods })
    }

    /// Every mirrored identifier (bare plus method idents).
    pub(crate) fn all(&self) -> HashSet<&str> {
        let mut out: HashSet<&str> = self.bare.iter().map(String::as_str).collect();
        out.extend(self.methods.iter().map(|method| method.ident.as_str()));
        out
    }
}

fn is_ident(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) if first == '_' || first.is_ascii_alphabetic() => (),
        _ => return false,
    }
    chars.all(|char| char == '_' || char.is_ascii_alphanumeric())
}

/// Byte line starts plus verified identifier slicing.
#[derive(Debug, Clone)]
struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    fn new(text: &str) -> Self {
        let mut starts = vec![0];
        for (offset, char) in text.char_indices() {
            if char == '\n' {
                starts.push(offset + 1);
            }
        }
        Self { starts }
    }

    /// Byte offset of a 1-based line start, or `None`.
    fn line_start(&self, line: usize) -> Option<usize> {
        if line == 0 {
            return None;
        }
        self.starts.get(line - 1).copied()
    }

    /// Byte offset just past a 1-based line's terminator.
    fn line_end(&self, text: &str, line: usize) -> Option<usize> {
        let start = self.line_start(line)?;
        let rest = text.get(start..)?;
        match rest.find('\n') {
            Some(index) => Some(start + index + 1),
            None => Some(text.len()),
        }
    }

    /// Verified byte offset of an identifier at (line, column).
    ///
    /// `syn` columns are trusted only after the slice check: the
    /// bytes interpretation is tried first, then the char-index
    /// interpretation, and anything else fails loudly.
    fn ident_offset(&self, text: &str, line: usize, column: usize, ident: &str) -> Option<usize> {
        let start = self.line_start(line)?;
        let byte_candidate = start.checked_add(column)?;
        if text.get(byte_candidate..byte_candidate.checked_add(ident.len())?) == Some(ident) {
            return Some(byte_candidate);
        }
        let line_text = text.get(start..self.line_end(text, line)?)?;
        let mut chars = line_text.char_indices();
        let char_candidate = start.checked_add(chars.nth(column)?.0)?;
        if text.get(char_candidate..char_candidate.checked_add(ident.len())?) == Some(ident) {
            return Some(char_candidate);
        }
        None
    }
}

/// A value-carrying fact with a 1-based line.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct LineIdent {
    pub(crate) ident: String,
    pub(crate) line: usize,
}

/// An item declaration named by a mirrored identifier.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Decl {
    pub(crate) name: String,
    /// `fn`, `struct`, `enum`, `union`, `trait`, `const`, `static`, `type`.
    pub(crate) kind: String,
    pub(crate) line: usize,
    /// Verified byte offset of the declared name, if verifiable.
    pub(crate) name_off: Option<u64>,
    /// Named-module path relative to the file top (empty at top).
    pub(crate) modules: Vec<String>,
    /// Innermost enclosing function/block scope id, if any.
    pub(crate) anon: Option<u64>,
}

/// An associated function inside an `impl` block.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct MethodFact {
    pub(crate) name: String,
    pub(crate) line: usize,
    /// Verified byte offset of the method name, if verifiable.
    pub(crate) name_off: Option<u64>,
}

/// An `impl` block with its methods scoped by the self type.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ImplBlock {
    /// Exact self-type source (`Handle`, `Handle<T>`, `Box<Handle>`).
    pub(crate) self_text: String,
    /// Last path segment when the self type is a plain path.
    pub(crate) self_base: Option<String>,
    /// Verified byte offset of the base identifier, if verifiable.
    pub(crate) base_off: Option<u64>,
    /// Trait source for `impl Trait for ...`, else `None`.
    pub(crate) trait_text: Option<String>,
    pub(crate) line: usize,
    pub(crate) methods: Vec<MethodFact>,
}

/// One bound name of a `use` statement.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct UseEntry {
    pub(crate) bound: String,
    pub(crate) segments: Vec<String>,
    pub(crate) glob: bool,
    /// `use ::...`: resolves foreign, never rewritten.
    pub(crate) leading_colon: bool,
    /// Verified byte offset of the renamed segment, if verifiable.
    pub(crate) seg_off: Option<u64>,
}

/// A `use` statement with exact entries.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct UseFact {
    pub(crate) line: usize,
    pub(crate) end_line: usize,
    /// Any `pub` visibility (`pub`, `pub(crate)`, ...).
    pub(crate) is_pub: bool,
    pub(crate) entries: Vec<UseEntry>,
    /// Named-module path relative to the file top (empty at top).
    /// Imports resolve by scope; only top-level uses are followed.
    pub(crate) modules: Vec<String>,
    /// Innermost enclosing function/block scope id, if any.
    pub(crate) anon: Option<u64>,
}

/// A `mod` declaration.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ModFact {
    pub(crate) name: String,
    pub(crate) inline: bool,
    pub(crate) path_attr: Option<String>,
    pub(crate) line: usize,
    /// Raw `#[cfg]` predicates attached directly to the `mod`.
    pub(crate) direct_cfgs: Vec<String>,
}

/// A lexical scope span for position queries.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ScopeFact {
    pub(crate) id: u64,
    /// `mod`, `fn` or `block`.
    pub(crate) kind: String,
    pub(crate) name: Option<String>,
    pub(crate) depth: u64,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
}

/// A macro definition or invocation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct MacroFact {
    /// `def` or `call`.
    pub(crate) kind: String,
    pub(crate) name: String,
    /// Full macro path for calls (`matches`, `foo::bar`).
    pub(crate) path: Option<String>,
    pub(crate) line: usize,
    /// Sorted item-definition keywords in the tokens (audit).
    pub(crate) item_keywords: Vec<String>,
    /// The tokens mention `cfg`/`cfg_attr` (gated content).
    pub(crate) has_cfg_tokens: bool,
}

/// A named function's mirrored signature mentions.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct SigMention {
    pub(crate) name: String,
    pub(crate) line: usize,
    pub(crate) mentions: Vec<String>,
}

/// A mirrored identifier inside opaque macro tokens.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct MacroIdent {
    pub(crate) ident: String,
    pub(crate) line: usize,
    /// `def-body` or `arg`.
    pub(crate) context: String,
    #[serde(rename = "macro")]
    pub(crate) macro_name: String,
}

/// A `::` path inside opaque macro tokens (every segment of one
/// path groups here, never as lone idents). A leading `::` folds
/// away (consumers resolve bare-relatively and keep foreign
/// shapes conservatively).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct MacroPath {
    pub(crate) segments: Vec<LineIdent>,
    pub(crate) line: usize,
    /// `def-body` or `arg`.
    pub(crate) context: String,
    #[serde(rename = "macro")]
    pub(crate) macro_name: String,
}

/// A refutable pattern with its const-position candidates.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PatternFact {
    /// `match_arm`, `let_else`, `if_let`, `while_let` or `matches`.
    pub(crate) kind: String,
    pub(crate) line: usize,
    /// The macro name for `matches`-kind patterns.
    pub(crate) via: Option<String>,
    pub(crate) consts: Vec<LineIdent>,
}

/// A `#[cfg]` region: raw predicate plus attributed node lines.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct CfgRegion {
    pub(crate) predicate: String,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
}

/// Every `#[cfg]`/`#[cfg_attr]` attribute seen (audit: each `cfg`
/// must have a covering region, each `cfg_attr` a `cfg_attrs` row).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct CfgSeen {
    pub(crate) predicate: String,
    pub(crate) line: usize,
    /// `cfg` or `cfg_attr`.
    pub(crate) form: String,
}

/// A `#[cfg_attr]` inner attribute (audit; only `path` affects us).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct CfgAttrFact {
    pub(crate) predicate: String,
    pub(crate) inner: String,
    pub(crate) line: usize,
}

/// A `#[path]` attribute seen (audit: each must attach to a `mod`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PathAttr {
    pub(crate) value: String,
    pub(crate) line: usize,
}

/// Intra-doc-link identifiers on one doc line.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct DocLink {
    pub(crate) line: usize,
    pub(crate) idents: Vec<String>,
}

/// A 1-based inclusive line range.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct LineRange {
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
}

/// An `include!` call with a literal target.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct IncludeFact {
    pub(crate) target: String,
    pub(crate) line: usize,
    pub(crate) module_level: bool,
}

/// A classified mirrored-identifier mention.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Occurrence {
    pub(crate) ident: String,
    pub(crate) line: usize,
    /// `path`, `call` or `use`.
    pub(crate) class: String,
    /// A `path` occurrence inside a multi-segment path.
    pub(crate) qualified: bool,
}

/// A multi-segment path with its start line.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct QualifiedPath {
    pub(crate) segments: Vec<String>,
    pub(crate) line: usize,
}

/// A site the extractor could not classify (typed refusal data).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Unclassified {
    pub(crate) line: usize,
    pub(crate) end_line: usize,
    pub(crate) reason: String,
    pub(crate) detail: String,
}

/// Every fact about one file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct FileFacts {
    pub(crate) parsed: bool,
    pub(crate) parse_error: Option<String>,
    pub(crate) read_error: bool,
    /// First 16 hex chars of the source sha256 (skew guard).
    pub(crate) text_sha: String,
    pub(crate) decls: Vec<Decl>,
    pub(crate) impls: Vec<ImplBlock>,
    pub(crate) uses: Vec<UseFact>,
    pub(crate) mods: Vec<ModFact>,
    pub(crate) scopes: Vec<ScopeFact>,
    pub(crate) macros: Vec<MacroFact>,
    pub(crate) macro_idents: Vec<MacroIdent>,
    pub(crate) macro_paths: Vec<MacroPath>,
    pub(crate) sig_mentions: Vec<SigMention>,
    pub(crate) patterns: Vec<PatternFact>,
    pub(crate) pattern_contexts: BTreeMap<String, u64>,
    pub(crate) cfg_regions: Vec<CfgRegion>,
    pub(crate) cfg_seen: Vec<CfgSeen>,
    pub(crate) cfg_attrs: Vec<CfgAttrFact>,
    pub(crate) path_attrs: Vec<PathAttr>,
    pub(crate) doc_links: Vec<DocLink>,
    pub(crate) doctests: Vec<LineRange>,
    pub(crate) includes: Vec<IncludeFact>,
    pub(crate) include_dynamic: Vec<usize>,
    pub(crate) occurrences: Vec<Occurrence>,
    pub(crate) qualified_paths: Vec<QualifiedPath>,
    pub(crate) unclassified: Vec<Unclassified>,
}

impl FileFacts {
    fn empty(text_sha: String) -> Self {
        Self {
            parsed: true,
            parse_error: None,
            read_error: false,
            text_sha,
            decls: Vec::new(),
            impls: Vec::new(),
            uses: Vec::new(),
            mods: Vec::new(),
            scopes: Vec::new(),
            macros: Vec::new(),
            macro_idents: Vec::new(),
            macro_paths: Vec::new(),
            sig_mentions: Vec::new(),
            patterns: Vec::new(),
            pattern_contexts: BTreeMap::new(),
            cfg_regions: Vec::new(),
            cfg_seen: Vec::new(),
            cfg_attrs: Vec::new(),
            path_attrs: Vec::new(),
            doc_links: Vec::new(),
            doctests: Vec::new(),
            includes: Vec::new(),
            include_dynamic: Vec::new(),
            occurrences: Vec::new(),
            qualified_paths: Vec::new(),
            unclassified: Vec::new(),
        }
    }

    /// Deterministic order: every list sorted by (line, payload).
    fn sort_all(&mut self) {
        self.decls.sort_by(|a, b| {
            (a.line, &a.name, &a.modules, a.anon).cmp(&(b.line, &b.name, &b.modules, b.anon))
        });
        for block in &mut self.impls {
            block
                .methods
                .sort_by(|a, b| (a.line, &a.name).cmp(&(b.line, &b.name)));
        }
        self.impls
            .sort_by(|a, b| (a.line, &a.self_text).cmp(&(b.line, &b.self_text)));
        self.uses.sort_by_key(|a| (a.line, a.end_line));
        self.mods
            .sort_by(|a, b| (a.line, &a.name).cmp(&(b.line, &b.name)));
        self.scopes.sort_by_key(|a| a.id);
        self.macros
            .sort_by(|a, b| (a.line, &a.kind, &a.name).cmp(&(b.line, &b.kind, &b.name)));
        self.sig_mentions
            .sort_by(|a, b| (a.line, &a.name).cmp(&(b.line, &b.name)));
        self.macro_idents.sort_by(|a, b| {
            (a.line, &a.ident, &a.context, &a.macro_name).cmp(&(
                b.line,
                &b.ident,
                &b.context,
                &b.macro_name,
            ))
        });
        self.macro_paths.sort_by(|a, b| {
            let left: Vec<&str> = a.segments.iter().map(|hit| hit.ident.as_str()).collect();
            let right: Vec<&str> = b.segments.iter().map(|hit| hit.ident.as_str()).collect();
            (a.line, left, &a.context, &a.macro_name).cmp(&(
                b.line,
                right,
                &b.context,
                &b.macro_name,
            ))
        });
        self.patterns.sort_by(|a, b| {
            let mut left: Vec<(&str, usize)> = a
                .consts
                .iter()
                .map(|hit| (hit.ident.as_str(), hit.line))
                .collect();
            left.sort();
            let mut right: Vec<(&str, usize)> = b
                .consts
                .iter()
                .map(|hit| (hit.ident.as_str(), hit.line))
                .collect();
            right.sort();
            (a.line, &a.kind, left).cmp(&(b.line, &b.kind, right))
        });
        for pattern in &mut self.patterns {
            pattern
                .consts
                .sort_by(|a, b| (a.line, &a.ident).cmp(&(b.line, &b.ident)));
        }
        self.cfg_regions.sort_by(|a, b| {
            (a.start_line, a.end_line, &a.predicate).cmp(&(b.start_line, b.end_line, &b.predicate))
        });
        self.cfg_seen
            .sort_by(|a, b| (a.line, &a.form, &a.predicate).cmp(&(b.line, &b.form, &b.predicate)));
        self.cfg_attrs.sort_by(|a, b| {
            (a.line, &a.predicate, &a.inner).cmp(&(b.line, &b.predicate, &b.inner))
        });
        self.path_attrs
            .sort_by(|a, b| (a.line, &a.value).cmp(&(b.line, &b.value)));
        self.doc_links.sort_by_key(|a| a.line);
        self.doctests.sort_by_key(|a| (a.start_line, a.end_line));
        self.includes
            .sort_by(|a, b| (a.line, &a.target).cmp(&(b.line, &b.target)));
        self.include_dynamic.sort();
        self.occurrences
            .sort_by(|a, b| (a.line, &a.class, &a.ident).cmp(&(b.line, &b.class, &b.ident)));
        self.qualified_paths
            .sort_by(|a, b| (a.line, &a.segments).cmp(&(b.line, &b.segments)));
        self.qualified_paths.dedup();
        self.unclassified.sort_by(|a, b| {
            (a.line, a.end_line, &a.reason, &a.detail)
                .cmp(&(b.line, b.end_line, &b.reason, &b.detail))
        });
    }
}

/// Every fact about a tree, plus the mirrored input (audit).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct TreeFacts {
    pub(crate) schema: String,
    pub(crate) mirrored_bare: Vec<String>,
    pub(crate) mirrored_methods: Vec<MethodMirror>,
    pub(crate) files: BTreeMap<String, FileFacts>,
}

/// True for the path-style attributes (`doc`, `cfg`, ...) by name.
fn attr_name(attr: &syn::Attribute) -> Option<String> {
    match &attr.meta {
        syn::Meta::Path(path) => Some(path_to_string(path)),
        syn::Meta::List(list) => Some(path_to_string(&list.path)),
        syn::Meta::NameValue(named) => Some(path_to_string(&named.path)),
    }
}

/// Scan the exact source of a `#[name(...)]` payload.
///
/// Starts at the verified `#`, steps over the attribute name to
/// the opening `(`, then balanced-scans (string, char, raw-string
/// and comment aware) to its mate. Returns the inner text exactly
/// as written, so predicates keep their committed spelling.
fn attr_payload_source(text: &str, lines: &LineIndex, attr: &syn::Attribute) -> Option<String> {
    let start_line = attr.span().start().line;
    let column = attr.span().start().column;
    let line_off = lines.line_start(start_line)?;
    let bytes = text.as_bytes();
    // The `#` (bytes first, then chars, like every offset).
    let mut hash = line_off.checked_add(column)?;
    if bytes.get(hash) != Some(&b'#') {
        let line_text = text.get(line_off..lines.line_end(text, start_line)?)?;
        let mut chars = line_text.char_indices();
        hash = line_off.checked_add(chars.nth(column)?.0)?;
        if bytes.get(hash) != Some(&b'#') {
            return None;
        }
    }
    let mut pos = hash + 1;
    if bytes.get(pos) == Some(&b'!') {
        pos += 1;
    }
    if bytes.get(pos) != Some(&b'[') {
        return None;
    }
    pos += 1;
    while pos < bytes.len() && (bytes[pos] as char).is_whitespace() {
        pos += 1;
    }
    while pos < bytes.len()
        && (bytes[pos].is_ascii_alphanumeric()
            || bytes[pos] == b'_'
            || bytes[pos] == b':'
            || bytes[pos] == b'#')
    {
        pos += 1;
    }
    while pos < bytes.len() && (bytes[pos] as char).is_whitespace() {
        pos += 1;
    }
    if bytes.get(pos) != Some(&b'(') {
        return None;
    }
    let (inner, _) = scan_paren_payload(bytes, pos)?;
    text.get(inner).map(str::to_string)
}

/// (inner byte range, closing offset) of a balanced `(...)`.
fn scan_paren_payload(bytes: &[u8], open: usize) -> Option<(std::ops::Range<usize>, usize)> {
    if bytes.get(open) != Some(&b'(') {
        return None;
    }
    let mut pos = open + 1;
    let mut depth = 1usize;
    while pos < bytes.len() {
        let byte = bytes[pos];
        if byte == b'(' {
            depth += 1;
            pos += 1;
        } else if byte == b')' {
            depth -= 1;
            if depth == 0 {
                return Some((open + 1..pos, pos));
            }
            pos += 1;
        } else if byte == b'"' || (byte == b'\'' && is_lifetime_quote(bytes, pos)) {
            pos = skip_string(bytes, pos, byte)?;
        } else if byte == b'r' && matches!(bytes.get(pos + 1), Some(b'"') | Some(b'#')) {
            pos = skip_raw_string(bytes, pos)?;
        } else if byte == b'b' && matches!(bytes.get(pos + 1), Some(b'"') | Some(b'\'')) {
            pos += 1;
        } else if byte == b'/' && bytes.get(pos + 1) == Some(&b'/') {
            while pos < bytes.len() && bytes[pos] != b'\n' {
                pos += 1;
            }
        } else if byte == b'/' && bytes.get(pos + 1) == Some(&b'*') {
            pos += 2;
            while pos + 1 < bytes.len() && !(bytes[pos] == b'*' && bytes[pos + 1] == b'/') {
                pos += 1;
            }
            pos += 2;
        } else {
            pos += 1;
        }
    }
    None
}

/// True when a `'` opens a char/lifetime literal (not an apostrophe).
fn is_lifetime_quote(bytes: &[u8], pos: usize) -> bool {
    // A `'` preceded by an identifier character is an apostrophe in
    // prose, not a literal opener; payloads rarely hold prose, but
    // comments do and they are skipped before this runs.
    if pos == 0 {
        return true;
    }
    let previous = bytes[pos - 1];
    !(previous.is_ascii_alphanumeric() || previous == b'_')
}

/// Offset just past a `"..."` / `'...'` literal with escapes.
fn skip_string(bytes: &[u8], pos: usize, quote: u8) -> Option<usize> {
    let mut index = pos + 1;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2;
            continue;
        }
        if bytes[index] == quote {
            return Some(index + 1);
        }
        if bytes[index] == b'\n' && quote == b'\'' {
            return None;
        }
        index += 1;
    }
    None
}

/// Offset just past an `r"..."` / `r#"..."#` literal.
fn skip_raw_string(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut hashes = 0usize;
    let mut index = pos + 1;
    while bytes.get(index) == Some(&b'#') {
        hashes += 1;
        index += 1;
    }
    if bytes.get(index) != Some(&b'"') {
        return None;
    }
    index += 1;
    while index < bytes.len() {
        if bytes[index] == b'"' {
            let mut end = index + 1;
            let mut seen = 0usize;
            while seen < hashes && bytes.get(end) == Some(&b'#') {
                seen += 1;
                end += 1;
            }
            if seen == hashes {
                return Some(end);
            }
        }
        index += 1;
    }
    None
}

fn path_to_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

/// Split a `cfg_attr` payload into (predicate, inner-attr text).
///
/// String, char, raw-string and comment aware: a comma inside
/// any of those never splits.
fn split_cfg_attr(payload: &str) -> Option<(String, String)> {
    let bytes = payload.as_bytes();
    let mut depth = 0usize;
    let mut pos = 0usize;
    while pos < bytes.len() {
        let byte = bytes[pos];
        match byte {
            b'(' | b'[' | b'{' => {
                depth += 1;
                pos += 1;
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                pos += 1;
            }
            b',' if depth == 0 => {
                return Some((
                    payload[..pos].trim().to_string(),
                    payload[pos + 1..].trim().to_string(),
                ));
            }
            b'"' => {
                pos = skip_string(bytes, pos, b'"')?;
            }
            b'\'' if is_lifetime_quote(bytes, pos) => {
                pos = skip_string(bytes, pos, b'\'')?;
            }
            b'r' if matches!(bytes.get(pos + 1), Some(b'"') | Some(b'#')) => {
                pos = skip_raw_string(bytes, pos)?;
            }
            b'b' if matches!(bytes.get(pos + 1), Some(b'"') | Some(b'\'')) => {
                pos += 1;
            }
            b'/' if bytes.get(pos + 1) == Some(&b'/') => {
                while pos < bytes.len() && bytes[pos] != b'\n' {
                    pos += 1;
                }
            }
            b'/' if bytes.get(pos + 1) == Some(&b'*') => {
                pos += 2;
                while pos + 1 < bytes.len() && !(bytes[pos] == b'*' && bytes[pos + 1] == b'/') {
                    pos += 1;
                }
                pos += 2;
            }
            _ => {
                pos += 1;
            }
        }
    }
    None
}

/// Extract `[...]` link identifiers from doc text lines.
fn doc_link_idents(line: &str, mirrored: &HashSet<&str>) -> Vec<String> {
    let mut idents = Vec::new();
    let mut rest = line;
    while let Some(open) = rest.find('[') {
        rest = &rest[open + 1..];
        let Some(close) = rest.find(']') else {
            break;
        };
        let link = &rest[..close];
        rest = &rest[close + 1..];
        for word in link
            .split(|char: char| !char.is_ascii_alphanumeric() && char != '_')
            .filter(|word| !word.is_empty())
        {
            if mirrored.contains(word) && !idents.iter().any(|hit| hit == word) {
                idents.push(word.to_string());
            }
        }
    }
    idents.sort();
    idents
}

/// True when a doc value line opens or closes a doctest fence.
fn is_fence_line(line: &str) -> bool {
    let body = line.trim().strip_prefix('*').unwrap_or(line.trim()).trim();
    body.starts_with("```")
}

/// Fenced doctest ranges over file-ordered doc lines.
///
/// Doc fragments break at non-doc lines (code between `///`
/// lines); an unclosed fence runs to its fragment end, as in
/// rustdoc. Returns (fenced ranges, fenced line set).
fn doctest_fences(doc_lines: &[(usize, String)]) -> (Vec<LineRange>, HashSet<usize>) {
    let mut ranges = Vec::new();
    let mut fenced = HashSet::new();
    let mut fragment: Vec<(usize, &str)> = Vec::new();
    let flush = |fragment: &mut Vec<(usize, &str)>,
                 ranges: &mut Vec<LineRange>,
                 fenced: &mut HashSet<usize>| {
        let mut fence_start: Option<usize> = None;
        for (index, (line, text)) in fragment.iter().enumerate() {
            if is_fence_line(text) {
                if let Some(start) = fence_start.take() {
                    // A closing fence always follows its opener,
                    // so `index` is at least 1 here.
                    let end = fragment
                        .get(index.saturating_sub(1))
                        .map_or(start.saturating_sub(1), |(number, _)| *number);
                    if start <= end && index > 0 {
                        ranges.push(LineRange {
                            start_line: start,
                            end_line: end,
                        });
                        for number in start..=end {
                            fenced.insert(number);
                        }
                    }
                } else if let Some((next, _)) = fragment.get(index + 1) {
                    fence_start = Some(*next);
                } else {
                    fence_start = Some(line + 1);
                }
            }
        }
        if let Some(start) = fence_start
            && let Some((last, _)) = fragment.last()
            && start <= *last
        {
            ranges.push(LineRange {
                start_line: start,
                end_line: *last,
            });
            for number in start..=*last {
                fenced.insert(number);
            }
        }
        fragment.clear();
    };
    let mut previous = 0usize;
    for (line, text) in doc_lines {
        if !fragment.is_empty() && *line != previous + 1 {
            flush(&mut fragment, &mut ranges, &mut fenced);
        }
        fragment.push((*line, text.as_str()));
        previous = *line;
    }
    flush(&mut fragment, &mut ranges, &mut fenced);
    (ranges, fenced)
}

/// Refutable-pattern contexts (const-position candidates live here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PatContext {
    MatchArm,
    LetElse,
    IfLet,
    WhileLet,
    Matches,
}

impl PatContext {
    fn name(self) -> &'static str {
        match self {
            Self::MatchArm => "match_arm",
            Self::LetElse => "let_else",
            Self::IfLet => "if_let",
            Self::WhileLet => "while_let",
            Self::Matches => "matches",
        }
    }
}

/// One open pattern group: its kind, line, pending candidates,
/// and whether idents inside collect (`if`/`while` groups hold
/// a chain without collecting; only actual `let` patterns do).
struct PatGroup {
    context: PatContext,
    line: usize,
    consts: Vec<LineIdent>,
    collecting: bool,
}

/// Item-definition keywords that make an invoked macro body a
/// shadowing hazard for mirrored items.
const ITEM_KEYWORDS: &[&str] = &[
    "impl", "trait", "struct", "enum", "fn", "const", "static", "type", "mod", "union",
];

struct Collector<'a> {
    text: &'a str,
    lines: LineIndex,
    mirrored: HashSet<&'a str>,
    file: FileFacts,
    /// Named-module path relative to the file top.
    modules: Vec<String>,
    /// Enclosing function/block scope ids (innermost last).
    anon_stack: Vec<u64>,
    next_scope: u64,
    /// Depth of inline-module nesting (scopes ordering).
    mod_depth: u64,
    /// Open pattern groups, innermost last (stack: nested groups
    /// keep their own candidates, never clobbering the outer).
    pat_groups: Vec<PatGroup>,
    /// (line, value-line) doc pairs for fragment processing.
    doc_lines: Vec<(usize, String)>,
    /// Pending signature mentions while walking a signature.
    in_sig: Option<(String, usize, Vec<String>)>,
    /// Every attribute processed, as (line, name), for the census.
    processed: Vec<(usize, String)>,
}

/// A pure-default walk recording every attribute's (line, name).
/// Macro-token bodies are opaque to both walks by design.
struct AttrCensus {
    seen: Vec<(usize, String)>,
}

impl<'ast> syn::visit::Visit<'ast> for AttrCensus {
    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        if let Some(name) = attr_name(node) {
            self.seen.push((node.span().start().line, name));
        }
    }
}

/// Census marks: (line, attribute name) multisets.
type AttrMarks = Vec<(usize, String)>;

/// Surplus attributes on either side of the census (sorted).
fn reconcile_attrs(
    seen: &[(usize, String)],
    processed: &[(usize, String)],
) -> (AttrMarks, AttrMarks) {
    let mut seen = seen.to_vec();
    let mut processed = processed.to_vec();
    seen.sort();
    processed.sort();
    let mut missing = Vec::new();
    let mut extra = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < seen.len() || j < processed.len() {
        match (seen.get(i), processed.get(j)) {
            (Some(left), Some(right)) if left == right => {
                i += 1;
                j += 1;
            }
            (Some(left), Some(right)) if left < right => {
                missing.push(left.clone());
                i += 1;
            }
            (Some(left), None) => {
                missing.push(left.clone());
                i += 1;
            }
            _ => {
                extra.push(processed[j].clone());
                j += 1;
            }
        }
    }
    (missing, extra)
}

impl<'a> Collector<'a> {
    fn new(text: &'a str, mirrored: HashSet<&'a str>, text_sha: String) -> Self {
        Self {
            text,
            lines: LineIndex::new(text),
            mirrored,
            file: FileFacts::empty(text_sha),
            modules: Vec::new(),
            anon_stack: Vec::new(),
            next_scope: 0,
            mod_depth: 0,
            pat_groups: Vec::new(),
            doc_lines: Vec::new(),
            in_sig: None,
            processed: Vec::new(),
        }
    }

    fn span_lines(&self, span: proc_macro2::Span) -> (usize, usize) {
        (span.start().line, span.end().line)
    }

    /// Verified byte offset of an identifier, or record unclassified.
    fn ident_off(&mut self, ident: &syn::Ident, line: usize, what: &str) -> Option<u64> {
        let name = ident.to_string();
        let column = ident.span().start().column;
        match self.lines.ident_offset(self.text, line, column, &name) {
            Some(offset) => Some(offset as u64),
            None => {
                self.file.unclassified.push(Unclassified {
                    line,
                    end_line: line,
                    reason: "name-offset-unverifiable".to_string(),
                    detail: format!("{what} {name:?} at {line}:{column}"),
                });
                None
            }
        }
    }

    /// Record a classified occurrence for mirrored identifiers.
    fn occur(&mut self, ident: &syn::Ident, class: &str, qualified: bool) {
        let name = ident.to_string();
        if !self.mirrored.contains(name.as_str()) {
            return;
        }
        // Bindings, fields and definitions never reach `occur`:
        // callers only pass reference positions.
        let line = ident.span().start().line;
        self.file.occurrences.push(Occurrence {
            ident: name,
            line,
            class: class.to_string(),
            qualified,
        });
    }

    /// Record every attribute on a node: regions for `cfg`,
    /// audit rows for `cfg_attr`/`path`, doc lines for `doc`.
    fn node_attrs(&mut self, attrs: &[syn::Attribute], span: proc_macro2::Span) {
        let (_, end_line) = self.span_lines(span);
        for attr in attrs {
            let Some(name) = attr_name(attr) else {
                continue;
            };
            let attr_line = attr.span().start().line;
            self.processed.push((attr_line, name.clone()));
            if name.starts_with("r#") || name.contains("::r#") {
                // Raw-identifier attributes: rustc may or may not
                // honor them as builtins, so never guess.
                self.file.unclassified.push(Unclassified {
                    line: attr_line,
                    end_line: attr_line,
                    reason: "raw-attr-name".to_string(),
                    detail: name.chars().take(80).collect(),
                });
                continue;
            }
            if name == "doc" {
                self.doc_attr(attr, attr_line);
            } else if name == "cfg" {
                let Some(payload) = attr_payload_source(self.text, &self.lines, attr) else {
                    self.file.unclassified.push(Unclassified {
                        line: attr_line,
                        end_line,
                        reason: "attr-payload-unreadable".to_string(),
                        detail: "cfg payload left no exact source".to_string(),
                    });
                    continue;
                };
                let predicate = payload.trim().to_string();
                self.file.cfg_seen.push(CfgSeen {
                    predicate: predicate.clone(),
                    line: attr_line,
                    form: "cfg".to_string(),
                });
                // The region starts at the attribute: verify the `#`.
                let verified = self
                    .lines
                    .line_start(attr_line)
                    .and_then(|line_off| {
                        let column = attr.span().start().column;
                        self.text.get(line_off + column..line_off + column + 1)
                    })
                    .is_some_and(|byte| byte == "#");
                if verified {
                    self.file.cfg_regions.push(CfgRegion {
                        predicate,
                        start_line: attr_line,
                        end_line,
                    });
                } else {
                    self.file.unclassified.push(Unclassified {
                        line: attr_line,
                        end_line,
                        reason: "region-unverifiable".to_string(),
                        detail: predicate.chars().take(80).collect(),
                    });
                }
            } else if name == "cfg_attr" {
                let Some(payload) = attr_payload_source(self.text, &self.lines, attr) else {
                    self.file.unclassified.push(Unclassified {
                        line: attr_line,
                        end_line,
                        reason: "attr-payload-unreadable".to_string(),
                        detail: "cfg_attr payload left no exact source".to_string(),
                    });
                    continue;
                };
                let (predicate, inner) = split_cfg_attr(payload.trim())
                    .unwrap_or((payload.trim().to_string(), String::new()));
                self.file.cfg_seen.push(CfgSeen {
                    predicate: predicate.clone(),
                    line: attr_line,
                    form: "cfg_attr".to_string(),
                });
                self.file.cfg_attrs.push(CfgAttrFact {
                    predicate,
                    inner,
                    line: attr_line,
                });
            } else if name == "path" {
                if let syn::Meta::NameValue(named) = &attr.meta
                    && let syn::Expr::Lit(lit) = &named.value
                    && let syn::Lit::Str(value) = &lit.lit
                {
                    self.file.path_attrs.push(PathAttr {
                        value: value.value(),
                        line: attr_line,
                    });
                }
            } else {
                // Any other attribute's tokens are opaque to us:
                // mirrored idents inside are macro-class mentions.
                self.attr_tokens(attr, attr_line);
            }
        }
    }

    /// A `doc` attribute: doc lines, or unclassified when dynamic.
    fn doc_attr(&mut self, attr: &syn::Attribute, attr_line: usize) {
        let syn::Meta::NameValue(named) = &attr.meta else {
            return;
        };
        let syn::Expr::Lit(lit) = &named.value else {
            self.file.unclassified.push(Unclassified {
                line: attr_line,
                end_line: attr_line,
                reason: "doc-include-unresolved".to_string(),
                detail: "doc attribute without a string value".to_string(),
            });
            return;
        };
        let syn::Lit::Str(value) = &lit.lit else {
            return;
        };
        for (index, line) in value.value().split('\n').enumerate() {
            self.doc_lines.push((attr_line + index, line.to_string()));
        }
    }

    /// Mirrored idents inside a non-doc attribute's tokens.
    ///
    /// Attribute tokens are opaque (a proc macro may read them),
    /// so mentions join the macro identifiers, never occurrences.
    fn attr_tokens(&mut self, attr: &syn::Attribute, attr_line: usize) {
        let tokens = match &attr.meta {
            syn::Meta::Path(_) => return,
            syn::Meta::List(list) => &list.tokens,
            syn::Meta::NameValue(_) => return,
        };
        let name = attr_name(attr).unwrap_or_default();
        let hits = token_idents(tokens);
        for (ident, line) in hits {
            if !self.mirrored.contains(ident.as_str()) {
                continue;
            }
            self.file.macro_idents.push(MacroIdent {
                ident,
                // Token spans carry the true line; `attr_line`
                // only anchors single-line attributes.
                line: if line == 0 { attr_line } else { line },
                context: "arg".to_string(),
                macro_name: format!("attr:{name}"),
            });
        }
    }

    /// Emit a lexical scope and return its id.
    fn push_scope(
        &mut self,
        kind: &str,
        name: Option<String>,
        depth: u64,
        start_line: usize,
        end_line: usize,
    ) -> u64 {
        let id = self.next_scope;
        self.next_scope += 1;
        self.file.scopes.push(ScopeFact {
            id,
            kind: kind.to_string(),
            name,
            depth,
            start_line,
            end_line,
        });
        id
    }

    /// Record a mirrored-named declaration, if the name matches.
    fn decl(&mut self, ident: &syn::Ident, kind: &str, line: usize) {
        let name = ident.to_string();
        if !self.mirrored.contains(name.as_str()) {
            return;
        }
        let name_off = self.ident_off(ident, line, "declaration name");
        self.file.decls.push(Decl {
            name,
            kind: kind.to_string(),
            line,
            name_off,
            modules: self.modules.clone(),
            anon: self.anon_stack.last().copied(),
        });
    }

    /// Count a visited pattern by context (coverage audit).
    fn count_pat(&mut self, context: &str) {
        *self
            .file
            .pattern_contexts
            .entry(context.to_string())
            .or_insert(0) += 1;
    }

    /// Whether the innermost open group collects candidates.
    fn pat_collecting(&self) -> bool {
        self.pat_groups
            .last()
            .map(|group| group.collecting)
            .unwrap_or(false)
    }

    /// Run `visit` with collection disabled, restoring after.
    /// Expression positions (range endpoints, `const` bodies,
    /// scrutinees) resolve or break loudly; they never candidate.
    fn without_collecting<R>(&mut self, visit: impl FnOnce(&mut Self) -> R) -> R {
        let saved = self.pat_groups.last().map(|group| group.collecting);
        if let Some(group) = self.pat_groups.last_mut() {
            group.collecting = false;
        }
        let out = visit(self);
        if let (Some(group), Some(was)) = (self.pat_groups.last_mut(), saved) {
            group.collecting = was;
        }
        out
    }

    /// Open a pattern group: match arms, `let else` and `matches!`
    /// collect; `if`/`while` hold a chain while only actual `let`
    /// patterns collect.
    fn open_pattern(&mut self, context: PatContext, line: usize, collecting: bool) {
        self.pat_groups.push(PatGroup {
            context,
            line,
            consts: Vec::new(),
            collecting,
        });
        self.count_pat(context.name());
    }

    /// Close the innermost group: emit the fact when it names consts.
    fn close_pattern(&mut self, via: Option<String>) {
        if let Some(mut group) = self.pat_groups.pop() {
            if !group.consts.is_empty() {
                group
                    .consts
                    .sort_by(|a, b| (a.line, &a.ident).cmp(&(b.line, &b.ident)));
                self.file.patterns.push(PatternFact {
                    kind: group.context.name().to_string(),
                    line: group.line,
                    via,
                    consts: group.consts,
                });
            }
        }
    }
}

/// Every identifier token in a stream, with lines (recursive).
fn token_idents(tokens: &proc_macro2::TokenStream) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    token_idents_into(tokens, &mut out);
    out
}

fn token_idents_into(tokens: &proc_macro2::TokenStream, out: &mut Vec<(String, usize)>) {
    for tree in tokens.clone() {
        match tree {
            proc_macro2::TokenTree::Group(group) => {
                token_idents_into(&group.stream(), out);
            }
            proc_macro2::TokenTree::Ident(ident) => {
                out.push((ident.to_string(), ident.span().start().line));
            }
            _ => (),
        }
    }
}

/// True for the joint `:` half of a `::` separator.
fn is_joint_colon(tree: &proc_macro2::TokenTree) -> bool {
    matches!(
        tree,
        proc_macro2::TokenTree::Punct(punct)
            if punct.as_char() == ':' && punct.spacing() == proc_macro2::Spacing::Joint
    )
}

/// True for a plain `:` punctuator.
fn is_colon(tree: &proc_macro2::TokenTree) -> bool {
    matches!(
        tree,
        proc_macro2::TokenTree::Punct(punct) if punct.as_char() == ':'
    )
}

/// Lone ident tokens plus `::` paths in a stream (recursive).
///
/// Each ident lands in exactly one list: `Ident (:: Ident)*`
/// runs of length two or more group as paths (never spanning
/// group boundaries or generic brackets), everything else stays
/// lone. A `$` immediately before `crate` marks `$crate` paths
/// (hygiene the consumer cannot resolve).
type MacroTokenScan = (Vec<(String, usize)>, Vec<(Vec<LineIdent>, usize)>);

fn scan_macro_tokens(tokens: &proc_macro2::TokenStream) -> MacroTokenScan {
    let mut idents = Vec::new();
    let mut paths = Vec::new();
    scan_macro_level(
        &tokens.clone().into_iter().collect::<Vec<_>>(),
        &mut idents,
        &mut paths,
    );
    (idents, paths)
}

fn scan_macro_level(
    trees: &[proc_macro2::TokenTree],
    idents: &mut Vec<(String, usize)>,
    paths: &mut Vec<(Vec<LineIdent>, usize)>,
) {
    let mut index = 0;
    while index < trees.len() {
        match &trees[index] {
            proc_macro2::TokenTree::Group(group) => {
                scan_macro_level(
                    &group.stream().into_iter().collect::<Vec<_>>(),
                    idents,
                    paths,
                );
                index += 1;
            }
            proc_macro2::TokenTree::Ident(ident) => {
                let mut segments = vec![LineIdent {
                    ident: ident.to_string(),
                    line: ident.span().start().line,
                }];
                let mut cursor = index + 1;
                while cursor + 1 < trees.len()
                    && is_joint_colon(&trees[cursor])
                    && is_colon(&trees[cursor + 1])
                {
                    if let Some(proc_macro2::TokenTree::Ident(next)) = trees.get(cursor + 2) {
                        segments.push(LineIdent {
                            ident: next.to_string(),
                            line: next.span().start().line,
                        });
                        cursor += 3;
                    } else {
                        break;
                    }
                }
                if segments.len() >= 2 {
                    // A `$` immediately before the head marks `$crate`.
                    let mut owned = segments;
                    if index > 0
                        && let proc_macro2::TokenTree::Punct(dollar) = &trees[index - 1]
                        && dollar.as_char() == '$'
                    {
                        owned[0].ident = "$crate".to_string();
                    }
                    let line = owned[0].line;
                    paths.push((owned, line));
                    index = cursor;
                } else {
                    idents.push((ident.to_string(), ident.span().start().line));
                    index += 1;
                }
            }
            _ => {
                index += 1;
            }
        }
    }
}

/// True when the tokens mention `cfg`/`cfg_attr`.
fn has_cfg_tokens(tokens: &proc_macro2::TokenStream) -> bool {
    token_idents(tokens)
        .iter()
        .any(|(ident, _)| ident == "cfg" || ident == "cfg_attr")
}

/// Sorted item-definition keywords in a token stream.
fn item_keywords(tokens: &proc_macro2::TokenStream) -> Vec<String> {
    let mut found: Vec<String> = token_idents(tokens)
        .iter()
        .filter(|(ident, _)| ITEM_KEYWORDS.contains(&ident.as_str()))
        .map(|(ident, _)| ident.clone())
        .collect();
    found.sort();
    found.dedup();
    found
}

fn is_pub(vis: &syn::Visibility) -> bool {
    !matches!(vis, syn::Visibility::Inherited)
}

/// One flattened `use` entry while expanding the tree.
struct FlatEntry {
    bound: String,
    segments: Vec<String>,
    glob: bool,
    seg_span: Option<proc_macro2::Span>,
    seg_text: String,
    leading_colon: bool,
}

/// Flatten a `use` tree into bound entries (prefix carried along).
fn expand_use_tree(
    tree: &syn::UseTree,
    prefix: &mut Vec<(String, proc_macro2::Span)>,
    leading_colon: bool,
    out: &mut Vec<FlatEntry>,
) {
    match tree {
        syn::UseTree::Path(path) => {
            prefix.push((path.ident.to_string(), path.ident.span()));
            expand_use_tree(&path.tree, prefix, leading_colon, out);
            prefix.pop();
        }
        syn::UseTree::Name(name) => {
            let word = name.ident.to_string();
            if word == "self" && !prefix.is_empty() {
                let (bound, span) = prefix.last().expect("nonempty prefix").clone();
                out.push(FlatEntry {
                    bound,
                    segments: prefix.iter().map(|(text, _)| text.clone()).collect(),
                    glob: false,
                    seg_span: Some(span),
                    seg_text: prefix.last().expect("nonempty prefix").0.clone(),
                    leading_colon,
                });
            } else {
                let mut segments: Vec<String> =
                    prefix.iter().map(|(text, _)| text.clone()).collect();
                segments.push(word.clone());
                out.push(FlatEntry {
                    bound: word.clone(),
                    segments,
                    glob: false,
                    seg_span: Some(name.ident.span()),
                    seg_text: word,
                    leading_colon,
                });
            }
        }
        syn::UseTree::Rename(rename) => {
            let word = rename.ident.to_string();
            let mut segments: Vec<String> = prefix.iter().map(|(text, _)| text.clone()).collect();
            segments.push(word.clone());
            out.push(FlatEntry {
                bound: rename.rename.to_string(),
                segments,
                glob: false,
                seg_span: Some(rename.ident.span()),
                seg_text: word,
                leading_colon,
            });
        }
        syn::UseTree::Glob(_) => {
            out.push(FlatEntry {
                bound: String::new(),
                segments: prefix.iter().map(|(text, _)| text.clone()).collect(),
                glob: true,
                seg_span: None,
                seg_text: String::new(),
                leading_colon,
            });
        }
        syn::UseTree::Group(group) => {
            for item in &group.items {
                expand_use_tree(item, prefix, leading_colon, out);
            }
        }
    }
}

/// Last-segment base of an `impl` self type, if it is a plain path.
fn impl_base(self_ty: &syn::Type) -> Option<syn::Ident> {
    if let syn::Type::Path(typed) = self_ty
        && typed.qself.is_none()
    {
        return typed
            .path
            .segments
            .last()
            .map(|segment| segment.ident.clone());
    }
    None
}

/// Attributes of any pattern (closure params and struct-pattern
/// fields carry stable `cfg`s).
fn pat_attrs(pat: &syn::Pat) -> &[syn::Attribute] {
    match pat {
        syn::Pat::Const(node) => &node.attrs,
        syn::Pat::Ident(node) => &node.attrs,
        syn::Pat::Lit(node) => &node.attrs,
        syn::Pat::Macro(node) => &node.attrs,
        syn::Pat::Or(node) => &node.attrs,
        syn::Pat::Paren(node) => &node.attrs,
        syn::Pat::Path(node) => &node.attrs,
        syn::Pat::Range(node) => &node.attrs,
        syn::Pat::Reference(node) => &node.attrs,
        syn::Pat::Rest(node) => &node.attrs,
        syn::Pat::Slice(node) => &node.attrs,
        syn::Pat::Struct(node) => &node.attrs,
        syn::Pat::Tuple(node) => &node.attrs,
        syn::Pat::TupleStruct(node) => &node.attrs,
        syn::Pat::Type(node) => &node.attrs,
        syn::Pat::Verbatim(_) => &[],
        syn::Pat::Wild(node) => &node.attrs,
        _ => &[],
    }
}

impl<'ast, 'a> syn::visit::Visit<'ast> for Collector<'a> {
    fn visit_file(&mut self, node: &'ast syn::File) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_file(self, node);
    }

    fn visit_attribute(&mut self, _node: &'ast syn::Attribute) {
        // Attributes are processed with their nodes (`node_attrs`);
        // visiting them again here would double every fact.
    }

    fn visit_item(&mut self, node: &'ast syn::Item) {
        use syn::spanned::Spanned;
        if let syn::Item::Verbatim(tokens) = node {
            // `parse_file` never yields this; defensive only.
            let (start_line, end_line) = self.span_lines(tokens.span());
            self.file.unclassified.push(Unclassified {
                line: start_line,
                end_line,
                reason: "verbatim-item".to_string(),
                detail: String::new(),
            });
            return;
        }
        syn::visit::visit_item(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.decl(&node.sig.ident, "fn", node.sig.ident.span().start().line);
        self.visit_sig(&node.sig, |me| me.visit_block(&node.block));
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.decl(&node.ident, "struct", node.ident.span().start().line);
        syn::visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.decl(&node.ident, "enum", node.ident.span().start().line);
        syn::visit::visit_item_enum(self, node);
    }

    fn visit_item_union(&mut self, node: &'ast syn::ItemUnion) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.decl(&node.ident, "union", node.ident.span().start().line);
        syn::visit::visit_item_union(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.decl(&node.ident, "const", node.ident.span().start().line);
        syn::visit::visit_item_const(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.decl(&node.ident, "static", node.ident.span().start().line);
        syn::visit::visit_item_static(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.decl(&node.ident, "type", node.ident.span().start().line);
        syn::visit::visit_item_type(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.decl(&node.ident, "trait", node.ident.span().start().line);
        syn::visit::visit_item_trait(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast syn::ItemForeignMod) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_item_foreign_mod(self, node);
    }

    fn visit_foreign_item_fn(&mut self, node: &'ast syn::ForeignItemFn) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.decl(&node.sig.ident, "fn", node.sig.ident.span().start().line);
        self.visit_sig(&node.sig, |_| {});
    }

    fn visit_foreign_item_static(&mut self, node: &'ast syn::ForeignItemStatic) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.decl(&node.ident, "static", node.ident.span().start().line);
        syn::visit::visit_foreign_item_static(self, node);
    }

    fn visit_foreign_item_type(&mut self, node: &'ast syn::ForeignItemType) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.decl(&node.ident, "type", node.ident.span().start().line);
        syn::visit::visit_foreign_item_type(self, node);
    }

    fn visit_foreign_item_macro(&mut self, node: &'ast syn::ForeignItemMacro) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.macro_call(&node.mac, false);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        // Trait associated items are not module-namespace
        // declarations: they never shadow, so no `decl` row.
        self.visit_sig(&node.sig, |me| {
            if let Some(default) = &node.default {
                me.visit_block(default);
            }
        });
    }

    fn visit_trait_item_const(&mut self, node: &'ast syn::TraitItemConst) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_trait_item_const(self, node);
    }

    fn visit_trait_item_type(&mut self, node: &'ast syn::TraitItemType) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_trait_item_type(self, node);
    }

    fn visit_trait_item_macro(&mut self, node: &'ast syn::TraitItemMacro) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.macro_call(&node.mac, false);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        // Methods are recorded with their `impl` block (scoped by
        // self type); here only attributes and the body matter.
        self.visit_sig(&node.sig, |me| me.visit_block(&node.block));
    }

    fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_impl_item_const(self, node);
    }

    fn visit_impl_item_type(&mut self, node: &'ast syn::ImplItemType) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_impl_item_type(self, node);
    }

    fn visit_impl_item_macro(&mut self, node: &'ast syn::ImplItemMacro) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.macro_call(&node.mac, false);
    }

    fn visit_variant(&mut self, node: &'ast syn::Variant) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_variant(self, node);
    }

    fn visit_field(&mut self, node: &'ast syn::Field) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_field(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        let line = node.impl_token.span().start().line;
        let base = impl_base(&node.self_ty);
        let base_off = base
            .as_ref()
            .and_then(|ident| self.ident_off(ident, ident.span().start().line, "impl self type"));
        let mut methods = Vec::new();
        for item in &node.items {
            if let syn::ImplItem::Fn(method) = item {
                let name = method.sig.ident.to_string();
                if !self.mirrored.contains(name.as_str()) {
                    continue;
                }
                let method_line = method.sig.ident.span().start().line;
                let name_off = self.ident_off(&method.sig.ident, method_line, "method name");
                methods.push(MethodFact {
                    name,
                    line: method_line,
                    name_off,
                });
            }
        }
        methods.sort_by(|a, b| (a.line, &a.name).cmp(&(b.line, &b.name)));
        self.file.impls.push(ImplBlock {
            self_text: self_ty_text(&node.self_ty),
            self_base: base.as_ref().map(ToString::to_string),
            base_off,
            trait_text: node
                .trait_
                .as_ref()
                .map(|(_, path, _)| path_to_string(path)),
            line,
            methods,
        });
        syn::visit::visit_item_impl(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        let (_, end_line) = self.span_lines(node.span());
        let line = node.use_token.span().start().line;
        let mut flat = Vec::new();
        expand_use_tree(
            &node.tree,
            &mut Vec::new(),
            node.leading_colon.is_some(),
            &mut flat,
        );
        let mut entries = Vec::new();
        for entry in flat {
            let seg_off = entry.seg_span.and_then(|span| {
                let seg_line = span.start().line;
                let column = span.start().column;
                match self
                    .lines
                    .ident_offset(self.text, seg_line, column, &entry.seg_text)
                {
                    Some(offset) => Some(offset as u64),
                    None => {
                        self.file.unclassified.push(Unclassified {
                            line: seg_line,
                            end_line: seg_line,
                            reason: "name-offset-unverifiable".to_string(),
                            detail: format!(
                                "use segment {:?} at {seg_line}:{column}",
                                entry.seg_text
                            ),
                        });
                        None
                    }
                }
            });
            for segment in &entry.segments {
                if !self.mirrored.contains(segment.as_str()) {
                    continue;
                }
                self.file.occurrences.push(Occurrence {
                    ident: segment.clone(),
                    line,
                    class: "use".to_string(),
                    qualified: false,
                });
            }
            entries.push(UseEntry {
                bound: entry.bound,
                segments: entry.segments,
                glob: entry.glob,
                leading_colon: entry.leading_colon,
                seg_off,
            });
        }
        self.file.uses.push(UseFact {
            line,
            end_line,
            is_pub: is_pub(&node.vis),
            entries,
            modules: self.modules.clone(),
            anon: self.anon_stack.last().copied(),
        });
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        let line = node.ident.span().start().line;
        let mut path_attr = None;
        let mut direct_cfgs = Vec::new();
        for attr in &node.attrs {
            let Some(name) = attr_name(attr) else {
                continue;
            };
            if name == "path" {
                if let syn::Meta::NameValue(named) = &attr.meta
                    && let syn::Expr::Lit(lit) = &named.value
                    && let syn::Lit::Str(value) = &lit.lit
                {
                    path_attr = Some(value.value());
                }
            } else if name == "cfg" {
                // The region pass already recorded (or refused)
                // this payload; only exact text is kept here.
                if let Some(payload) = attr_payload_source(self.text, &self.lines, attr) {
                    direct_cfgs.push(payload.trim().to_string());
                }
            }
        }
        let inline = node.content.is_some();
        self.file.mods.push(ModFact {
            name: node.ident.to_string(),
            inline,
            path_attr,
            line,
            direct_cfgs,
        });
        if let Some((_, items)) = &node.content {
            let (_, end_line) = self.span_lines(node.span());
            let id = self.push_scope(
                "mod",
                Some(node.ident.to_string()),
                self.mod_depth,
                line,
                end_line,
            );
            let _ = id;
            self.modules.push(node.ident.to_string());
            self.mod_depth += 1;
            for item in items {
                self.visit_item(item);
            }
            self.mod_depth -= 1;
            self.modules.pop();
        }
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        let line = node.mac.span().start().line;
        if path_to_string(&node.mac.path) == "macro_rules" {
            let name = node
                .ident
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default();
            self.macro_def(name, &node.mac.tokens, line);
        } else {
            self.macro_call(&node.mac, true);
        }
    }

    // No `macro` 2.0 override: syn dropped `ItemMacro2`, and the
    // unstable `macro` syntax cannot appear in compiled files; in
    // unchecked text it fails the whole-file parse (loud fallback).

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        self.macro_call(&node.mac, false);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        // No attribute handling here: statement-position macros
        // are covered by `visit_stmt` and pattern-position ones
        // by `visit_pat`, and nested-expression attributes are
        // compiler-rejected, so handling them here would double
        // every row.
        self.macro_call(&node.mac, false);
    }

    fn visit_pat(&mut self, node: &'ast syn::Pat) {
        use syn::spanned::Spanned;
        self.node_attrs(pat_attrs(node), node.span());
        syn::visit::visit_pat(self, node);
    }

    fn visit_field_pat(&mut self, node: &'ast syn::FieldPat) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_field_pat(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // Reached through type position (`Type::Macro`); every
        // other container handles its own calls directly.
        self.macro_call(node, false);
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        use syn::spanned::Spanned;
        let has_items = node
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, syn::Stmt::Item(_)));
        if !has_items {
            return syn::visit::visit_block(self, node);
        }
        let (start_line, end_line) = self.span_lines(node.span());
        let id = self.push_scope(
            "block",
            None,
            self.anon_stack.len() as u64,
            start_line,
            end_line,
        );
        self.anon_stack.push(id);
        syn::visit::visit_block(self, node);
        self.anon_stack.pop();
    }

    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        use syn::spanned::Spanned;
        // Every expression's attributes, uniformly: rustc accepts
        // them in more than statement position (call arguments
        // included), so any positional rule would miss shapes.
        // No `visit_expr_*` override below touches attributes,
        // keeping this exactly-once.
        self.node_attrs(expr_attrs(node), node.span());
        syn::visit::visit_expr(self, node);
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        let is_let_else = node
            .init
            .as_ref()
            .is_some_and(|init| init.diverge.is_some());
        if is_let_else {
            let line = node.pat.span().start().line;
            self.open_pattern(PatContext::LetElse, line, true);
            self.visit_pat(&node.pat);
            self.close_pattern(None);
            if let Some(init) = &node.init {
                self.visit_local_init(init);
            }
        } else {
            self.count_pat("plain_let");
            self.visit_pat(&node.pat);
            if let Some(init) = &node.init {
                self.visit_local_init(init);
            }
        }
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        let line = node.pat.span().start().line;
        self.open_pattern(PatContext::MatchArm, line, true);
        self.visit_pat(&node.pat);
        self.close_pattern(None);
        if let Some((_, guard)) = &node.guard {
            self.visit_expr(guard);
        }
        self.visit_expr(&node.body);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        use syn::spanned::Spanned;
        let line = node.cond.span().start().line;
        self.open_pattern(PatContext::IfLet, line, false);
        self.visit_expr(&node.cond);
        self.close_pattern(None);
        self.visit_block(&node.then_branch);
        if let Some((_, otherwise)) = &node.else_branch {
            self.visit_expr(otherwise);
        }
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        use syn::spanned::Spanned;
        let line = node.cond.span().start().line;
        self.open_pattern(PatContext::WhileLet, line, false);
        self.visit_expr(&node.cond);
        self.close_pattern(None);
        self.visit_block(&node.body);
    }

    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        use syn::spanned::Spanned;
        // `let` expressions only occur in `if`/`while`
        // conditions; a stray one still opens a group so its
        // pattern consts are collected, never dropped. Only the
        // pattern side collects; the scrutinee is an expression.
        if self.pat_groups.is_empty() {
            let line = node.pat.span().start().line;
            self.open_pattern(PatContext::IfLet, line, true);
            self.visit_pat(&node.pat);
            self.close_pattern(None);
            self.visit_expr(&node.expr);
        } else {
            // Inside an if/while group: the pattern collects into
            // it; the scrutinee and any chain siblings do not.
            let saved = self.pat_collecting();
            if let Some(group) = self.pat_groups.last_mut() {
                group.collecting = true;
            }
            self.visit_pat(&node.pat);
            if let Some(group) = self.pat_groups.last_mut() {
                group.collecting = false;
            }
            self.visit_expr(&node.expr);
            if let Some(group) = self.pat_groups.last_mut() {
                group.collecting = saved;
            }
        }
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.count_pat("for_loop");
        syn::visit::visit_expr_for_loop(self, node);
    }

    fn visit_expr_range(&mut self, node: &'ast syn::ExprRange) {
        // Range endpoints are expressions: they resolve or break
        // loudly, so they are occurrences, never candidates.
        self.without_collecting(|this| {
            syn::visit::visit_expr_range(this, node);
        });
    }

    fn visit_expr_const(&mut self, node: &'ast syn::ExprConst) {
        // `const { ... }` bodies are expressions (same rule).
        self.without_collecting(|this| {
            syn::visit::visit_expr_const(this, node);
        });
    }

    fn visit_lifetime_param(&mut self, node: &'ast syn::LifetimeParam) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_lifetime_param(self, node);
    }

    fn visit_type_param(&mut self, node: &'ast syn::TypeParam) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_type_param(self, node);
    }

    fn visit_const_param(&mut self, node: &'ast syn::ConstParam) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_const_param(self, node);
    }

    fn visit_bare_fn_arg(&mut self, node: &'ast syn::BareFnArg) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_bare_fn_arg(self, node);
    }

    fn visit_variadic(&mut self, node: &'ast syn::Variadic) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_variadic(self, node);
    }

    fn visit_bare_variadic(&mut self, node: &'ast syn::BareVariadic) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_bare_variadic(self, node);
    }

    fn visit_field_value(&mut self, node: &'ast syn::FieldValue) {
        use syn::spanned::Spanned;
        self.node_attrs(&node.attrs, node.span());
        syn::visit::visit_field_value(self, node);
    }

    fn visit_fn_arg(&mut self, node: &'ast syn::FnArg) {
        use syn::spanned::Spanned;
        match node {
            syn::FnArg::Receiver(receiver) => {
                self.node_attrs(&receiver.attrs, receiver.span());
            }
            syn::FnArg::Typed(typed) => {
                self.node_attrs(&typed.attrs, typed.span());
            }
        }
        self.count_pat("param");
        syn::visit::visit_fn_arg(self, node);
    }

    fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
        if self.pat_collecting()
            && node.by_ref.is_none()
            && node.mutability.is_none()
            && node.subpat.is_none()
        {
            self.pat_candidate(&node.ident);
        }
        syn::visit::visit_pat_ident(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if self.pat_collecting()
            && node.qself.is_none()
            && node.path.leading_colon.is_none()
            && node.path.segments.len() == 1
        {
            let segment = &node.path.segments[0];
            if matches!(segment.arguments, syn::PathArguments::None) {
                self.pat_candidate(&segment.ident);
            }
        }
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let qualified = node.segments.len() >= 2;
        for segment in &node.segments {
            let name = segment.ident.to_string();
            self.occur(&segment.ident, "path", qualified);
            if self.mirrored.contains(name.as_str())
                && let Some((_, _, mentions)) = self.in_sig.as_mut()
            {
                mentions.push(name);
            }
        }
        if qualified {
            self.file.qualified_paths.push(QualifiedPath {
                segments: node
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect(),
                line: node.span().start().line,
            });
        }
        syn::visit::visit_path(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.occur(&node.method, "call", false);
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_member(&mut self, _node: &'ast syn::Member) {
        // Field reads and definitions are never caller mentions.
    }
}

/// Audit text of an `impl` self type (matching uses the base).
fn self_ty_text(ty: &syn::Type) -> String {
    if let syn::Type::Path(typed) = ty {
        let mut text = String::new();
        if typed.qself.is_some() {
            text.push_str("<qself>::");
        }
        text.push_str(&path_to_string(&typed.path));
        if typed
            .path
            .segments
            .last()
            .is_some_and(|segment| !matches!(segment.arguments, syn::PathArguments::None))
        {
            text.push_str("<...>");
        }
        return text;
    }
    format!(
        "<{}>",
        match ty {
            syn::Type::Array(_) => "array",
            syn::Type::BareFn(_) => "bare-fn",
            syn::Type::Group(_) => "group",
            syn::Type::ImplTrait(_) => "impl-trait",
            syn::Type::Infer(_) => "infer",
            syn::Type::Macro(_) => "macro",
            syn::Type::Never(_) => "never",
            syn::Type::Paren(_) => "paren",
            syn::Type::Ptr(_) => "ptr",
            syn::Type::Reference(_) => "reference",
            syn::Type::Slice(_) => "slice",
            syn::Type::TraitObject(_) => "trait-object",
            syn::Type::Tuple(_) => "tuple",
            syn::Type::Verbatim(_) => "verbatim",
            syn::Type::Path(_) => "path",
            _ => "other",
        }
    )
}

/// Attributes of any expression (statement-position cfgs live here).
fn expr_attrs(expr: &syn::Expr) -> &[syn::Attribute] {
    match expr {
        syn::Expr::Array(node) => &node.attrs,
        syn::Expr::Assign(node) => &node.attrs,
        syn::Expr::Async(node) => &node.attrs,
        syn::Expr::Await(node) => &node.attrs,
        syn::Expr::Binary(node) => &node.attrs,
        syn::Expr::Block(node) => &node.attrs,
        syn::Expr::Break(node) => &node.attrs,
        syn::Expr::Call(node) => &node.attrs,
        syn::Expr::Cast(node) => &node.attrs,
        syn::Expr::Closure(node) => &node.attrs,
        syn::Expr::Const(node) => &node.attrs,
        syn::Expr::Continue(node) => &node.attrs,
        syn::Expr::Field(node) => &node.attrs,
        syn::Expr::ForLoop(node) => &node.attrs,
        syn::Expr::Group(node) => &node.attrs,
        syn::Expr::If(node) => &node.attrs,
        syn::Expr::Infer(node) => &node.attrs,
        syn::Expr::Let(node) => &node.attrs,
        syn::Expr::Lit(node) => &node.attrs,
        syn::Expr::Loop(node) => &node.attrs,
        syn::Expr::Macro(node) => &node.attrs,
        syn::Expr::Match(node) => &node.attrs,
        syn::Expr::MethodCall(node) => &node.attrs,
        syn::Expr::Paren(node) => &node.attrs,
        syn::Expr::Path(node) => &node.attrs,
        syn::Expr::Range(node) => &node.attrs,
        syn::Expr::RawAddr(node) => &node.attrs,
        syn::Expr::Reference(node) => &node.attrs,
        syn::Expr::Repeat(node) => &node.attrs,
        syn::Expr::Return(node) => &node.attrs,
        syn::Expr::Struct(node) => &node.attrs,
        syn::Expr::Try(node) => &node.attrs,
        syn::Expr::TryBlock(node) => &node.attrs,
        syn::Expr::Tuple(node) => &node.attrs,
        syn::Expr::Unary(node) => &node.attrs,
        syn::Expr::Unsafe(node) => &node.attrs,
        syn::Expr::Verbatim(_) => &[],
        syn::Expr::While(node) => &node.attrs,
        syn::Expr::Yield(node) => &node.attrs,
        _ => &[],
    }
}

impl<'a> Collector<'a> {
    /// A macro invocation: call fact, `include!` handling, and
    /// opaque-argument identifiers (or a structural `matches!` split).
    fn macro_call(&mut self, mac: &syn::Macro, module_level: bool) {
        use syn::spanned::Spanned;
        let full = path_to_string(&mac.path);
        let name = mac
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_default();
        let line = mac.span().start().line;
        self.file.macros.push(MacroFact {
            kind: "call".to_string(),
            name: name.clone(),
            path: Some(full),
            line,
            item_keywords: item_keywords(&mac.tokens),
            has_cfg_tokens: has_cfg_tokens(&mac.tokens),
        });
        if name == "include" && mac.path.segments.len() == 1 {
            match include_target(&mac.tokens) {
                Some(target) => self.file.includes.push(IncludeFact {
                    target,
                    line,
                    module_level,
                }),
                None => self.file.include_dynamic.push(line),
            }
            return;
        }
        if name == "concat_idents" {
            self.file.unclassified.push(Unclassified {
                line,
                end_line: mac.span().end().line,
                reason: "concat-idents-call".to_string(),
                detail: format!("{}! at {line}", name),
            });
        }
        if matches!(
            name.as_str(),
            "matches" | "assert_matches" | "debug_assert_matches"
        ) && self.matches_args(mac, &name)
        {
            return;
        }
        self.macro_arg_idents(&mac.tokens, &name, line);
    }

    /// Record opaque-argument identifiers as macro mentions.
    fn macro_arg_idents(
        &mut self,
        tokens: &proc_macro2::TokenStream,
        name: &str,
        call_line: usize,
    ) {
        self.macro_token_rows(tokens, name, call_line, "arg");
    }

    /// Record opaque identifiers and paths from token streams.
    fn macro_token_rows(
        &mut self,
        tokens: &proc_macro2::TokenStream,
        name: &str,
        anchor_line: usize,
        context: &str,
    ) {
        let (idents, paths) = scan_macro_tokens(tokens);
        for (ident, line) in idents {
            if !self.mirrored.contains(ident.as_str()) {
                continue;
            }
            self.file.macro_idents.push(MacroIdent {
                ident,
                line: if line == 0 { anchor_line } else { line },
                context: context.to_string(),
                macro_name: name.to_string(),
            });
        }
        for (segments, line) in paths {
            if !segments
                .iter()
                .any(|hit| self.mirrored.contains(hit.ident.as_str()))
            {
                continue;
            }
            self.file.macro_paths.push(MacroPath {
                segments,
                line: if line == 0 { anchor_line } else { line },
                context: context.to_string(),
                macro_name: name.to_string(),
            });
        }
    }

    /// Split `matches!`-family arguments into expression + pattern.
    ///
    /// Returns false when the shape is not `expr, pat[, ...]`;
    /// the caller then falls back to opaque arguments. Any `#`
    /// inside stays opaque too: re-parsed attributes would
    /// process without a census twin, so they refuse loudly
    /// instead.
    fn matches_args(&mut self, mac: &syn::Macro, name: &str) -> bool {
        use syn::spanned::Spanned;
        let line = mac.span().start().line;
        if tokens_have_hash(&mac.tokens) {
            self.macro_arg_idents(&mac.tokens, name, line);
            self.file.unclassified.push(Unclassified {
                line,
                end_line: mac.span().end().line,
                reason: "matches-attr-present".to_string(),
                detail: name.to_string(),
            });
            return true;
        }
        let parts = split_top_commas(&mac.tokens);
        if parts.len() < 2 {
            return false;
        }
        match syn::parse2::<syn::Expr>(stream_of(&parts[0])) {
            Ok(expr) => self.visit_expr(&expr),
            Err(_) => self.macro_arg_idents(&stream_of(&parts[0]), name, line),
        }
        // A top-level `if` starts the guard: the pattern parses
        // for candidates while the guard visits as an expression
        // (its mentions self-report through the compiler).
        let (pat_part, guard_part) = split_top_if(&parts[1]);
        if let Some(guard) = guard_part {
            match syn::parse2::<syn::Expr>(stream_of(&guard)) {
                Ok(expr) => self.visit_expr(&expr),
                Err(_) => self.macro_arg_idents(&stream_of(&guard), name, line),
            }
        }
        match syn::parse::Parser::parse2(syn::Pat::parse_multi, stream_of(&pat_part)) {
            Ok(pat) => {
                let pat_line = pat.span().start().line;
                self.open_pattern(PatContext::Matches, pat_line, true);
                self.visit_pat(&pat);
                self.close_pattern(Some(name.to_string()));
            }
            Err(_) => {
                self.macro_arg_idents(&stream_of(&pat_part), name, line);
                self.file.unclassified.push(Unclassified {
                    line,
                    end_line: mac.span().end().line,
                    reason: "matches-pattern-opaque".to_string(),
                    detail: name.to_string(),
                });
            }
        }
        for rest in parts.iter().skip(2) {
            match syn::parse2::<syn::Expr>(stream_of(rest)) {
                Ok(expr) => self.visit_expr(&expr),
                Err(_) => self.macro_arg_idents(&stream_of(rest), name, line),
            }
        }
        true
    }

    /// A `macro_rules!` definition: opaque body identifiers.
    ///
    /// The definition's own name lives outside the rule tokens
    /// (`ItemMacro::ident`), so the tokens hold only mentions.
    fn macro_def(&mut self, name: String, tokens: &proc_macro2::TokenStream, line: usize) {
        self.file.macros.push(MacroFact {
            kind: "def".to_string(),
            name: name.clone(),
            path: None,
            line,
            item_keywords: item_keywords(tokens),
            has_cfg_tokens: has_cfg_tokens(tokens),
        });
        self.macro_token_rows(tokens, &name, line, "def-body");
    }

    /// Walk a signature collecting mirrored mentions, then the body.
    fn visit_sig(&mut self, sig: &syn::Signature, body: impl FnOnce(&mut Self)) {
        let saved = self.in_sig.take();
        self.in_sig = Some((
            sig.ident.to_string(),
            sig.ident.span().start().line,
            Vec::new(),
        ));
        self.visit_generics(&sig.generics);
        for input in &sig.inputs {
            self.visit_fn_arg(input);
        }
        if let Some(variadic) = &sig.variadic {
            self.visit_variadic(variadic);
        }
        self.visit_return_type(&sig.output);
        if let Some((name, line, mut mentions)) = self.in_sig.take() {
            mentions.sort();
            mentions.dedup();
            if !mentions.is_empty() {
                self.file.sig_mentions.push(SigMention {
                    name,
                    line,
                    mentions,
                });
            }
        }
        self.in_sig = saved;
        body(self);
    }

    /// Record a pattern const candidate plus its path occurrence.
    fn pat_candidate(&mut self, ident: &syn::Ident) {
        let name = ident.to_string();
        if !self.mirrored.contains(name.as_str()) {
            return;
        }
        let line = ident.span().start().line;
        self.pat_groups
            .last_mut()
            .expect("candidate outside a pattern group")
            .consts
            .push(LineIdent {
                ident: name.clone(),
                line,
            });
        // Candidates in unchecked regions still need R rows.
        self.file.occurrences.push(Occurrence {
            ident: name,
            line,
            class: "path".to_string(),
            qualified: false,
        });
    }
}

/// Split macro arguments at top-level commas (groups stay whole).
fn split_top_commas(tokens: &proc_macro2::TokenStream) -> Vec<Vec<proc_macro2::TokenTree>> {
    let mut parts: Vec<Vec<proc_macro2::TokenTree>> = vec![Vec::new()];
    for tree in tokens.clone() {
        let is_comma = matches!(
            &tree,
            proc_macro2::TokenTree::Punct(punct) if punct.as_char() == ','
        );
        if is_comma {
            parts.push(Vec::new());
        } else {
            parts.last_mut().expect("nonempty parts").push(tree);
        }
    }
    parts
}

fn stream_of(trees: &[proc_macro2::TokenTree]) -> proc_macro2::TokenStream {
    trees.iter().cloned().collect()
}

/// Split pattern tokens at a top-level `if` guard (`if` is a
/// keyword, so it can only start the guard there).
fn split_top_if(
    trees: &[proc_macro2::TokenTree],
) -> (
    Vec<proc_macro2::TokenTree>,
    Option<Vec<proc_macro2::TokenTree>>,
) {
    for (index, tree) in trees.iter().enumerate() {
        if let proc_macro2::TokenTree::Ident(ident) = tree
            && ident == "if"
        {
            return (trees[..index].to_vec(), Some(trees[index + 1..].to_vec()));
        }
    }
    (trees.to_vec(), None)
}

/// True when any `#` punctuator hides in the tokens (recursive).
fn tokens_have_hash(tokens: &proc_macro2::TokenStream) -> bool {
    tokens.clone().into_iter().any(|tree| match tree {
        proc_macro2::TokenTree::Punct(punct) => punct.as_char() == '#',
        proc_macro2::TokenTree::Group(group) => tokens_have_hash(&group.stream()),
        _ => false,
    })
}

/// The literal target of `include!("...")`, if it is one string.
fn include_target(tokens: &proc_macro2::TokenStream) -> Option<String> {
    let mut trees = tokens.clone().into_iter();
    let first = trees.next()?;
    let rest = trees.next();
    if rest.is_some() {
        return None;
    }
    if let proc_macro2::TokenTree::Literal(literal) = first
        && let Ok(syn::Lit::Str(text)) = syn::parse_str::<syn::Lit>(&literal.to_string())
    {
        return Some(text.value());
    }
    None
}

impl<'a> Collector<'a> {
    /// Doc fragments, the attribute census, deterministic order.
    fn finish(mut self, census: &[(usize, String)]) -> FileFacts {
        let (missing, extra) = reconcile_attrs(census, &self.processed);
        for (line, name) in missing {
            self.file.unclassified.push(Unclassified {
                line,
                end_line: line,
                reason: "attr-unprocessed".to_string(),
                detail: name.chars().take(80).collect(),
            });
        }
        for (line, name) in extra {
            self.file.unclassified.push(Unclassified {
                line,
                end_line: line,
                reason: "attr-double-processed".to_string(),
                detail: name.chars().take(80).collect(),
            });
        }
        self.doc_lines.sort_by_key(|a| a.0);
        let (ranges, fenced) = doctest_fences(&self.doc_lines);
        self.file.doctests = ranges;
        for (line, text) in &self.doc_lines {
            if fenced.contains(line) {
                continue;
            }
            let idents = doc_link_idents(text, &self.mirrored);
            if !idents.is_empty() {
                self.file.doc_links.push(DocLink {
                    line: *line,
                    idents,
                });
            }
        }
        self.file.sort_all();
        self.file
    }
}

/// First 16 hex chars of the source sha256 (skew guard).
fn text_sha(text: &str) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(text.as_bytes());
    let digest = hasher.finalize();
    digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Facts for one source text (fixtures call this in-process).
pub(crate) fn facts_for_source(text: &str, mirrored: &MirroredIdents) -> FileFacts {
    let sha = text_sha(text);
    match syn::parse_file(text) {
        Ok(parsed) => {
            let mut collector = Collector::new(text, mirrored.all(), sha);
            collector.visit_file(&parsed);
            let mut census = AttrCensus { seen: Vec::new() };
            census.visit_file(&parsed);
            collector.finish(&census.seen)
        }
        Err(error) => FileFacts {
            parsed: false,
            parse_error: Some(error.to_string().chars().take(300).collect()),
            ..FileFacts::empty(sha)
        },
    }
}

/// Facts for a tree: read every file, parse each (a read error is
/// a loud `read_error` fact, never a silent skip).
pub(crate) fn facts_for_tree(
    root: &std::path::Path,
    files: &[String],
    mirrored: &MirroredIdents,
) -> TreeFacts {
    let mut map = BTreeMap::new();
    for path in files {
        let facts = match std::fs::read_to_string(root.join(path)) {
            Ok(text) => facts_for_source(&text, mirrored),
            Err(error) => {
                let mut facts = FileFacts::empty(String::new());
                facts.parsed = false;
                facts.read_error = true;
                facts.parse_error = Some(format!("read error: {error}"));
                facts
            }
        };
        map.insert(path.clone(), facts);
    }
    TreeFacts {
        schema: FACTS_SCHEMA.to_string(),
        mirrored_bare: mirrored.bare.clone(),
        mirrored_methods: mirrored.methods.clone(),
        files: map,
    }
}

/// Parse the dump's mirrored sets from environment variables.
fn mirrored_from_env() -> Result<MirroredIdents, String> {
    let bare =
        std::env::var("P11_FACTS_BARE").map_err(|_| "P11_FACTS_BARE is not set".to_string())?;
    let methods = std::env::var("P11_FACTS_METHODS")
        .map_err(|_| "P11_FACTS_METHODS is not set".to_string())?;
    let bare: Vec<String> = if bare.is_empty() {
        Vec::new()
    } else {
        bare.split(',').map(str::to_string).collect()
    };
    let mut pairs = Vec::new();
    if !methods.is_empty() {
        for pair in methods.split(',') {
            let (ident, item) = pair
                .split_once('=')
                .ok_or_else(|| format!("bad method pair {pair:?}"))?;
            pairs.push(MethodMirror {
                ident: ident.to_string(),
                item: item.to_string(),
            });
        }
    }
    MirroredIdents::new(bare, pairs)
}

/// Dump every fact about a tree as JSON, or pin a fixture.
///
/// Tool mode (the probe sets `P11_FACTS_ROOT`,
/// `P11_FACTS_FILES` (NUL-separated list), `P11_FACTS_BARE` and
/// `P11_FACTS_METHODS`): the framed JSON goes to stdout (the
/// dump often runs on a build host whose files stay remote, so
/// the bytes travel back through the pipe, never the filesystem)
/// and, when `P11_FACTS_OUT` is set, to that file as well. Test
/// mode (no `P11_FACTS_ROOT`): pin exact facts for an inline
/// fixture. Both modes assert; neither skips.
#[test]
fn dump_tree_facts() {
    let root = std::env::var("P11_FACTS_ROOT").unwrap_or_default();
    if root.is_empty() {
        dump_fixture_pins_exact_facts();
        return;
    }
    let list = std::env::var("P11_FACTS_FILES").expect("P11_FACTS_FILES names the NUL file list");
    let bytes = std::fs::read(&list).expect("read NUL file list");
    let mut files = Vec::new();
    for piece in bytes.split(|byte| *byte == 0) {
        if piece.is_empty() {
            continue;
        }
        files.push(String::from_utf8(piece.to_vec()).expect("file list is UTF-8"));
    }
    assert!(!files.is_empty(), "the file list must not be empty");
    let mirrored = mirrored_from_env().expect("valid mirrored sets");
    let facts = facts_for_tree(std::path::Path::new(&root), &files, &mirrored);
    assert_eq!(facts.files.len(), files.len(), "one fact row per file");
    assert_eq!(facts.schema, FACTS_SCHEMA);
    let json = serde_json::to_string(&facts).expect("facts serialize");
    println!("P11_FACTS_BEGIN");
    println!("{json}");
    println!("P11_FACTS_END");
    if let Ok(out) = std::env::var("P11_FACTS_OUT")
        && !out.is_empty()
    {
        std::fs::write(&out, &json).expect("write facts JSON");
    }
    eprintln!(
        "facts: {} files, {} decls, {} patterns, {} unclassified",
        facts.files.len(),
        facts
            .files
            .values()
            .map(|file| file.decls.len())
            .sum::<usize>(),
        facts
            .files
            .values()
            .map(|file| file.patterns.len())
            .sum::<usize>(),
        facts
            .files
            .values()
            .map(|file| file.unclassified.len())
            .sum::<usize>(),
    );
}

/// Fixture mode of [`dump_tree_facts`]: exact pinned facts.
fn dump_fixture_pins_exact_facts() {
    let mirrored = MirroredIdents::new(
        vec![
            "Handle".to_string(),
            "LIMIT".to_string(),
            "helper".to_string(),
        ],
        vec![MethodMirror {
            ident: "state".to_string(),
            item: "UseCoverage::state".to_string(),
        }],
    )
    .expect("valid mirrored sets");
    let facts = facts_for_source(
        "pub struct Handle(u32);\nimpl Handle {\n    pub fn state(&self) -> u32 {\n        self.0\n    }\n}\n",
        &mirrored,
    );
    assert!(facts.parsed);
    assert_eq!(facts.decls.len(), 1);
    assert_eq!(facts.decls[0].name, "Handle");
    assert_eq!(facts.decls[0].kind, "struct");
    assert_eq!(facts.impls.len(), 1);
    assert_eq!(facts.impls[0].self_base.as_deref(), Some("Handle"));
    assert_eq!(facts.impls[0].methods.len(), 1);
    assert_eq!(facts.impls[0].methods[0].name, "state");
    assert!(facts.unclassified.is_empty());
    // The JSON round-trips (the probe reads this shape).
    let json = serde_json::to_string(&facts).expect("serialize");
    let back: FileFacts = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back, facts);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mirrored(bare: &[&str], methods: &[(&str, &str)]) -> MirroredIdents {
        MirroredIdents::new(
            bare.iter().map(ToString::to_string).collect(),
            methods
                .iter()
                .map(|(ident, item)| MethodMirror {
                    ident: ident.to_string(),
                    item: item.to_string(),
                })
                .collect(),
        )
        .expect("valid mirrored sets")
    }

    /// A verified offset slices back the expected identifier.
    fn assert_slice(text: &str, off: Option<u64>, expected: &str) {
        let off = off.expect("offset is verifiable") as usize;
        assert_eq!(&text[off..off + expected.len()], expected);
    }

    const DECLS_SRC: &str = r#"pub fn helper(x: u32) -> u32 {
    fn nested() {}
    nested();
    x
}
pub struct Handle(u32);
pub enum Reason {
    Plain,
}
pub const LIMIT: u32 = 7;
static FLAG: bool = true;
type Alias = Handle;
pub trait Helper {
    fn helper();
    const LIMIT: u32;
}
impl Handle {
    pub fn state(&self) -> u32 {
        self.0
    }
}
extern "C" {
    fn foreign_fn();
}
mod inner {
    pub fn helper() -> u32 {
        1
    }
}
"#;

    #[test]
    fn decls_scopes_and_kinds() {
        let seen = mirrored(
            &[
                "helper",
                "nested",
                "Handle",
                "Reason",
                "LIMIT",
                "FLAG",
                "Alias",
                "Helper",
                "foreign_fn",
            ],
            &[("state", "UseCoverage::state")],
        );
        let facts = facts_for_source(DECLS_SRC, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        let named = |name: &str| -> Vec<&Decl> {
            facts
                .decls
                .iter()
                .filter(|decl| decl.name == name)
                .collect()
        };
        // Trait associated items (lines 14-15) never shadow: no rows.
        assert_eq!(
            named("helper")
                .iter()
                .map(|decl| decl.line)
                .collect::<Vec<_>>(),
            vec![1, 26]
        );
        assert_eq!(named("helper")[0].kind, "fn");
        assert_eq!(named("helper")[1].modules, vec!["inner".to_string()]);
        assert_eq!(named("nested").len(), 1);
        assert_eq!(named("nested")[0].line, 2);
        let anon = named("nested")[0]
            .anon
            .expect("nested fn has a block scope");
        let scope = facts
            .scopes
            .iter()
            .find(|scope| scope.id == anon)
            .expect("scope row");
        assert_eq!(scope.kind, "block");
        assert!(scope.start_line <= 2 && 2 <= scope.end_line);
        assert_eq!(named("Handle")[0].kind, "struct");
        assert_eq!(named("Reason")[0].kind, "enum");
        assert_eq!(named("LIMIT")[0].kind, "const");
        assert_eq!(named("FLAG")[0].kind, "static");
        assert_eq!(named("Alias")[0].kind, "type");
        assert_eq!(named("Helper")[0].kind, "trait");
        assert_eq!(named("foreign_fn")[0].kind, "fn");
        // Methods are scoped by their impl, never bare decls.
        assert!(named("state").is_empty());
        assert_eq!(facts.impls.len(), 1);
        assert_eq!(facts.impls[0].self_base.as_deref(), Some("Handle"));
        assert_eq!(facts.impls[0].methods.len(), 1);
        assert_eq!(facts.impls[0].methods[0].name, "state");
        assert_eq!(facts.impls[0].methods[0].line, 18);
        // Every declaration offset splices its own name.
        for decl in &facts.decls {
            assert_slice(DECLS_SRC, decl.name_off, &decl.name);
        }
        assert_slice(DECLS_SRC, facts.impls[0].methods[0].name_off, "state");
    }

    #[test]
    fn name_offsets_survive_multibyte_columns() {
        // `helper` sits after a two-byte `é` on its line: byte and
        // char columns disagree, and the verified slice still hits.
        let text = "/* \u{e9} */ fn helper() {}\n/* \u{e9} */ use a::{helper};\n";
        let seen = mirrored(&["helper"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        assert_eq!(facts.decls.len(), 1);
        assert_slice(text, facts.decls[0].name_off, "helper");
        assert_eq!(facts.uses.len(), 1);
        assert_slice(text, facts.uses[0].entries[0].seg_off, "helper");
    }

    const USES_SRC: &str = r#"use crate::owner::{Handle, helper as reh, LIMIT};
use super::mid::Reason;
use other::*;
use plain::selfish::{self};
use ::foreign::External;
pub(crate) use crate::thing::Widget;
use multi::{
    Alpha,
    Beta,
};
"#;

    #[test]
    fn use_entries_cover_every_shape() {
        let seen = mirrored(
            &[
                "Handle", "helper", "LIMIT", "Reason", "other", "selfish", "foreign", "External",
                "Widget", "Alpha", "Beta",
            ],
            &[],
        );
        let facts = facts_for_source(USES_SRC, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        assert_eq!(facts.uses.len(), 7);
        let entries = |line: usize| -> &Vec<UseEntry> {
            &facts
                .uses
                .iter()
                .find(|fact| fact.line == line)
                .expect("use row")
                .entries
        };
        let group = entries(1);
        assert_eq!(group.len(), 3);
        assert_eq!(group[0].bound, "Handle");
        assert_eq!(group[0].segments, vec!["crate", "owner", "Handle"]);
        assert_eq!(group[1].bound, "reh");
        assert_eq!(group[1].segments, vec!["crate", "owner", "helper"]);
        assert_eq!(group[2].bound, "LIMIT");
        assert!(!group[0].glob && !group[0].leading_colon);
        for entry in group {
            let last = entry.segments.last().expect("segment");
            assert_slice(USES_SRC, entry.seg_off, last);
        }
        let super_use = entries(2);
        assert_eq!(super_use[0].segments, vec!["super", "mid", "Reason"]);
        assert!(
            !facts
                .uses
                .iter()
                .find(|fact| fact.line == 2)
                .expect("row")
                .is_pub
        );
        let glob = entries(3);
        assert!(glob[0].glob);
        assert_eq!(glob[0].segments, vec!["other"]);
        let zelf = entries(4);
        assert_eq!(zelf[0].bound, "selfish");
        assert_eq!(zelf[0].segments, vec!["plain", "selfish"]);
        assert_slice(USES_SRC, zelf[0].seg_off, "selfish");
        let rooted = entries(5);
        assert!(rooted[0].leading_colon);
        assert_eq!(rooted[0].segments, vec!["foreign", "External"]);
        let gated = facts.uses.iter().find(|fact| fact.line == 6).expect("row");
        assert!(gated.is_pub);
        assert_eq!(gated.entries[0].bound, "Widget");
        let multi = facts.uses.iter().find(|fact| fact.line == 7).expect("row");
        assert_eq!(multi.end_line, 10);
        assert_eq!(multi.entries.len(), 2);
        assert_slice(USES_SRC, multi.entries[1].seg_off, "Beta");
        // Use segments are `use`-class occurrences for R rows.
        let uses: Vec<(&str, usize)> = facts
            .occurrences
            .iter()
            .filter(|hit| hit.class == "use")
            .map(|hit| (hit.ident.as_str(), hit.line))
            .collect();
        for (ident, line) in [
            ("Handle", 1),
            ("helper", 1),
            ("LIMIT", 1),
            ("Reason", 2),
            ("other", 3),
            ("selfish", 4),
            ("foreign", 5),
            ("External", 5),
            ("Widget", 6),
            ("Alpha", 7),
            ("Beta", 7),
        ] {
            assert!(
                uses.contains(&(ident, line)),
                "missing use occurrence {ident}@{line}"
            );
        }
    }

    const USEOWNERS_SRC: &str = r#"use crate::owner::LIMIT;
mod inner {
    use crate::owner::LIMIT;
    pub fn f() -> u32 {
        1
    }
}
pub fn g() -> u32 {
    use crate::owner::LIMIT;
    let _ = 1;
    2
}
"#;

    const PLAINCONDS_SRC: &str = r#"pub const LIMIT: u32 = 7;
pub fn f(x: u32) -> u32 {
    if LIMIT == 1 {
        1
    } else if x > LIMIT {
        2
    } else {
        3
    }
}
pub fn h(x: u32) -> u32 {
    while x > LIMIT {
        break;
    }
    0
}
pub fn k() -> u32 {
    if done(|LIMIT| LIMIT > 0) {
        1
    } else {
        0
    }
}
"#;

    #[test]
    fn plain_conditions_collect_no_const_candidates() {
        // A plain `if`/`while` condition is an expression, never a
        // refutable pattern: mirrored idents there (including inside
        // a closure in the condition) must not candidate.
        let seen = mirrored(&["LIMIT"], &[]);
        let facts = facts_for_source(PLAINCONDS_SRC, &seen);
        assert!(facts.parsed);
        assert!(
            facts.patterns.is_empty(),
            "plain conditions collected: {:?}",
            facts.patterns
        );
    }

    const LETRHS_SRC: &str = r#"pub const LIMIT: u32 = 7;
pub fn g(o: Option<u32>) -> u32 {
    if let Some(y) = LIMIT {
        y
    } else {
        0
    }
}
pub fn h(o: Option<u32>) -> u32 {
    if let Some(z) = check(LIMIT) {
        z
    } else {
        0
    }
}
pub fn w(o: Option<u32>) -> u32 {
    while let Some(v) = LIMIT {
        break;
    }
    0
}
"#;

    #[test]
    fn let_scrutinees_collect_no_const_candidates() {
        // The scrutinee of `if let` / `while let` is an expression:
        // mirrored idents there (direct or nested in a call) must
        // not candidate; only the pattern side collects.
        let seen = mirrored(&["LIMIT"], &[]);
        let facts = facts_for_source(LETRHS_SRC, &seen);
        assert!(facts.parsed);
        assert!(
            facts.patterns.is_empty(),
            "scrutinees collected: {:?}",
            facts.patterns
        );
    }

    const FNPARAMS_SRC: &str = r#"pub fn f(LIMIT: u32, x: u32) -> u32 {
    LIMIT + x
}
"#;

    #[test]
    fn fn_params_bind_never_candidate() {
        // Function parameters are bindings, never refutable const
        // uses: a mirrored parameter name must not candidate (naming
        // a parameter like an in-scope const is E0005, so parameters
        // can only shadow when no const is in scope).
        let seen = mirrored(&["LIMIT"], &[]);
        let facts = facts_for_source(FNPARAMS_SRC, &seen);
        assert!(facts.parsed);
        assert!(
            facts.patterns.is_empty(),
            "params collected: {:?}",
            facts.patterns
        );
    }

    const NESTEDCONDS_SRC: &str = r#"pub const LIMIT: u32 = 7;
pub fn f(x: u32, o: Option<u32>) -> u32 {
    if let Some(LIMIT) = x && matches!(o, Some(LIMIT)) {
        1
    } else {
        0
    }
}
"#;

    #[test]
    fn nested_pattern_groups_keep_both_rows() {
        // A `matches!` inside an `if let` chain nests groups: both
        // the chain row and the matches row survive (a flat group
        // state would clobber the outer consts silently).
        let seen = mirrored(&["LIMIT"], &[]);
        let facts = facts_for_source(NESTEDCONDS_SRC, &seen);
        assert!(facts.parsed);
        let chain: Vec<&PatternFact> = facts
            .patterns
            .iter()
            .filter(|pattern| pattern.kind == "if_let")
            .collect();
        assert_eq!(chain.len(), 1, "chain row lost: {:?}", facts.patterns);
        assert_eq!(chain[0].consts.len(), 1);
        let inner: Vec<&PatternFact> = facts
            .patterns
            .iter()
            .filter(|pattern| pattern.kind == "matches")
            .collect();
        assert_eq!(inner.len(), 1, "matches row lost: {:?}", facts.patterns);
        assert_eq!(inner[0].consts.len(), 1);
    }

    const CFGIMPL_SRC: &str = r#"macro_rules! maker {
    () => {
        #[cfg(test)]
        impl Handle {
        }
    };
}
"#;

    #[test]
    fn cfg_bearing_impl_macros_flag_both_signals() {
        // The audit's refusal trigger: a macro definition holding
        // an `impl` behind `#[cfg(...)]` flags both the item
        // keyword and the cfg tokens.
        let seen = mirrored(&["Handle"], &[]);
        let facts = facts_for_source(CFGIMPL_SRC, &seen);
        assert!(facts.parsed);
        let def = facts
            .macros
            .iter()
            .find(|mac| mac.kind == "def")
            .expect("def fact");
        assert!(def.item_keywords.contains(&"impl".to_string()));
        assert!(def.has_cfg_tokens);
        let idents: Vec<&str> = facts
            .macro_idents
            .iter()
            .filter(|hit| hit.context == "def-body")
            .map(|hit| hit.ident.as_str())
            .collect();
        assert!(idents.contains(&"Handle"), "{idents:?}");
    }

    #[test]
    fn use_facts_record_lexical_owners() {
        // Every `use` carries its lexical owner (inline-module path
        // plus block scope): only top-level uses resolve file-wide.
        let seen = mirrored(&["LIMIT"], &[]);
        let facts = facts_for_source(USEOWNERS_SRC, &seen);
        assert!(facts.parsed);
        assert_eq!(facts.uses.len(), 3);
        let top = facts.uses.iter().find(|fact| fact.line == 1).expect("row");
        assert!(top.modules.is_empty());
        assert!(top.anon.is_none());
        let inner = facts.uses.iter().find(|fact| fact.line == 3).expect("row");
        assert_eq!(inner.modules, vec!["inner".to_string()]);
        assert!(inner.anon.is_none());
        let blocked = facts.uses.iter().find(|fact| fact.line == 9).expect("row");
        assert!(blocked.modules.is_empty());
        assert!(blocked.anon.is_some());
    }

    const MODS_SRC: &str = r#"#[path = "real.rs"]
pub mod renamed;
pub mod sibling;
pub mod inline {
    pub mod nested;
    pub fn helper() {}
}
include!("shared.rs");
fn f() {
    include!(concat!("a", ".rs"));
}
"#;

    #[test]
    fn mods_paths_scopes_and_includes() {
        let seen = mirrored(&["helper"], &[]);
        let facts = facts_for_source(MODS_SRC, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        assert_eq!(facts.mods.len(), 4);
        let renamed = facts
            .mods
            .iter()
            .find(|fact| fact.name == "renamed")
            .expect("mod");
        assert!(!renamed.inline);
        assert_eq!(renamed.path_attr.as_deref(), Some("real.rs"));
        assert_eq!(renamed.line, 2);
        let inline = facts
            .mods
            .iter()
            .find(|fact| fact.name == "inline")
            .expect("mod");
        assert!(inline.inline);
        assert_eq!(facts.path_attrs.len(), 1);
        assert_eq!(facts.path_attrs[0].value, "real.rs");
        assert_eq!(facts.path_attrs[0].line, 1);
        let scopes: Vec<(&str, usize, usize)> = facts
            .scopes
            .iter()
            .map(|scope| (scope.kind.as_str(), scope.start_line, scope.end_line))
            .collect();
        assert_eq!(scopes, vec![("mod", 4, 7)]);
        assert_eq!(facts.decls.len(), 1);
        assert_eq!(facts.decls[0].modules, vec!["inline".to_string()]);
        assert_eq!(facts.includes.len(), 1);
        assert_eq!(facts.includes[0].target, "shared.rs");
        assert_eq!(facts.includes[0].line, 8);
        assert!(facts.includes[0].module_level);
        assert_eq!(facts.include_dynamic, vec![10]);
    }

    const CFG_SRC: &str = r#"#![cfg(unix)]
use crate::Handle;
#[cfg(windows)]
pub fn helper() {}
pub struct Handle {
    #[cfg(target_os = "linux")]
    pub field: u32,
}
pub enum Reason {
    #[cfg(feature = "x")]
    Plain,
}
#[cfg(not(test))]
pub mod tests;
fn f(#[cfg(unix)] arg: u32) {
    #[cfg(debug_assertions)]
    let x = 1;
    #[cfg(target_arch = "x86_64")]
    helper();
}
#[cfg_attr(not(test), allow(dead_code))]
pub fn attr_fn() {}
"#;

    #[test]
    fn cfg_regions_cover_every_attr_position() {
        let seen = mirrored(&["Handle", "helper"], &[]);
        let facts = facts_for_source(CFG_SRC, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        let regions: Vec<(&str, usize, usize)> = facts
            .cfg_regions
            .iter()
            .map(|region| {
                (
                    region.predicate.as_str(),
                    region.start_line,
                    region.end_line,
                )
            })
            .collect();
        for (predicate, start, end) in [
            ("unix", 1, 22),
            ("windows", 3, 4),
            ("target_os = \"linux\"", 6, 7),
            ("feature = \"x\"", 10, 11),
            ("not(test)", 13, 14),
            ("unix", 15, 15),
            ("debug_assertions", 16, 17),
            ("target_arch = \"x86_64\"", 18, 19),
        ] {
            assert!(
                regions.contains(&(predicate, start, end)),
                "missing region {predicate} {start}-{end} in {regions:?}"
            );
        }
        // The audit is complete: every `cfg` seen has a region.
        for seen_attr in facts.cfg_seen.iter().filter(|row| row.form == "cfg") {
            assert!(
                facts.cfg_regions.iter().any(|region| {
                    region.predicate == seen_attr.predicate && region.start_line == seen_attr.line
                }),
                "unattached cfg at line {}",
                seen_attr.line
            );
        }
        assert_eq!(facts.cfg_attrs.len(), 1);
        assert_eq!(facts.cfg_attrs[0].predicate, "not(test)");
        assert_eq!(facts.cfg_attrs[0].inner, "allow(dead_code)");
        assert_eq!(facts.cfg_attrs[0].line, 21);
        let gated = facts
            .mods
            .iter()
            .find(|fact| fact.name == "tests")
            .expect("mod");
        assert_eq!(gated.direct_cfgs, vec!["not(test)".to_string()]);
    }

    const PATTERNS_SRC: &str = r#"pub const LIMIT: u32 = 7;
pub fn f(x: u32, o: Option<u32>) -> u32 {
    let plain = LIMIT;
    let m = match x {
        LIMIT => 1,
        Some(LIMIT) | None => 2,
        S { field: LIMIT } => 3,
        _ => 0,
    };
    let _ = matches!(o, Some(LIMIT));
    let _ = assert_matches!(o, LIMIT);
    if let Some(LIMIT) = o {
        1
    } else {
        0
    };
    if true && 1 == 1 {
        2
    } else {
        3
    };
    while let Some(LIMIT) = o {
        break;
    }
    let Some(LIMIT) = o else {
        return 0;
    };
    for x in [1, 2] {
        let _ = x;
    }
    if let Some(LIMIT) = o
        && let Some(LIMIT) = o
    {
        4
    };
    m
}
fn g(LIMIT: u32) {}
"#;

    #[test]
    fn patterns_cover_every_refutable_context() {
        let seen = mirrored(&["LIMIT"], &[]);
        let facts = facts_for_source(PATTERNS_SRC, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        let rows: Vec<(&str, usize, Option<&str>)> = facts
            .patterns
            .iter()
            .flat_map(|pattern| {
                pattern.consts.iter().map(|hit| {
                    assert_eq!(hit.ident, "LIMIT");
                    (pattern.kind.as_str(), hit.line, pattern.via.as_deref())
                })
            })
            .collect();
        for row in [
            ("match_arm", 5, None),
            ("match_arm", 6, None),
            ("match_arm", 7, None),
            ("matches", 10, Some("matches")),
            ("matches", 11, Some("assert_matches")),
            ("if_let", 12, None),
            ("while_let", 22, None),
            ("let_else", 25, None),
            ("if_let", 31, None),
            ("if_let", 32, None),
        ] {
            assert!(
                rows.contains(&row),
                "missing pattern row {row:?} in {rows:?}"
            );
        }
        assert_eq!(rows.len(), 10);
        // A let-chain collects into ONE row: both lets share the
        // condition's context. Without the `if`-level open each
        // `let` emits its own row (the R2 mutant splits this).
        let chain: Vec<&PatternFact> = facts
            .patterns
            .iter()
            .filter(|pattern| pattern.kind == "if_let" && pattern.line == 31)
            .collect();
        assert_eq!(
            chain.len(),
            1,
            "let-chain splits rows: {:?}",
            facts.patterns
        );
        assert_eq!(chain[0].consts.len(), 2);
        // Every context variant is exercised by this fixture.
        for context in [
            "match_arm",
            "let_else",
            "if_let",
            "while_let",
            "matches",
            "plain_let",
            "for_loop",
            "param",
        ] {
            assert!(
                facts.pattern_contexts.get(context).copied().unwrap_or(0) > 0,
                "context {context} never visited"
            );
        }
        // Plain `let` initializers are expression positions.
        let paths: Vec<usize> = facts
            .occurrences
            .iter()
            .filter(|hit| hit.ident == "LIMIT" && hit.class == "path")
            .map(|hit| hit.line)
            .collect();
        assert!(paths.contains(&3), "let initializer is a path mention");
    }

    const BINDINGS_SRC: &str = r#"pub const LIMIT: u32 = 7;
pub fn f(x: u32) -> u32 {
    match x {
        mut y => 1,
        ref z => 2,
        w @ _ => 3,
        LIMIT => 4,
        mut LIMIT => 5,
        ref LIMIT => 6,
        LIMIT @ _ => 7,
    }
}
"#;

    #[test]
    fn binding_forms_are_not_const_candidates() {
        let seen = mirrored(&["LIMIT"], &[]);
        let facts = facts_for_source(BINDINGS_SRC, &seen);
        assert!(facts.parsed);
        assert_eq!(facts.patterns.len(), 1);
        assert_eq!(facts.patterns[0].consts[0].line, 7);
        // `mut`/`ref`/`@` bind; only line 7 names the const.
        let path_lines: Vec<usize> = facts
            .occurrences
            .iter()
            .filter(|hit| hit.class == "path")
            .map(|hit| hit.line)
            .collect();
        assert_eq!(path_lines, vec![7]);
    }

    #[test]
    fn qualified_and_range_patterns_self_report() {
        // `E::LIMIT` and `0..LIMIT` must resolve at their site: a
        // rename breaks them loudly, so the scan stays silent.
        let text = "pub fn f(x: u32) -> u32 {\n    match x {\n        E::LIMIT => 1,\n        0..LIMIT => 2,\n        _ => 0,\n    }\n}\n";
        let seen = mirrored(&["LIMIT"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        assert!(facts.patterns.is_empty());
        // ...but unchecked regions still get their R rows.
        let path_lines: Vec<usize> = facts
            .occurrences
            .iter()
            .filter(|hit| hit.class == "path")
            .map(|hit| hit.line)
            .collect();
        assert_eq!(path_lines, vec![3, 4]);
    }

    const OCCURS_SRC: &str = r#"pub struct Handle {
    pub state: u32,
}
pub fn f(h: Handle, state: u32) -> u32 {
    let state = 1;
    let a = h.state;
    let b = h.state();
    let c = Handle { state: 2 };
    let d = Handle(state);
    state + a + b + c.state + d.0
}
impl Handle {
    pub fn state(&self) -> u32 {
        self.state
    }
}
"#;

    #[test]
    fn occurrences_classify_calls_paths_and_skips() {
        let seen = mirrored(&["Handle"], &[("state", "UseCoverage::state")]);
        let facts = facts_for_source(OCCURS_SRC, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        let hits: Vec<(&str, usize, &str)> = facts
            .occurrences
            .iter()
            .map(|hit| (hit.ident.as_str(), hit.line, hit.class.as_str()))
            .collect();
        // Paths: the parameter type, both constructors, the impl.
        for line in [4, 8, 9, 12] {
            assert!(
                hits.contains(&("Handle", line, "path")),
                "missing Handle@{line}"
            );
        }
        // Calls: only the parenthesized method call.
        assert!(hits.contains(&("state", 7, "call")));
        // Skips: field definitions and reads, bindings, method defs.
        for line in [2, 4, 5, 6, 8, 13, 14] {
            assert!(
                !hits
                    .iter()
                    .any(|(ident, hit_line, _)| *ident == "state" && *hit_line == line),
                "state should be skipped at line {line}"
            );
        }
        // ...except the local `state` read on line 10, which is
        // syntactically a path (conservative in unchecked regions).
        assert!(hits.contains(&("state", 10, "path")));
        assert!(facts.decls.iter().all(|decl| decl.name != "state"));
        assert_eq!(facts.impls[0].methods[0].line, 13);
    }

    const MACROS_SRC: &str = r#"macro_rules! helper {
    ($x:expr) => {
        helper($x)
    };
}
pub fn f() {
    helper!(LIMIT);
    matches!(1, 2);
    assert_eq!(LIMIT, 7);
    let _ = format!("{}", LIMIT);
}
"#;

    #[test]
    fn macros_stay_opaque_with_ident_mentions() {
        let seen = mirrored(&["helper", "LIMIT"], &[]);
        let facts = facts_for_source(MACROS_SRC, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        let defs: Vec<(&str, Vec<&str>)> = facts
            .macros
            .iter()
            .filter(|fact| fact.kind == "def")
            .map(|fact| {
                (
                    fact.name.as_str(),
                    fact.item_keywords.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(defs, vec![("helper", vec![])]);
        let calls: Vec<&str> = facts
            .macros
            .iter()
            .filter(|fact| fact.kind == "call")
            .map(|fact| fact.name.as_str())
            .collect();
        assert_eq!(calls, vec!["helper", "matches", "assert_eq", "format"]);
        let idents: Vec<(&str, usize, &str, &str)> = facts
            .macro_idents
            .iter()
            .map(|hit| {
                (
                    hit.ident.as_str(),
                    hit.line,
                    hit.context.as_str(),
                    hit.macro_name.as_str(),
                )
            })
            .collect();
        assert_eq!(
            idents,
            vec![
                ("helper", 3, "def-body", "helper"),
                ("LIMIT", 7, "arg", "helper"),
                ("LIMIT", 9, "arg", "assert_eq"),
                ("LIMIT", 10, "arg", "format"),
            ]
        );
        // `matches!(1, 2)` parses structurally: no opaque idents.
        assert!(facts.patterns.is_empty());
        assert!(facts.occurrences.is_empty());
    }

    #[test]
    fn macro_token_paths_group_qualified_idents() {
        // `::` runs group as paths (never spanning groups);
        // single colons, bangs and turbofish break them; lone
        // idents stay lone. Each token lands in exactly one list.
        let text = "macro_rules! m {\n    ($x:expr) => {\n        d::LIMIT + other + S { f: 1 } + a!(b::C) + Foo::<u32>::D + $crate::E\n    };\n}\n";
        let seen = mirrored(
            &["LIMIT", "D", "E", "other", "S", "f", "C", "b", "a", "Foo"],
            &[],
        );
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        let paths: Vec<(Vec<&str>, usize)> = facts
            .macro_paths
            .iter()
            .map(|path| {
                (
                    path.segments.iter().map(|hit| hit.ident.as_str()).collect(),
                    path.line,
                )
            })
            .collect();
        assert_eq!(
            paths,
            vec![
                (vec!["$crate", "E"], 3),
                (vec!["b", "C"], 3),
                (vec!["d", "LIMIT"], 3),
            ]
        );
        let mut lone: Vec<&str> = facts
            .macro_idents
            .iter()
            .map(|hit| hit.ident.as_str())
            .collect();
        lone.sort();
        // `a` (bang breaks), `Foo`, `D` (turbofish breaks), `S`,
        // `f`, `other`; `u32`, `x`, `expr` unmirrored.
        assert_eq!(lone, vec!["D", "Foo", "S", "a", "f", "other"]);
    }

    #[test]
    fn invoked_item_macros_list_keywords_and_idents() {
        let text = "macro_rules! maker {\n    () => {\n        impl Handle {\n            fn state(&self) {}\n        }\n    };\n}\n";
        let seen = mirrored(&["Handle"], &[("state", "UseCoverage::state")]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        assert_eq!(facts.macros.len(), 1);
        assert_eq!(
            facts.macros[0].item_keywords,
            vec!["fn".to_string(), "impl".to_string()]
        );
        let idents: Vec<&str> = facts
            .macro_idents
            .iter()
            .map(|hit| hit.ident.as_str())
            .collect();
        assert!(idents.contains(&"Handle"));
        assert!(idents.contains(&"state"));
    }

    #[test]
    fn sig_mentions_cover_params_returns_and_generics() {
        let text = "pub fn make() -> Handle {\n    Handle\n}\nfn takes(h: Handle, x: u32) {}\nfn generic<T: Helper>(value: T) -> T {\n    value\n}\n";
        let seen = mirrored(&["Handle", "Helper"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        let sigs: Vec<(&str, Vec<&str>)> = facts
            .sig_mentions
            .iter()
            .map(|sig| {
                (
                    sig.name.as_str(),
                    sig.mentions.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            sigs,
            vec![
                ("make", vec!["Handle"]),
                ("takes", vec!["Handle"]),
                ("generic", vec!["Helper"]),
            ]
        );
    }

    const DOCS_SRC: &str = r#"//! Crate docs mention [Handle] here.
/// A helper ([helper]) with a doctest:
/// ```
/// let h = Handle(0);
/// ```
/// After the fence [LIMIT] links again.
pub fn helper() {}
/** Block docs with [Handle] and a fence:
```rust
let _ = LIMIT;
```
*/
pub const LIMIT: u32 = 7;
/// Prose mentions Handle without brackets are not links.
pub struct Handle;
"#;

    #[test]
    fn doc_links_and_doctests_follow_fragments() {
        let seen = mirrored(&["Handle", "helper", "LIMIT"], &[]);
        let facts = facts_for_source(DOCS_SRC, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        let fences: Vec<(usize, usize)> = facts
            .doctests
            .iter()
            .map(|range| (range.start_line, range.end_line))
            .collect();
        assert_eq!(fences, vec![(4, 4), (10, 10)]);
        let links: Vec<(usize, Vec<&str>)> = facts
            .doc_links
            .iter()
            .map(|link| (link.line, link.idents.iter().map(String::as_str).collect()))
            .collect();
        assert_eq!(
            links,
            vec![
                (1, vec!["Handle"]),
                (2, vec!["helper"]),
                (6, vec!["LIMIT"]),
                (8, vec!["Handle"]),
            ]
        );
    }

    #[test]
    fn mirrored_sets_validate_strictly() {
        assert!(MirroredIdents::new(vec![], vec![]).is_ok());
        assert!(MirroredIdents::new(vec!["".to_string()], vec![]).is_err());
        assert!(MirroredIdents::new(vec!["9bad".to_string()], vec![]).is_err());
        assert!(MirroredIdents::new(vec!["a".to_string(), "a".to_string()], vec![]).is_err());
        assert!(
            MirroredIdents::new(
                vec!["state".to_string()],
                vec![MethodMirror {
                    ident: "state".to_string(),
                    item: "UseCoverage::state".to_string(),
                }],
            )
            .is_err()
        );
        assert!(
            MirroredIdents::new(
                vec![],
                vec![MethodMirror {
                    ident: "state".to_string(),
                    item: "state".to_string(),
                }],
            )
            .is_err()
        );
        let sorted = MirroredIdents::new(
            vec!["b".to_string(), "a".to_string()],
            vec![
                MethodMirror {
                    ident: "y".to_string(),
                    item: "S::y".to_string(),
                },
                MethodMirror {
                    ident: "x".to_string(),
                    item: "S::x".to_string(),
                },
            ],
        )
        .expect("valid");
        assert_eq!(sorted.bare, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(sorted.methods[0].ident, "x");
        assert_eq!(sorted.methods[1].ident, "y");
    }

    #[test]
    fn parse_failures_and_read_errors_stay_loud() {
        let seen = mirrored(&["Handle"], &[]);
        let broken = facts_for_source("pub fn broken( {", &seen);
        assert!(!broken.parsed);
        assert!(!broken.parse_error.as_deref().unwrap_or_default().is_empty());
        assert!(!broken.read_error);
        assert!(!broken.text_sha.is_empty());
        let lane = tempfile::tempdir().expect("tempdir");
        let missing = facts_for_tree(lane.path(), &["no-such-file.rs".to_string()], &seen);
        let facts = &missing.files["no-such-file.rs"];
        assert!(!facts.parsed);
        assert!(facts.read_error);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked = lane.path().join("locked.rs");
            std::fs::write(&locked, "pub fn f() {}\n").expect("write");
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
                .expect("chmod");
            let denied = facts_for_tree(lane.path(), &["locked.rs".to_string()], &seen);
            assert!(denied.files["locked.rs"].read_error);
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644))
                .expect("restore");
        }
    }

    #[test]
    fn qualified_paths_carry_segments_and_lines() {
        let text = "use crate::Handle;\npub fn f() {\n    let a = Handle;\n    let b = crate::owner::Handle;\n    let c = self::Handle;\n    let d: Option<Handle> = None;\n}\n";
        let seen = mirrored(&["Handle"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        let paths: Vec<(Vec<&str>, usize)> = facts
            .qualified_paths
            .iter()
            .map(|path| {
                (
                    path.segments.iter().map(String::as_str).collect(),
                    path.line,
                )
            })
            .collect();
        // `Option<Handle>` nests two single-segment paths; it is
        // not one qualified path.
        assert_eq!(
            paths,
            vec![
                (vec!["crate", "owner", "Handle"], 4),
                (vec!["self", "Handle"], 5),
            ]
        );
        let bare: Vec<usize> = facts
            .occurrences
            .iter()
            .filter(|hit| hit.class == "path" && !hit.qualified)
            .map(|hit| hit.line)
            .collect();
        assert_eq!(bare, vec![3, 6]);
        let qualified: Vec<usize> = facts
            .occurrences
            .iter()
            .filter(|hit| hit.class == "path" && hit.qualified)
            .map(|hit| hit.line)
            .collect();
        assert_eq!(qualified, vec![4, 5]);
    }

    #[test]
    fn matches_guards_split_pattern_from_expression() {
        // `matches!(x, pat if guard)`: the pattern yields
        // candidates while the guard visits as an expression
        // (its bindings are locals, never candidates).
        let text = "pub fn f(o: Option<u32>, s: S) -> bool {\n    let a = matches!(o, Some(LIMIT) if LIMIT > 0);\n    let b = matches!(s, S { #[cfg(windows)] f: 1 });\n    a && b\n}\n";
        let seen = mirrored(&["LIMIT"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        assert_eq!(facts.patterns.len(), 1);
        assert_eq!(facts.patterns[0].kind, "matches");
        assert_eq!(facts.patterns[0].consts.len(), 1);
        assert_eq!(facts.patterns[0].consts[0].ident, "LIMIT");
        // The guard's LIMIT is an expression mention (occurrence),
        // and the `#[cfg]` inside stays opaque and loud.
        assert!(facts.occurrences.iter().any(|hit| hit.line == 2));
        assert!(
            facts
                .unclassified
                .iter()
                .any(|row| row.reason == "matches-attr-present")
        );
    }

    #[test]
    fn cfg_tokens_and_opaque_matches_are_flagged() {
        let text = "pub fn f(o: Option<u32>) {\n    let _ = matches!(o, foo bar);\n    let _ = gated!(cfg!(unix), LIMIT);\n}\n";
        let seen = mirrored(&["LIMIT", "foo", "bar"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        let gated = facts
            .macros
            .iter()
            .find(|mac| mac.name == "gated")
            .expect("call fact");
        assert!(gated.has_cfg_tokens);
        let matches_call = facts
            .macros
            .iter()
            .find(|mac| mac.name == "matches")
            .expect("call fact");
        assert!(!matches_call.has_cfg_tokens);
        let opaque: Vec<(&str, &str)> = facts
            .unclassified
            .iter()
            .map(|row| (row.reason.as_str(), row.detail.as_str()))
            .collect();
        assert_eq!(opaque, vec![("matches-pattern-opaque", "matches")]);
        // The failed pattern still yields conservative arg mentions.
        let idents: Vec<&str> = facts
            .macro_idents
            .iter()
            .map(|hit| hit.ident.as_str())
            .collect();
        assert!(idents.contains(&"foo"));
        assert!(idents.contains(&"bar"));
        assert!(idents.contains(&"LIMIT"));
    }

    #[test]
    fn use_tree_entry_attrs_fail_the_whole_parse() {
        // syn rejects attributes on use-tree entries outright, so
        // such files take the loud parse-failed fallback (never a
        // silent drop of the gate).
        let text = "use owner::{Handle, #[cfg(unix)] helper};\n";
        let seen = mirrored(&["Handle", "helper"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(!facts.parsed);
        assert!(!facts.parse_error.as_deref().unwrap_or_default().is_empty());
    }

    #[test]
    fn attr_token_mentions_join_macro_idents() {
        let text = "#[track(Handle)]\npub fn f() {}\n";
        let seen = mirrored(&["Handle"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        assert!(facts.occurrences.is_empty());
        assert_eq!(facts.macro_idents.len(), 1);
        assert_eq!(facts.macro_idents[0].ident, "Handle");
        assert_eq!(facts.macro_idents[0].macro_name, "attr:track");
    }

    #[test]
    fn pattern_attrs_form_single_regions() {
        // Closure params and struct-pattern fields carry stable
        // `cfg`s; each attribute yields exactly one region and
        // one audit row (no double visit through pat/expr paths).
        let text = "pub struct S {\n    pub f: u32,\n}\n pub fn g(s: S, o: Option<u32>) -> u32 {\n    let h = |#[cfg(windows)] x: u32| x;\n    let total = match s {\n        S { #[cfg(windows)] f: y } => y,\n        _ => 0,\n    };\n    h(total) + o.unwrap_or(0)\n}\n";
        let seen = mirrored(&["Handle"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        assert_eq!(facts.cfg_regions.len(), 2);
        assert_eq!(facts.cfg_seen.len(), 2);
        let lines: Vec<usize> = facts
            .cfg_regions
            .iter()
            .map(|region| region.start_line)
            .collect();
        assert_eq!(lines, vec![5, 7]);
    }

    #[test]
    fn call_argument_attrs_form_regions() {
        // Attributes on call arguments are stable Rust (found by
        // the census in `src/attach/inventory.rs`); the uniform
        // expression rule covers them exactly once.
        let text = "fn f() {\n    prepare(a, #[cfg(windows)] b);\n}\n";
        let seen = mirrored(&["Handle"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        assert_eq!(facts.cfg_regions.len(), 1);
        assert_eq!(facts.cfg_regions[0].predicate, "windows");
        assert_eq!(facts.cfg_seen.len(), 1);
    }

    #[test]
    fn tail_macro_attrs_visit_once() {
        // A statement-position macro with attributes must not
        // double-count through the statement and macro paths.
        let text = "fn f() {\n    #[cfg(windows)]\n    m!();\n}\n";
        let seen = mirrored(&["Handle"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        assert_eq!(facts.cfg_regions.len(), 1);
        assert_eq!(facts.cfg_seen.len(), 1);
    }

    #[test]
    fn exotic_attr_positions_form_regions() {
        // Bare fn args, field values and C-variadic `...` all
        // accept attributes; each yields exactly one region.
        let text = "pub struct S {\n    pub f: u32,\n}\nfn takes(_: fn(#[cfg(windows)] u32)) {}\nfn makes() -> S {\n    S { #[cfg(windows)] f: 1 }\n}\n";
        let seen = mirrored(&["Handle"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        assert_eq!(facts.cfg_regions.len(), 2);
        let text = "pub unsafe extern \"C\" fn v(x: u32, #[cfg(windows)] ...) {}\n";
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        assert_eq!(facts.cfg_regions.len(), 1);
    }

    #[test]
    fn inline_inner_attrs_join_the_mod_regions() {
        // syn folds `#![...]` into the enclosing mod's attrs, so
        // inner gates region the whole inline module like outer.
        let text = "pub mod m {\n    #![cfg(windows)]\n    pub fn f() {}\n}\n";
        let seen = mirrored(&["Handle"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        assert!(facts.unclassified.is_empty());
        assert_eq!(facts.cfg_regions.len(), 1);
        assert_eq!(facts.cfg_regions[0].predicate, "windows");
        assert_eq!(facts.cfg_regions[0].start_line, 2);
        assert_eq!(facts.cfg_regions[0].end_line, 4);
    }

    #[test]
    fn matches_attrs_stay_opaque_and_loud() {
        let text = "pub fn f(s: S) -> bool {\n    matches!(s, S { #[cfg(windows)] f: 1 })\n}\n";
        let seen = mirrored(&["Handle"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        let reasons: Vec<&str> = facts
            .unclassified
            .iter()
            .map(|row| row.reason.as_str())
            .collect();
        assert_eq!(reasons, vec!["matches-attr-present"]);
        assert!(facts.patterns.is_empty());
    }

    #[test]
    fn finish_reports_census_mismatches() {
        // The wiring (not just the pure function): a hand-built
        // collector whose processed set disagrees with the census
        // lands unclassified rows for both surpluses.
        let mirrored = MirroredIdents::new(Vec::new(), Vec::new()).expect("mirrored");
        let text = "pub fn f() {}\n";
        let mut collector = Collector::new(text, mirrored.all(), "0".repeat(16));
        collector.processed.push((1, "cfg".to_string()));
        let census = vec![(1, "cfg".to_string()), (1, "doc".to_string())];
        let facts = collector.finish(&census);
        let reasons: Vec<(&str, &str)> = facts
            .unclassified
            .iter()
            .map(|row| (row.reason.as_str(), row.detail.as_str()))
            .collect();
        assert_eq!(reasons, vec![("attr-unprocessed", "doc")]);
        let facts = Collector::new(text, mirrored.all(), "0".repeat(16)).finish(&[]);
        assert!(facts.unclassified.is_empty());
    }

    #[test]
    fn reconcile_attrs_splits_both_surpluses() {
        let seen = vec![
            (1, "cfg".to_string()),
            (2, "doc".to_string()),
            (2, "doc".to_string()),
            (3, "allow".to_string()),
        ];
        let processed = vec![(1, "cfg".to_string()), (2, "doc".to_string())];
        let (missing, extra) = reconcile_attrs(&seen, &processed);
        assert_eq!(
            missing,
            vec![(2, "doc".to_string()), (3, "allow".to_string())]
        );
        assert!(extra.is_empty());
        let (missing, extra) = reconcile_attrs(&processed, &seen);
        assert!(missing.is_empty());
        assert_eq!(
            extra,
            vec![(2, "doc".to_string()), (3, "allow".to_string())]
        );
        let (missing, extra) = reconcile_attrs(&seen, &seen);
        assert!(missing.is_empty() && extra.is_empty());
    }

    #[test]
    fn finish_reconciles_census_mismatches() {
        // The wiring, not just the function: a census entry the
        // collector never processed (and a processed entry the
        // census never saw) must surface as unclassified rows.
        // Dropping the reconcile call in `finish` loses both.
        let seen = mirrored(&[], &[]);
        let all = seen.all();
        let mut collector = Collector::new("pub fn f() {}\n", all, "0".repeat(16));
        collector.processed.push((1, "cfg".to_string()));
        let facts = collector.finish(&[(2, "doc".to_string())]);
        let reasons: Vec<(&str, usize)> = facts
            .unclassified
            .iter()
            .map(|row| (row.reason.as_str(), row.line))
            .collect();
        assert!(reasons.contains(&("attr-unprocessed", 2)), "{reasons:?}");
        assert!(
            reasons.contains(&("attr-double-processed", 1)),
            "{reasons:?}"
        );
    }

    #[test]
    fn generic_param_attrs_form_regions() {
        // Attributes on generic parameters are stable Rust
        // (unlike `where`-predicate attributes), so they need
        // regions like every other attribute position.
        let text = "pub fn f<#[cfg(windows)] T>(x: T) -> T {\n    x\n}\n";
        let seen = mirrored(&["Handle"], &[]);
        let facts = facts_for_source(text, &seen);
        assert!(facts.parsed);
        assert_eq!(facts.cfg_regions.len(), 1);
        assert_eq!(facts.cfg_regions[0].predicate, "windows");
        assert_eq!(facts.cfg_regions[0].start_line, 1);
    }

    #[test]
    fn text_sha_is_stable_hex() {
        let seen = mirrored(&[], &[]);
        let first = facts_for_source("pub fn f() {}\n", &seen);
        let second = facts_for_source("pub fn f() {}\n", &seen);
        let other = facts_for_source("pub fn g() {}\n", &seen);
        assert_eq!(first.text_sha, second.text_sha);
        assert_ne!(first.text_sha, other.text_sha);
        assert_eq!(first.text_sha.len(), 16);
        assert!(first.text_sha.chars().all(|char| char.is_ascii_hexdigit()));
    }

    /// The dump path equals the in-process path: spawn this test
    /// binary with the dump filter on a fixture tree and compare
    /// the JSON against the in-process facts. No cargo-in-test.
    #[test]
    fn facts_dump_matches_in_process() {
        let lane = tempfile::tempdir().expect("tempdir");
        let root = lane.path();
        std::fs::write(
            root.join("lib.rs"),
            "pub mod user;\npub const LIMIT: u32 = 7;\n",
        )
        .expect("write lib");
        std::fs::write(
            root.join("user.rs"),
            "use crate::LIMIT;\n#[cfg(unix)]\npub fn calls(o: Option<u32>) -> u32 {\n    let Some(LIMIT) = o else { return 0; };\n    let _ = matches!(o, Some(LIMIT));\n    1\n}\n",
        )
        .expect("write user");
        let files = vec!["lib.rs".to_string(), "user.rs".to_string()];
        let mirrored =
            MirroredIdents::new(vec!["LIMIT".to_string()], Vec::new()).expect("mirrored");
        let want = facts_for_tree(root, &files, &mirrored);
        assert!(want.files["lib.rs"].parsed);
        assert!(want.files["user.rs"].parsed);

        let list_path = root.join("files.nul");
        let mut nul = Vec::new();
        for file in &files {
            nul.extend_from_slice(file.as_bytes());
            nul.push(0);
        }
        std::fs::write(&list_path, &nul).expect("write list");
        let out_path = root.join("facts.json");
        let me = std::env::current_exe().expect("current test binary");
        // Libtest names omit the crate prefix (`records::...`).
        let without_crate = std::module_path!()
            .split_once("::")
            .map(|(_, tail)| tail)
            .unwrap_or(std::module_path!());
        let parent = without_crate
            .rsplit_once("::")
            .map(|(head, _)| head)
            .unwrap_or(without_crate);
        let filter = format!("{parent}::dump_tree_facts");
        let status = std::process::Command::new(&me)
            .arg(filter)
            .arg("--exact")
            .arg("--nocapture")
            .env("P11_FACTS_OUT", &out_path)
            .env("P11_FACTS_ROOT", root)
            .env("P11_FACTS_FILES", &list_path)
            .env("P11_FACTS_BARE", "LIMIT")
            .env("P11_FACTS_METHODS", "")
            .output()
            .expect("spawn self for dump");
        assert!(
            status.status.success(),
            "dump subprocess failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
        let child_out = String::from_utf8_lossy(&status.stdout);
        assert!(
            child_out.contains("1 passed"),
            "dump subprocess ran no test (bad filter?): {child_out}"
        );
        let json = std::fs::read_to_string(&out_path).expect("read dumped JSON");
        let got: TreeFacts = serde_json::from_str(&json).expect("dumped JSON parses");
        assert_eq!(got, want);
        // The stdout frame carries the same bytes (the probe's path).
        let begin = child_out.find("P11_FACTS_BEGIN").expect("frame opens");
        let end = child_out.find("P11_FACTS_END").expect("frame closes");
        assert!(begin < end);
        let framed = child_out[begin..end]
            .lines()
            .skip(1)
            .collect::<Vec<_>>()
            .join("\n");
        let framed_facts: TreeFacts = serde_json::from_str(&framed).expect("framed JSON parses");
        assert_eq!(framed_facts, want);
    }
}
