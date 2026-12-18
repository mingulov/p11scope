//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! File-backed `mod` discovery shared by the cutscan binary and the
//! split-sources test helper (which includes this file via `#[path]`).
//! syn-based, so multi-line attributes resolve exactly as rustc sees
//! them. Anything unresolvable fails closed. Deliberate pilot subset:
//! positions needing module-path ownership state or macro expansion
//! are refused with typed errors (never a guess, never a silent skip):
//! file-backed declarations inside inline modules or blocks, `#[path]`
//! on an inline module, macro definitions mentioning `mod`, any
//! item-position macro invocation, any other macro invocation mentioning
//! `mod` or invoking `include!`. The shared v073-readers resolver will
//! handle the general case.
//!
//! This file also hosts the naive resolution core shared by the strict
//! reader and the lenient dep-info cross-check (`depcheck`): the
//! cross-check maps with the naive rules and compares the resulting
//! file SET against rustc's dep-info EXACTLY, so every naive-rule
//! deviation (non-root `lib.rs` ownership, aliasing, macro-generated
//! modules, whatever the filename extension) surfaces as a typed
//! refusal naming every unexplained file.

use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use syn::spanned::Spanned;
use syn::visit::Visit;

/// A file-backed `mod` declaration found anywhere in a file: its name,
/// its optional `#[path]` value, and its 1-based declaration line.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ModDecl {
    pub name: String,
    pub path: Option<String>,
    pub line: u32,
}

/// Every file-backed `mod` declaration in source text, in order.
/// Only top-level (file-relative) declarations are reported: anything
/// needing module-path ownership state or macro expansion is refused
/// with a typed error instead (inline-nested declarations, block-nested
/// declarations without `#[path]`, `#[path]` on an inline module,
/// macro definitions or invocations mentioning `mod`, any item-position
/// macro invocation, any `include!`). Anything else unresolvable fails
/// closed. A block-nested declaration WITH `#[path]` resolves by plain
/// file-directory join exactly like a top-level one (rustc ground truth,
/// probed at introduction time), so it stays resolvable.
pub fn mods_of_source(text: &str) -> Result<Vec<ModDecl>, String> {
    let file: syn::File =
        syn::parse_file(text).map_err(|error| format!("cannot parse: {error}"))?;
    let mut collector = ModCollector::default();
    collector.visit_file(&file);
    collector.error.map(Err).unwrap_or(Ok(collector.decls))
}

#[derive(Default)]
struct ModCollector {
    decls: Vec<ModDecl>,
    error: Option<String>,
    inline_stack: Vec<String>,
    block_depth: u32,
}

impl<'ast> syn::visit::Visit<'ast> for ModCollector {
    fn visit_block(&mut self, node: &'ast syn::Block) {
        if self.error.is_some() {
            return;
        }
        self.block_depth += 1;
        syn::visit::visit_block(self, node);
        self.block_depth -= 1;
    }

    fn visit_item(&mut self, node: &'ast syn::Item) {
        if self.error.is_some() {
            return;
        }
        // syn could not parse this item: it could hide anything,
        // including module declarations. Refuse outright.
        if let syn::Item::Verbatim(tokens) = node {
            let line = tokens
                .clone()
                .into_iter()
                .next()
                .map(|first| first.span().start().line)
                .unwrap_or(0);
            self.error = Some(format!(
                "line {line}: verbatim-item: unparsed item is outside the pilot reader subset"
            ));
            return;
        }
        syn::visit::visit_item(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if self.error.is_some() {
            return;
        }
        let line = node.mod_token.span.start().line;
        if node.content.is_none() {
            if let Some(outer) = self.inline_stack.last() {
                self.error = Some(format!(
                    "line {line}: inline-child: `mod {}` inside inline `mod {outer}` is outside the pilot reader subset",
                    node.ident
                ));
                return;
            }
            match mod_path_of(node) {
                Ok(path) => {
                    // rustc rejects a file-backed `mod` inside a block
                    // unless it carries `#[path]` (probed ground truth),
                    // so resolving one would model uncompilable code.
                    if path.is_none() && self.block_depth > 0 {
                        self.error = Some(format!(
                            "line {line}: block-child: `mod {}` inside a block without `#[path]` is outside the pilot reader subset",
                            node.ident
                        ));
                        return;
                    }
                    self.decls.push(ModDecl {
                        name: node.ident.to_string(),
                        path,
                        line: line as u32,
                    });
                }
                Err(message) => {
                    self.error = Some(format!("line {line}: {message}"));
                    return;
                }
            }
        } else {
            match mod_path_of(node) {
                Ok(None) => {}
                Ok(Some(_)) => {
                    self.error = Some(format!(
                        "line {line}: inline-path: `#[path]` on inline `mod {}` is outside the pilot reader subset",
                        node.ident
                    ));
                    return;
                }
                Err(message) => {
                    self.error = Some(format!("line {line}: {message}"));
                    return;
                }
            }
        }
        if node.content.is_some() {
            self.inline_stack.push(node.ident.to_string());
        }
        syn::visit::visit_item_mod(self, node);
        if node.content.is_some() {
            self.inline_stack.pop();
        }
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if self.error.is_some() {
            return;
        }
        // Macro tokens are opaque: no recursion into them. A macro
        // definition mentioning `mod` could expand to module
        // declarations at use sites; any other item-position invocation
        // could expand to anything, including modules.
        if node.mac.path.is_ident("macro_rules") {
            if let Some(line) = mod_token_line(&node.mac.tokens) {
                self.error = Some(format!(
                    "line {line}: macro-def-mod: `mod` inside a `macro_rules!` definition is outside the pilot reader subset"
                ));
            }
            return;
        }
        let line = node.mac.path.span().start().line;
        self.error = Some(format!(
            "line {line}: item-invoke: item-position macro invocation is outside the pilot reader subset"
        ));
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if self.error.is_some() {
            return;
        }
        // Statement/expression-position invocation: refuse file inclusion
        // by name and anything mentioning `mod` (an expansion with a
        // `#[path]` module would be a compiled file we cannot see).
        // Macro tokens are opaque: no recursion into them.
        if node
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "include")
        {
            let line = node.path.span().start().line;
            self.error = Some(format!(
                "line {line}: include: `include!` is outside the pilot reader subset"
            ));
            return;
        }
        if let Some(line) = mod_token_line(&node.tokens) {
            self.error = Some(format!(
                "line {line}: invoke-mod: `mod` inside a macro invocation is outside the pilot reader subset"
            ));
        }
        // Any include-family token inside the invocation (an unseen
        // nested `include!` would load modules we cannot see). The
        // invocation's own path is not scanned: direct data includes
        // with token-clean arguments stay readable.
        if self.error.is_none()
            && let Some(line) = include_token_line(&node.tokens)
        {
            self.error = Some(format!(
                "line {line}: invoke-include: `include` inside a macro invocation is outside the pilot reader subset"
            ));
        }
    }
}

/// 1-based line of the first `mod` keyword token in a token stream, if
/// any. Comments and string literals are single opaque tokens, so they
/// can never match; `r#mod` spells `r#mod`, not `mod`.
fn mod_token_line(tokens: &proc_macro2::TokenStream) -> Option<usize> {
    for token in tokens.clone() {
        match token {
            proc_macro2::TokenTree::Group(group) => {
                if let Some(line) = mod_token_line(&group.stream()) {
                    return Some(line);
                }
            }
            proc_macro2::TokenTree::Ident(ident) if ident == "mod" => {
                return Some(ident.span().start().line);
            }
            _ => {}
        }
    }
    None
}

/// First line of any identifier containing `include` in macro
/// invocation tokens (round 10: nested includes could load unseen
/// modules). Substring on purpose: the family has many spellings,
/// and a miss hides compilation. Literals never match.
fn include_token_line(tokens: &proc_macro2::TokenStream) -> Option<usize> {
    for token in tokens.clone() {
        match token {
            proc_macro2::TokenTree::Group(group) => {
                if let Some(line) = include_token_line(&group.stream()) {
                    return Some(line);
                }
            }
            proc_macro2::TokenTree::Ident(ident) if ident.to_string().contains("include") => {
                return Some(ident.span().start().line);
            }
            _ => {}
        }
    }
    None
}

/// The `#[path]` value of a `mod` declaration, if any. A non-literal
/// value, a doubled value, or a `path =` assignment hiding in any
/// other attribute (such as `cfg_attr`) is an error, never a guess.
fn mod_path_of(node: &syn::ItemMod) -> Result<Option<String>, String> {
    let mut found = None;
    for attr in &node.attrs {
        if attr.path().is_ident("path") {
            let syn::Meta::NameValue(named) = &attr.meta else {
                return Err("#[path] without a value".to_string());
            };
            let syn::Expr::Lit(literal) = &named.value else {
                return Err("#[path] value is not a literal".to_string());
            };
            let syn::Lit::Str(text) = &literal.lit else {
                return Err("#[path] value is not a string literal".to_string());
            };
            if text.value().is_empty() {
                return Err("empty #[path] value".to_string());
            }
            if found.replace(text.value()).is_some() {
                return Err("two #[path] values on one `mod`".to_string());
            }
        } else if attr_may_carry_path(attr) {
            return Err(
                "unsupported path form in a non-#[path] attribute (cfg_attr path?)".to_string(),
            );
        }
    }
    Ok(found)
}

/// True when an attribute other than plain `#[path]` may still carry
/// a path assignment rustc would honor: a `path = ...` nested meta at
/// any depth (the `cfg_attr` shape). Anything that does not parse as
/// nested meta cannot be one, so unparseable contents are ignored.
fn attr_may_carry_path(attr: &syn::Attribute) -> bool {
    let mut found = false;
    let _ = attr.parse_nested_meta(|meta| {
        check_nested_meta(&meta, &mut found);
        Ok(())
    });
    found
}

fn check_nested_meta(meta: &syn::meta::ParseNestedMeta<'_>, found: &mut bool) {
    if meta.path.is_ident("path") && meta.value().is_ok() {
        *found = true;
    }
    let _ = meta.parse_nested_meta(|inner| {
        check_nested_meta(&inner, found);
        Ok(())
    });
}

// ---------------------------------------------------------------------------
// Shared naive resolution core (strict reader + lenient dep-info cross-check).
// ---------------------------------------------------------------------------

/// Directory part of a repo-relative path (`""` for a top-level file).
pub fn parent_dir(rel: &str) -> String {
    rel.rsplit_once('/')
        .map_or_else(String::new, |(dir, _)| dir.to_string())
}

/// True for `tests/<name>.rs` integration-test roots (exactly one level).
pub fn is_top_level_tests_file(rel: &str) -> bool {
    rel.strip_prefix("tests/")
        .is_some_and(|rest| !rest.contains('/'))
}

/// Join a repo-relative directory and one safe path segment (a module
/// name, stem, or `mod.rs`: never empty, `.`, `..`, or absolute).
pub fn join_segment(dir: &str, part: &str) -> String {
    debug_assert!(!part.is_empty() && part != "." && part != ".." && !part.starts_with('/'));
    if dir.is_empty() {
        part.to_string()
    } else {
        format!("{dir}/{part}")
    }
}

/// Naive plain candidates for `mod name;` in `rel`: `mod.rs`/`main.rs`/
/// `lib.rs` and top-level `tests/*.rs` resolve beside the file, anything
/// else under `<stem>/`. `<name>.rs` is tried before `<name>/mod.rs`.
///
/// NOTE: the `main.rs`/`lib.rs` filename rule is naive by design: rustc
/// grants directory ownership only to the actual crate root, so a
/// non-root `lib.rs` resolves its children differently than this rule
/// predicts. The strict reader keeps the rule (it cannot know the crate
/// root); the dep-info cross-check detects any resulting mismatch.
pub fn candidates_naive(rel: &str, name: &str) -> Vec<String> {
    let file_name = rel.rsplit('/').next().unwrap_or(rel);
    let dir = parent_dir(rel);
    let base = if file_name == "mod.rs"
        || file_name == "main.rs"
        || file_name == "lib.rs"
        || is_top_level_tests_file(rel)
    {
        dir
    } else {
        let stem = file_name.strip_suffix(".rs").unwrap_or(file_name);
        join_segment(&dir, stem)
    };
    vec![
        join_segment(&base, &format!("{name}.rs")),
        join_segment(&join_segment(&base, name), "mod.rs"),
    ]
}

/// Explicit-path join WITHOUT a root bound (lenient/depcheck use):
/// `..` past the starting directory is preserved (never clamped) and
/// absolute paths pass through verbatim, so the dep-info comparison
/// sees the true target spelling.
pub fn join_unbounded(dir: &str, path: &str) -> String {
    if path.starts_with('/') {
        return path.to_string();
    }
    let mut parts: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        } else if part == ".." {
            if parts.pop().is_none() {
                parts.push("..");
            }
        } else {
            parts.push(part);
        }
    }
    parts.join("/")
}

// ---------------------------------------------------------------------------
// Lenient discovery for the dep-info cross-check.
// ---------------------------------------------------------------------------

/// Lenient discovery output: naive declarations, literal include
/// targets with their kind, `OUT_DIR`-concat suffixes, and the raw
/// record of every include-adjacent invocation (for the committed
/// shape gate). Returned without error: anything undecidable is
/// skipped, and the dep-info SET COMPARISON backstops every skip (a
/// missed or wrongly-mapped file always surfaces as a diff refusal,
/// never a silent gap).
#[derive(Default, Debug)]
pub struct LenientOut {
    pub decls: Vec<LenientDecl>,
    pub includes: Vec<LenientInclude>,
    pub out_dir_suffixes: Vec<String>,
    pub raw: Vec<LenientRawInclude>,
    pub use_aliases: Vec<LenientUseAlias>,
    pub macro_defs: Vec<LenientMacroDef>,
}

/// A literal include target: the file-relative path, whether the
/// macro treats it as inert data (`include_str!`/`include_bytes!`)
/// or compiles it (`include!`), and the 1-based invocation line.
/// Either way the target joins the file set without its content
/// being walked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LenientInclude {
    pub target: String,
    pub data_only: bool,
    pub line: u32,
}

/// Where an include-family use sits: item, expression/statement,
/// attribute (`#[doc = ...]` and modeled `cfg_attr`), inside a
/// `macro_rules!` body, or nested inside another macro invocation's
/// tokens. Attribute position forces the `attribute-doc` triple
/// kind however the inner macro is spelled; every other position
/// takes the kind from the macro name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacroPos {
    Item,
    Expr,
    Attr,
    Body,
    Nested,
}

/// One include-adjacent invocation, exactly as scanned: the full
/// macro path, the classified argument shape, the 1-based
/// invocation line, and its position. Every site needs an exact
/// triple row (depcheck) unless its shape is gate-absolute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LenientRawInclude {
    pub path: String,
    pub shape: LenientArgShape,
    pub line: u32,
    pub column: u32,
    pub pos: MacroPos,
}

/// A `use` item naming the include family (round-8 R2): the 1-based
/// line plus the rendered use-tree. Any spelling (plain, renamed,
/// grouped, re-exported) refuses unless allowlisted: an alias makes
/// macro identity unprovable from syntax.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LenientUseAlias {
    pub line: u32,
    pub path: String,
}

/// A `macro_rules!` definition whose body mentions the include
/// family or `concat!` (round-8 R3): the 1-based line plus the macro
/// name. Expansion is unknowable, so the definition refuses unless
/// allowlisted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LenientMacroDef {
    pub line: u32,
    pub name: String,
}

/// Classified include-macro argument shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LenientArgShape {
    /// A single string literal (file-relative target).
    Literal(String),
    /// `concat!(env!("OUT_DIR"), lit, ...)` (evaluated suffix).
    OutDirConcat(String),
    /// `concat!(env!("CARGO_MANIFEST_DIR"), lit, ...)` (evaluated
    /// suffix; depcheck skips it, the shape gate requires a walked
    /// target).
    ManifestConcat(String),
    /// Anything else (unmodeled by construction).
    Other,
}

/// A naively discovered declaration: name, optional explicit path,
/// declaration line, and enclosing inline-module path (for logical
/// directory computation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LenientDecl {
    pub name: String,
    pub path: Option<String>,
    pub line: u32,
    pub inline_path: Vec<String>,
}

/// Naive `mod` + include discovery over source text. Reports every
/// file-backed declaration anywhere (top level, blocks, inline
/// modules) with its inline-module path, prunes only items gated by
/// provably-inactive `#[cfg]`, and records literal include targets
/// without walking their content. Unparseable input yields empty
/// output; path-form failures skip the declaration.
pub fn mods_of_source_lenient(text: &str, is_active: &dyn Fn(&str) -> bool) -> LenientOut {
    let mut out = LenientOut::default();
    let Ok(file) = syn::parse_file(text) else {
        return out;
    };
    let mut collector = LenientCollector {
        out: &mut out,
        is_active,
        inline_stack: Vec::new(),
    };
    collector.visit_file(&file);
    out
}

struct LenientCollector<'a> {
    out: &'a mut LenientOut,
    is_active: &'a dyn Fn(&str) -> bool,
    inline_stack: Vec<String>,
}

impl LenientCollector<'_> {
    /// True unless the item carries a `#[cfg]` evaluating to false.
    /// Unknown predicate shapes are conservative-true (kept; a real
    /// mismatch then surfaces as a dep-info diff refusal).
    fn attrs_active(&self, attrs: &[syn::Attribute]) -> bool {
        attrs
            .iter()
            .filter(|attr| attr.path().is_ident("cfg"))
            .all(|attr| {
                let syn::Meta::List(list) = &attr.meta else {
                    return true;
                };
                cfg_tokens_active(&list.tokens, self.is_active)
            })
    }

    /// Record an include-adjacent invocation. Known data macros
    /// (`include_str!`/`include_bytes!`, plus the foreign
    /// bytes-aligned form used for OUT_DIR artifacts) record literal
    /// targets file-relative like rustc, and `concat!(env!(...),
    /// lit, ...)` suffixes for the modeled environment shapes.
    /// `include!` records literal targets only. Every recorded form
    /// lands in `raw` for the shape gate; anything unrecognized is
    /// skipped (diff-backstopped).
    fn record_include(&mut self, node: &syn::Macro, pos: MacroPos) {
        let (line, column) = macro_ident_span(node);
        self.record_include_at(&macro_path(node), &node.tokens, line, column, pos, true);
        // Nested sites (round 10): token-walk every invocation's
        // tokens — an include hidden inside `assert!`/`vec!`/`format!`
        // reads at compile time exactly like a direct one.
        let nested = if pos == MacroPos::Attr {
            MacroPos::Attr
        } else {
            MacroPos::Nested
        };
        self.record_nested_uses(&node.tokens, nested);
    }

    /// Record one include-family invocation by parts: classify,
    /// raw-record, and (unless `map` is false) map literal targets
    /// and OUT_DIR suffixes exactly like a direct site.
    fn record_include_at(
        &mut self,
        path: &str,
        tokens: &proc_macro2::TokenStream,
        line: u32,
        column: u32,
        pos: MacroPos,
        map: bool,
    ) {
        let last = path.rsplit("::").next().unwrap_or(path);
        let data_only = if last == "include" {
            false
        } else if last == "include_str"
            || last == "include_bytes"
            || last == "include_bytes_aligned"
        {
            true
        } else if last.contains("include") {
            // Adjacent but unmodeled (a future `include_flate!`
            // spelling): raw-recorded so the shape gate fires loudly.
            self.out.raw.push(LenientRawInclude {
                path: path.to_string(),
                shape: LenientArgShape::Other,
                line,
                column,
                pos,
            });
            return;
        } else {
            return;
        };
        let shape = classify_include_args(tokens);
        self.out.raw.push(LenientRawInclude {
            path: path.to_string(),
            shape: shape.clone(),
            line,
            column,
            pos,
        });
        if !map {
            return;
        }
        match shape {
            LenientArgShape::Literal(target) => self.out.includes.push(LenientInclude {
                target,
                data_only,
                line,
            }),
            // `concat!(env!("OUT_DIR"), ...)` under a data macro:
            // depcheck evaluates it against the unit's supplied
            // OUT_DIR candidates. Under `include!`, or any other
            // environment, it stays unmapped (diff-backstopped).
            LenientArgShape::OutDirConcat(suffix) if data_only => {
                self.out.out_dir_suffixes.push(suffix);
            }
            LenientArgShape::OutDirConcat(_)
            | LenientArgShape::ManifestConcat(_)
            | LenientArgShape::Other => {}
        }
    }

    /// Record include-family invocations inside a token stream
    /// (macro invocation arguments or a `macro_rules!` body) as
    /// sites at `pos`. Bodies never map (unexpanded bodies read
    /// nothing); invocation arguments map exactly like direct sites.
    fn record_nested_uses(&mut self, tokens: &proc_macro2::TokenStream, pos: MacroPos) {
        self.record_body_uses(tokens, pos, pos != MacroPos::Body);
    }

    /// Record include-family invocations inside a token stream
    /// (macro invocation arguments at `pos`, or a `macro_rules!`
    /// body at Body). Bodies never map (unexpanded bodies read
    /// nothing); invocation arguments map exactly like direct sites.
    /// Nested sites recurse: an include hidden two macros deep is
    /// still recorded.
    fn record_body_uses(&mut self, tokens: &proc_macro2::TokenStream, pos: MacroPos, map: bool) {
        let trees: Vec<proc_macro2::TokenTree> = tokens.clone().into_iter().collect();
        let mut index = 0;
        while index < trees.len() {
            if let Some(proc_macro2::TokenTree::Group(group)) = trees.get(index) {
                self.record_body_uses(&group.stream(), pos, map);
                index += 1;
                continue;
            }
            if let (
                Some(proc_macro2::TokenTree::Ident(name)),
                Some(proc_macro2::TokenTree::Punct(bang)),
                Some(proc_macro2::TokenTree::Group(args)),
            ) = (trees.get(index), trees.get(index + 1), trees.get(index + 2))
                && bang.as_char() == '!'
                && bang.spacing() == proc_macro2::Spacing::Alone
                && (name == "include"
                    || name == "include_str"
                    || name == "include_bytes"
                    || name == "include_bytes_aligned")
            {
                self.record_include_at(
                    &name.to_string(),
                    &args.stream(),
                    name.span().start().line as u32,
                    name.span().start().column as u32,
                    pos,
                    map,
                );
                // Recurse into the arguments as well: deeper nesting
                // (`foo!(bar!(include!(...)))`) must also record.
                self.record_body_uses(&args.stream(), pos, map);
                index += 3;
                continue;
            }
            index += 1;
        }
    }

    /// Expand a simple active `cfg_attr(pred, metas...)`: evaluate
    /// the predicate against the unit flags; when active, record
    /// `doc = macro!(...)` metas as attribute-position uses and mark
    /// any other meta carrying include-family invocations absolutely
    /// (round-10 Devin 1). Anything unparseable is skipped
    /// (diff-backstopped).
    fn record_cfg_attr(&mut self, node: &syn::Attribute) {
        let syn::Meta::List(list) = &node.meta else {
            return;
        };
        let trees: Vec<proc_macro2::TokenTree> = list.tokens.clone().into_iter().collect();
        let mut parts: Vec<Vec<proc_macro2::TokenTree>> = vec![Vec::new()];
        for tree in trees {
            if is_comma(&tree) {
                parts.push(Vec::new());
            } else if let Some(part) = parts.last_mut() {
                part.push(tree);
            }
        }
        let [pred, metas @ ..] = parts.as_slice() else {
            return;
        };
        if pred.is_empty() || metas.iter().any(Vec::is_empty) {
            return;
        }
        let pred_stream: proc_macro2::TokenStream = pred.iter().cloned().collect();
        if !cfg_tokens_active(&pred_stream, self.is_active) {
            return;
        }
        for meta in metas {
            let stream: proc_macro2::TokenStream = meta.iter().cloned().collect();
            let Ok(parsed) = syn::parse2::<syn::Meta>(stream.clone()) else {
                continue;
            };
            if let syn::Meta::NameValue(value) = parsed
                && value.path.is_ident("doc")
                && let syn::Expr::Macro(expr) = &value.value
            {
                self.record_include(&expr.mac, MacroPos::Attr);
            } else {
                self.record_attr_marker(node, &stream);
            }
        }
    }

    /// Record an absolute marker per include-family invocation found
    /// in non-`doc` attribute tokens (round-10 Devin 1): list forms
    /// and non-doc names are unmodelable, so the gate refuses them
    /// without rows.
    fn record_attr_marker(&mut self, node: &syn::Attribute, tokens: &proc_macro2::TokenStream) {
        let name = node
            .path()
            .segments
            .last()
            .map_or_else(|| "?".to_string(), |segment| segment.ident.to_string());
        for (line, column) in attr_include_lines(tokens) {
            self.out.raw.push(LenientRawInclude {
                path: format!("attr:{name}"),
                shape: LenientArgShape::Other,
                line,
                column,
                pos: MacroPos::Attr,
            });
        }
    }
}

/// Full `a::b::c` path of a macro invocation.
fn macro_path(node: &syn::Macro) -> String {
    node.path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

/// One string literal's value, or `None` for any other token tree.
fn lit_str_value(tree: &proc_macro2::TokenTree) -> Option<String> {
    let proc_macro2::TokenTree::Literal(literal) = tree else {
        return None;
    };
    syn::parse_str::<syn::LitStr>(&literal.to_string())
        .ok()
        .map(|lit| lit.value())
}

/// True for a `!` punct.
fn is_bang(tree: &proc_macro2::TokenTree) -> bool {
    matches!(tree, proc_macro2::TokenTree::Punct(mark) if mark.as_char() == '!')
}

/// Classify include-macro arguments: a single string literal, the
/// exact `concat!(env!("OUT_DIR"|"CARGO_MANIFEST_DIR"), lit, ...)`
/// shape (suffix concatenated like rustc), or `Other`. Anything
/// inexact (extra tokens, non-literal parts, another variable) is
/// `Other`: unmodeled by construction.
fn classify_include_args(tokens: &proc_macro2::TokenStream) -> LenientArgShape {
    let trees: Vec<proc_macro2::TokenTree> = tokens.clone().into_iter().collect();
    if let [only] = trees.as_slice()
        && let Some(target) = lit_str_value(only)
    {
        return LenientArgShape::Literal(target);
    }
    let [
        proc_macro2::TokenTree::Ident(name),
        bang,
        proc_macro2::TokenTree::Group(body),
    ] = trees.as_slice()
    else {
        return LenientArgShape::Other;
    };
    if name != "concat" || !is_bang(bang) {
        return LenientArgShape::Other;
    }
    let inner: Vec<proc_macro2::TokenTree> = body.stream().into_iter().collect();
    let mut parts: Vec<Vec<proc_macro2::TokenTree>> = vec![Vec::new()];
    for tree in inner {
        if is_comma(&tree) {
            parts.push(Vec::new());
            continue;
        }
        let Some(part) = parts.last_mut() else {
            return LenientArgShape::Other;
        };
        part.push(tree);
    }
    // A trailing comma leaves a final empty part; anything else
    // empty (leading/doubled commas) is malformed.
    if parts.last().is_some_and(Vec::is_empty) {
        parts.pop();
    }
    if parts.iter().any(Vec::is_empty) || parts.len() < 2 {
        return LenientArgShape::Other;
    }
    let [
        proc_macro2::TokenTree::Ident(env),
        bang,
        proc_macro2::TokenTree::Group(var),
    ] = parts[0].as_slice()
    else {
        return LenientArgShape::Other;
    };
    if env != "env" || !is_bang(bang) {
        return LenientArgShape::Other;
    }
    let var_trees: Vec<proc_macro2::TokenTree> = var.stream().into_iter().collect();
    let [only] = var_trees.as_slice() else {
        return LenientArgShape::Other;
    };
    let Some(var_name) = lit_str_value(only) else {
        return LenientArgShape::Other;
    };
    let mut suffix = String::new();
    for part in &parts[1..] {
        let [only] = part.as_slice() else {
            return LenientArgShape::Other;
        };
        let Some(piece) = lit_str_value(only) else {
            return LenientArgShape::Other;
        };
        suffix.push_str(&piece);
    }
    if var_name == "OUT_DIR" {
        LenientArgShape::OutDirConcat(suffix)
    } else if var_name == "CARGO_MANIFEST_DIR" {
        LenientArgShape::ManifestConcat(suffix)
    } else {
        LenientArgShape::Other
    }
}

impl<'ast> syn::visit::Visit<'ast> for LenientCollector<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        // File-backed declarations are reported wherever they appear
        // with their inline-module path (the dep-info diff judges
        // position mistakes). Unresolvable path forms are skipped.
        // Attributes are visited explicitly (both branches skip
        // syn's default traversal): attribute-position includes
        // (`#[doc = include_str!(...)]`) map like any other.
        if node.content.is_none() {
            if self.attrs_active(&node.attrs)
                && let Ok(path) = mod_path_of(node)
            {
                self.out.decls.push(LenientDecl {
                    name: node.ident.to_string(),
                    path,
                    line: node.mod_token.span.start().line as u32,
                    inline_path: self.inline_stack.clone(),
                });
            }
            if self.attrs_active(&node.attrs) {
                for attr in &node.attrs {
                    self.visit_attribute(attr);
                }
            }
            return;
        }
        if self.attrs_active(&node.attrs) {
            for attr in &node.attrs {
                self.visit_attribute(attr);
            }
        }
        self.inline_stack.push(node.ident.to_string());
        syn::visit::visit_item_mod(self, node);
        self.inline_stack.pop();
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        // Outer attributes first (round-9 2b: early returns must not
        // hide attribute-position includes).
        if self.attrs_active(&node.attrs) {
            for attr in &node.attrs {
                self.visit_attribute(attr);
            }
        }
        // `macro_rules!` definitions whose body mentions the include
        // family, `concat!`, or any nested macro invocation are R3
        // hits (expansion unknowable); include-family invocations
        // inside the body are additionally recorded as Body sites.
        // Anything else item-position records include targets
        // (cfg-gated) and ignores the rest.
        if node.mac.path.is_ident("macro_rules") {
            if let Some(ident) = node.ident.as_ref() {
                let tokens = &node.mac.tokens;
                if macro_body_mentions_include(tokens) || macro_body_has_invocation(tokens) {
                    self.out.macro_defs.push(LenientMacroDef {
                        line: node.mac.path.span().start().line as u32,
                        name: ident.to_string(),
                    });
                }
                self.record_body_uses(tokens, MacroPos::Body, false);
            }
            return;
        }
        if self.attrs_active(&node.attrs) {
            self.record_include(&node.mac, MacroPos::Item);
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // Statement/expression-position invocation: record include
        // targets; ignore the rest. Macro tokens are opaque.
        // (Attributes on the enclosing statement are not tracked: an
        // inactive-gated include would surface as a diff refusal.)
        self.record_include(node, MacroPos::Expr);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        // Outer attributes first (round-9 2b), then R2: any `use`
        // naming the include family (plain, renamed, grouped,
        // re-exported) is recorded; aliases make macro identity
        // unprovable from syntax, so the gate refuses them.
        if self.attrs_active(&node.attrs) {
            for attr in &node.attrs {
                self.visit_attribute(attr);
            }
        }
        if let Some(rendered) = use_tree_include_path(&node.tree) {
            self.out.use_aliases.push(LenientUseAlias {
                line: node.use_token.span.start().line as u32,
                path: rendered,
            });
        }
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        // Attribute-position include, direct (`#[doc = ...]`) or via
        // an active simple `cfg_attr` expansion (round-9 2a).
        // Sibling `#[cfg]` gating is visible only where the caller
        // evaluates it; elsewhere an inactive-gated include surfaces
        // as a diff refusal, like statement-position includes.
        // Every other attribute form is token-scanned for
        // include-family invocations (round-10 Devin 1): list forms
        // like `#[foo(include_str!(...))]` mark absolutely.
        if let syn::Meta::NameValue(value) = &node.meta
            && let syn::Expr::Macro(expr) = &value.value
        {
            if node.path().is_ident("doc") {
                self.record_include(&expr.mac, MacroPos::Attr);
                return;
            }
            // A non-doc attribute macro is itself unmodelable
            // (absolute marker), and its arguments may nest more.
            let name = node
                .path()
                .segments
                .last()
                .map_or_else(|| "?".to_string(), |segment| segment.ident.to_string());
            let (line, column) = macro_ident_span(&expr.mac);
            self.out.raw.push(LenientRawInclude {
                path: format!("attr:{name}"),
                shape: LenientArgShape::Other,
                line,
                column,
                pos: MacroPos::Attr,
            });
            self.record_attr_marker(node, &expr.mac.tokens);
            return;
        }
        if node.path().is_ident("cfg_attr") {
            self.record_cfg_attr(node);
            return;
        }
        // Every other list-form attribute is token-scanned for
        // include-family invocations (round-10 Devin 1):
        // `#[foo(include_str!(...))]` marks absolutely. Paths and
        // non-macro name-values carry no invocations.
        if let syn::Meta::List(list) = &node.meta {
            self.record_attr_marker(node, &list.tokens);
        }
        // No default recursion: attributes contain no items, uses or
        // mod declarations, and recursing would record the same
        // macro a second time through `visit_macro`.
    }
}

/// Census site key: exact per-occurrence position (round 11 —
/// per-line keys let a dropped same-line call hide).
fn site_key(file: &str, line: u32, column: u32) -> (String, u32, u32) {
    (file.to_string(), line, column)
}

/// Non-circular scanner census (round 10 B1 item 5): lex every
/// walked file independently and require every include-family
/// invocation-shaped token triple (`Ident` containing `include`,
/// lone `!`, argument group) to be a recorded site at the same
/// file, line, and column. Per occurrence, not per line (round 11):
/// two invocations on one line are two keys. Independent of the
/// collector traversal (fresh lex, own walk); the only shared input
/// is the source bytes. Comments and string contents can never match
/// (the lexer does not produce idents for them); `!=` never matches
/// (joint bang).
pub fn check_scanner_census(
    source_root: &Path,
    closure: &LenientClosure,
    crate_rel: &str,
) -> Result<(), String> {
    let mut recorded: HashSet<(String, u32, u32)> = HashSet::new();
    for (rel, raw) in &closure.raw {
        recorded.insert(site_key(rel, raw.line, raw.column));
    }
    let mut missing: Vec<String> = Vec::new();
    for (rel, prov) in &closure.files {
        if *prov != FileProvenance::Module && *prov != FileProvenance::Include {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(source_root.join(rel)) else {
            continue;
        };
        let tokens: proc_macro2::TokenStream = text
            .parse()
            .map_err(|error| format!("depcheck {crate_rel}: census cannot lex {rel}: {error}"))?;
        for (line, column) in census_include_lines(&tokens) {
            if !recorded.contains(&site_key(rel, line, column)) {
                missing.push(format!("{rel}:{line}:{column}"));
            }
        }
    }
    missing.sort();
    missing.dedup();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "depcheck {crate_rel}: census gap(s), include use without a recorded site: {}",
            missing.join(", ")
        ))
    }
}

/// Lines of include-family invocation shapes in lexed `tokens`.
fn census_include_lines(tokens: &proc_macro2::TokenStream) -> Vec<(u32, u32)> {
    fn walk(stream: &proc_macro2::TokenStream, out: &mut Vec<(u32, u32)>) {
        let trees: Vec<proc_macro2::TokenTree> = stream.clone().into_iter().collect();
        for (index, tree) in trees.iter().enumerate() {
            if let proc_macro2::TokenTree::Group(group) = tree {
                walk(&group.stream(), out);
                continue;
            }
            if let (
                Some(proc_macro2::TokenTree::Ident(name)),
                Some(proc_macro2::TokenTree::Punct(bang)),
                Some(proc_macro2::TokenTree::Group(_)),
            ) = (trees.get(index), trees.get(index + 1), trees.get(index + 2))
                && bang.as_char() == '!'
                && bang.spacing() == proc_macro2::Spacing::Alone
                && name.to_string().contains("include")
            {
                out.push((
                    name.span().start().line as u32,
                    name.span().start().column as u32,
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(tokens, &mut out);
    out
}

/// (Line, column) of include-family `ident!` invocations in
/// `tokens` (recursing into groups; round-10 Devin 1).
fn attr_include_lines(tokens: &proc_macro2::TokenStream) -> Vec<(u32, u32)> {
    fn walk(stream: &proc_macro2::TokenStream, out: &mut Vec<(u32, u32)>) {
        let trees: Vec<proc_macro2::TokenTree> = stream.clone().into_iter().collect();
        for (index, tree) in trees.iter().enumerate() {
            if let proc_macro2::TokenTree::Group(group) = tree {
                walk(&group.stream(), out);
                continue;
            }
            if let (
                Some(proc_macro2::TokenTree::Ident(name)),
                Some(proc_macro2::TokenTree::Punct(bang)),
            ) = (trees.get(index), trees.get(index + 1))
                && bang.as_char() == '!'
                && bang.spacing() == proc_macro2::Spacing::Alone
                && name.to_string().contains("include")
            {
                out.push((
                    name.span().start().line as u32,
                    name.span().start().column as u32,
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(tokens, &mut out);
    out
}

/// (Line, column) of a macro invocation's final path ident (round
/// 11: the census matches per occurrence, so multi-segment paths
/// key by the invocation ident both sides can see identically).
fn macro_ident_span(node: &syn::Macro) -> (u32, u32) {
    let start = node
        .path
        .segments
        .last()
        .map(|segment| segment.ident.span().start())
        .unwrap_or_else(|| node.span().start());
    (start.line as u32, start.column as u32)
}

/// True when `tokens` (recursing into groups) contain a macro
/// invocation: an identifier followed by a lone `!` (round-9 R3
/// extension). Catches metavariable forwarders (`$mac!(...)`) as
/// well as direct calls; `!=` (joint bang) never matches.
fn macro_body_has_invocation(tokens: &proc_macro2::TokenStream) -> bool {
    fn walk(stream: &proc_macro2::TokenStream) -> bool {
        let trees: Vec<proc_macro2::TokenTree> = stream.clone().into_iter().collect();
        for (index, tree) in trees.iter().enumerate() {
            if let proc_macro2::TokenTree::Group(group) = tree {
                if walk(&group.stream()) {
                    return true;
                }
                continue;
            }
            if matches!(tree, proc_macro2::TokenTree::Ident(_))
                && let Some(proc_macro2::TokenTree::Punct(bang)) = trees.get(index + 1)
                && bang.as_char() == '!'
                && bang.spacing() == proc_macro2::Spacing::Alone
            {
                return true;
            }
        }
        false
    }
    walk(tokens)
}

/// True when any identifier in `tokens` (recursing into groups)
/// contains `include` or `concat` (round-8 R3 token net).
fn macro_body_mentions_include(tokens: &proc_macro2::TokenStream) -> bool {
    fn walk(stream: &proc_macro2::TokenStream) -> bool {
        stream.clone().into_iter().any(|tree| match tree {
            proc_macro2::TokenTree::Ident(ident) => {
                let name = ident.to_string();
                name.contains("include") || name.contains("concat")
            }
            proc_macro2::TokenTree::Group(group) => walk(&group.stream()),
            _ => false,
        })
    }
    walk(tokens)
}

/// Render the include-naming part of a `use` tree, if any ident in
/// it (segments and renames, through groups) contains `include`
/// (round-8 R2 token net). Globs name nothing and never match.
fn use_tree_include_path(tree: &syn::UseTree) -> Option<String> {
    fn idents(tree: &syn::UseTree, out: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(path) => {
                out.push(path.ident.to_string());
                idents(&path.tree, out);
            }
            syn::UseTree::Name(name) => {
                out.push(name.ident.to_string());
            }
            syn::UseTree::Rename(rename) => {
                out.push(rename.ident.to_string());
                out.push(rename.rename.to_string());
            }
            syn::UseTree::Glob(_) => {}
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    idents(item, out);
                }
            }
        }
    }
    let mut found = Vec::new();
    idents(tree, &mut found);
    if found.iter().any(|ident| ident.contains("include")) {
        Some(found.join("::"))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// `#[cfg]` predicate evaluation (depcheck pruning).
// ---------------------------------------------------------------------------

/// Evaluate `#[cfg(...)]` predicate tokens against active flags.
/// Grammar: `flag | feature = "name" | not(p) | all(p,...) |
/// any(p,...)`, with optional trailing commas. Feature predicates
/// are passed to `is_active` in rustc's canonical `feature="name"`
/// spelling. ANYTHING else (unknown operators, target predicates,
/// malformed shapes) is conservative-true: the item is kept, and a
/// real mismatch surfaces as a dep-info diff refusal.
pub fn cfg_tokens_active(
    tokens: &proc_macro2::TokenStream,
    is_active: &dyn Fn(&str) -> bool,
) -> bool {
    let trees: Vec<proc_macro2::TokenTree> = tokens.clone().into_iter().collect();
    let mut pos = 0;
    match cfg_predicate(&trees, &mut pos, is_active) {
        Some(value) if pos == trees.len() => value,
        _ => true,
    }
}

fn cfg_predicate(
    trees: &[proc_macro2::TokenTree],
    pos: &mut usize,
    is_active: &dyn Fn(&str) -> bool,
) -> Option<bool> {
    let proc_macro2::TokenTree::Ident(name) = trees.get(*pos)? else {
        return None;
    };
    *pos += 1;
    if name == "not" {
        let list = cfg_predicate_list(trees, pos, is_active)?;
        if list.len() != 1 {
            return None;
        }
        return Some(!list[0]);
    }
    if name == "all" {
        let list = cfg_predicate_list(trees, pos, is_active)?;
        return Some(list.into_iter().all(|value| value));
    }
    if name == "any" {
        let list = cfg_predicate_list(trees, pos, is_active)?;
        return Some(list.into_iter().any(|value| value));
    }
    if name == "feature"
        && let Some(proc_macro2::TokenTree::Punct(equal)) = trees.get(*pos)
        && equal.as_char() == '='
        && let Some(tree) = trees.get(*pos + 1)
        && let Some(feature) = lit_str_value(tree)
    {
        *pos += 2;
        return Some(is_active(&format!("feature={feature:?}")));
    }
    Some(is_active(&name.to_string()))
}

fn cfg_predicate_list(
    trees: &[proc_macro2::TokenTree],
    pos: &mut usize,
    is_active: &dyn Fn(&str) -> bool,
) -> Option<Vec<bool>> {
    let proc_macro2::TokenTree::Group(group) = trees.get(*pos)? else {
        return None;
    };
    if !matches!(group.delimiter(), proc_macro2::Delimiter::Parenthesis) {
        return None;
    }
    *pos += 1;
    let inner: Vec<proc_macro2::TokenTree> = group.stream().into_iter().collect();
    let mut values = Vec::new();
    let mut index = 0;
    loop {
        if index == inner.len() {
            break;
        }
        let mut sub = index;
        values.push(cfg_predicate(&inner, &mut sub, is_active)?);
        index = sub;
        // After a predicate: a comma or the end (trailing comma allowed;
        // leading, doubled, or missing commas are malformed).
        if index < inner.len() {
            if !is_comma(&inner[index]) {
                return None;
            }
            index += 1;
        }
    }
    Some(values)
}

fn is_comma(tree: &proc_macro2::TokenTree) -> bool {
    matches!(tree, proc_macro2::TokenTree::Punct(mark) if mark.as_char() == ',')
}

// ---------------------------------------------------------------------------
// dep-info parsing + set comparison (`depcheck`).
// ---------------------------------------------------------------------------

/// Parse dep-info (`.d`) prerequisite paths (all rules unioned).
/// Handles backslash-newline continuations, `\`-escapes, empty rules
/// and full-line `#` comments. Anything else malformed is a typed
/// refusal: ground truth must never be guessed.
pub fn parse_depinfo(text: &str) -> Result<Vec<String>, String> {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    // Join continuations first (a trailing lone backslash is malformed).
    let mut logical = Vec::new();
    let mut current = String::new();
    let mut continued = false;
    for line in normalized.split('\n') {
        // An escaped backslash at end of line is content, not a
        // continuation: `\\` + newline joins only when the backslash
        // count before the newline is odd.
        let backslashes = line.len() - line.trim_end_matches('\\').len();
        if backslashes % 2 == 1 {
            current.push_str(&line[..line.len() - 1]);
            continued = true;
        } else {
            current.push_str(line);
            continued = false;
        }
        if !continued {
            logical.push(std::mem::take(&mut current));
        }
    }
    if continued {
        return Err("depcheck: malformed dep-info: trailing continuation".to_string());
    }
    let mut prereqs = Vec::new();
    for line in logical {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(colon) = split_rule_colon(trimmed) else {
            return Err(format!("depcheck: malformed dep-info line: {trimmed:?}"));
        };
        for path in split_unescaped(&trimmed[colon..]) {
            prereqs.push(unescape_depinfo(&path));
        }
    }
    Ok(prereqs)
}

/// Split a dep-info rule at the first colon followed by whitespace or
/// end-of-line (a colon inside a filename has no space after it).
/// Returns the byte index just past the colon.
fn split_rule_colon(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b':' {
            let next = index + 1;
            if next == bytes.len() || bytes[next] == b' ' || bytes[next] == b'\t' {
                return Some(next);
            }
        }
        index += 1;
    }
    None
}

/// Split on unescaped whitespace, keeping escape sequences for later.
fn split_unescaped(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    let mut in_word = false;
    while let Some(char) = chars.next() {
        if char == '\\'
            && let Some(next) = chars.next()
        {
            current.push('\\');
            current.push(next);
            in_word = true;
            continue;
        }
        if char == ' ' || char == '\t' {
            if in_word {
                parts.push(std::mem::take(&mut current));
                in_word = false;
            }
            continue;
        }
        current.push(char);
        in_word = true;
    }
    if in_word {
        parts.push(current);
    }
    parts
}

/// Resolve `\X` escapes to `X`.
fn unescape_depinfo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(char) = chars.next() {
        if char == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
            continue;
        }
        out.push(char);
    }
    out
}

/// How the lenient resolver mapped a file. Provenance, never the
/// filename extension, decides what a dep-info entry is: rustc
/// accepts a `#[path]` module file with any extension, so filtering
/// by `.rs` would hide compiled sources (round-6 F1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileProvenance {
    /// A `mod` target (any extension): mapped and walked.
    Module,
    /// A literal `include!` target (any extension): mapped, never
    /// walked (included content joins the includer's scope, which the
    /// naive walk does not model; modules hiding in it surface as
    /// dep-info diffs).
    Include,
    /// A literal `include_str!`/`include_bytes!` target (any
    /// extension): inert data, mapped, never walked.
    IncludeData,
}

/// Lenient closure from `rel`: the file map with per-file
/// provenance, the `OUT_DIR`-concat suffixes to evaluate against the
/// unit's supplied candidates, every include-adjacent invocation by
/// file, and every R2/R3 token hit by file (for the shape gate and
/// the allowlist).
#[derive(Debug)]
pub struct LenientClosure {
    pub files: HashMap<String, FileProvenance>,
    pub out_dir_suffixes: Vec<String>,
    pub raw: Vec<(String, LenientRawInclude)>,
    pub use_aliases: Vec<(String, LenientUseAlias)>,
    pub macro_defs: Vec<(String, LenientMacroDef)>,
}

/// Lenient closure file set from `rel` with per-file provenance:
/// filename-naive ownership plus exact inline-path and path-loaded
/// base tracking, first-visit wins, first-existing pick,
/// cfg-pruned, include targets mapped, everything undecidable
/// skipped (the dep-info comparison backstops every skip).
/// Provenance precedence is Module, then Include, then IncludeData.
/// Literal `include!` targets are walked as Rust source recursively
/// (round 9): their mods resolve, their includes record, and their
/// macro bodies face the token nets — everything included as code
/// is scanned exactly like a `.rs` file.
pub fn closure_files_lenient(
    source_root: &Path,
    rel: &str,
    is_active: &dyn Fn(&str) -> bool,
) -> Result<LenientClosure, String> {
    if !source_root.join(rel).is_file() {
        return Err(format!("depcheck {rel}: crate root is not a readable file"));
    }
    let mut walked = HashSet::new();
    let mut closure = LenientClosure {
        files: HashMap::new(),
        out_dir_suffixes: Vec::new(),
        raw: Vec::new(),
        use_aliases: Vec::new(),
        macro_defs: Vec::new(),
    };
    collect_lenient(
        source_root,
        rel,
        (rel, false),
        FileProvenance::Module,
        is_active,
        &mut walked,
        &mut closure,
    )?;
    Ok(closure)
}

/// Record an include mapping, upgrading toward compilation: Module
/// beats everything, Include beats IncludeData. A file the walk
/// reached as a module, or that any `include!` compiles, never
/// faces the data-ambiguity veto for lack of ordering luck.
fn record_include_mapping(
    files: &mut HashMap<String, FileProvenance>,
    joined: String,
    prov: FileProvenance,
) {
    files
        .entry(joined)
        .and_modify(|kept| {
            if (*kept == FileProvenance::IncludeData && prov != FileProvenance::IncludeData)
                || (*kept == FileProvenance::Include && prov == FileProvenance::Module)
            {
                *kept = prov;
            }
        })
        .or_insert(prov);
}

/// Logical directory for declarations in scope context
/// `base_rel`/`base_via_path`: the base file's own base (mod-rs-like
/// for `mod.rs`/`main.rs`/`lib.rs` names, top-level test roots, and
/// `#[path]`-loaded files; `<stem>/` otherwise) plus the inline
/// segments. Modules use their own file as context; `include!`
/// targets inherit their includer's (their content splices into the
/// includer's scope, exactly like rustc). The `main.rs`/`lib.rs`
/// filename rule stays naive by design (only the dep-info diff can
/// tell a non-root `lib.rs` apart); everything else here matches
/// rustc exactly.
fn lenient_inline_base(base_rel: &str, base_via_path: bool, inline_path: &[String]) -> String {
    let file_name = base_rel.rsplit('/').next().unwrap_or(base_rel);
    let mut base = if base_via_path
        || file_name == "mod.rs"
        || file_name == "main.rs"
        || file_name == "lib.rs"
        || is_top_level_tests_file(base_rel)
    {
        parent_dir(base_rel)
    } else {
        let stem = file_name.strip_suffix(".rs").unwrap_or(file_name);
        join_segment(&parent_dir(base_rel), stem)
    };
    for segment in inline_path {
        base = join_segment(&base, segment);
    }
    base
}

/// Base directory for one naive declaration. Plain mods resolve
/// from the logical directory always. Explicit `#[path]` joins the
/// scope file's own directory at top level (probed: a top-level path
/// ignores the stem rule) but the logical directory when
/// inline-nested (probed: `m.rs` + `mod outer` + `#[path]` lands under
/// `m/outer/`).
fn lenient_decl_base(base_rel: &str, base_via_path: bool, decl: &LenientDecl) -> String {
    if decl.path.is_some() && decl.inline_path.is_empty() {
        parent_dir(base_rel)
    } else {
        lenient_inline_base(base_rel, base_via_path, &decl.inline_path)
    }
}

/// `scope` is the `(file, via_path)` whose directory context
/// resolves this file's `mod` declarations: a module's own file, or
/// the includer's for `include!` targets (spliced scope).
fn collect_lenient(
    root: &Path,
    rel: &str,
    scope: (&str, bool),
    prov: FileProvenance,
    is_active: &dyn Fn(&str) -> bool,
    walked: &mut HashSet<String>,
    closure: &mut LenientClosure,
) -> Result<(), String> {
    // First visit wins (naive aliasing included: a `#[path]` alias of
    // an already-walked file walks nothing new, and any ownership
    // divergence surfaces as a dep-info diff).
    if !walked.insert(rel.to_string()) {
        return Ok(());
    }
    // Include-compiled targets must read and tokenize (round 9):
    // rustc parses them, so an unreadable or unparseable one is a
    // typed refusal, never a silent skip. Module files keep the
    // lenient empty-on-unreadable rule (diff-backstopped).
    let text = match std::fs::read_to_string(root.join(rel)) {
        Ok(text) => text,
        Err(_) if prov == FileProvenance::Include => {
            return Err(format!("depcheck: unreadable include! target: {rel}"));
        }
        Err(_) => return Ok(()),
    };
    if prov == FileProvenance::Include && syn::parse_file(&text).is_err() {
        return Err(format!("depcheck: unparseable include! target: {rel}"));
    }
    // The walk's own provenance upgrades any earlier include
    // record (precedence); the walk governs recursion.
    record_include_mapping(&mut closure.files, rel.to_string(), prov);
    let found = mods_of_source_lenient(&text, is_active);
    for decl in found.decls {
        let base = lenient_decl_base(scope.0, scope.1, &decl);
        let candidates = match &decl.path {
            Some(path) => vec![join_unbounded(&base, path)],
            None => vec![
                join_segment(&base, &format!("{}.rs", decl.name)),
                join_segment(&join_segment(&base, &decl.name), "mod.rs"),
            ],
        };
        if let Some(child) = candidates
            .into_iter()
            .find(|candidate| root.join(candidate).is_file())
        {
            collect_lenient(
                root,
                &child,
                (&child, decl.path.is_some()),
                FileProvenance::Module,
                is_active,
                walked,
                closure,
            )?;
        }
    }
    // Include targets join the set WITHOUT marking walked: finding a
    // file through an include must never block its later module walk
    // (and vice versa). Provenance follows the Module > Include >
    // IncludeData precedence (never walk order). Literal `include!`
    // targets are then walked as Rust source recursively (round 9):
    // everything included as code is scanned exactly like a `.rs`
    // file, so compiled content cannot hide macros or includes.
    for include in &found.includes {
        let joined = join_unbounded(&parent_dir(rel), &include.target);
        if !include.data_only && !root.join(&joined).is_file() {
            // A literal `include!` target that cannot be read
            // refuses (round 9 rule 1); unprovable activity is no
            // excuse, and successful builds never have one.
            return Err(format!(
                "depcheck: unreadable include! target: {joined} (via {rel}:{})",
                include.line
            ));
        }
        if root.join(&joined).is_file() {
            record_include_mapping(
                &mut closure.files,
                joined.clone(),
                if include.data_only {
                    FileProvenance::IncludeData
                } else {
                    FileProvenance::Include
                },
            );
            if !include.data_only {
                collect_lenient(
                    root,
                    &joined,
                    scope,
                    FileProvenance::Include,
                    is_active,
                    walked,
                    closure,
                )?;
            }
        }
    }
    closure.out_dir_suffixes.extend(found.out_dir_suffixes);
    closure
        .raw
        .extend(found.raw.into_iter().map(|raw| (rel.to_string(), raw)));
    closure.use_aliases.extend(
        found
            .use_aliases
            .into_iter()
            .map(|hit| (rel.to_string(), hit)),
    );
    closure.macro_defs.extend(
        found
            .macro_defs
            .into_iter()
            .map(|hit| (rel.to_string(), hit)),
    );
    Ok(())
}

/// Canonicalize one compared path against the source root.
fn canon_path(source_root: &Path, path: &str) -> Result<PathBuf, String> {
    let joined = if path.starts_with('/') {
        PathBuf::from(path)
    } else {
        source_root.join(path)
    };
    joined.canonicalize().map_err(|error| {
        format!(
            "depcheck: cannot resolve '{path}' against '{}': {error} (stale dep-info?)",
            source_root.display()
        )
    })
}

/// Render a canonical path for diff output (repo-relative when inside
/// the source root, absolute otherwise).
fn display_path(source_root: &Path, path: &Path) -> String {
    let Ok(root) = source_root.canonicalize() else {
        return path.display().to_string();
    };
    path.strip_prefix(&root)
        .map(|rel| rel.display().to_string())
        .unwrap_or_else(|_| path.display().to_string())
}

/// Compare a resolver file set against dep-info prereqs EXACTLY
/// over EVERY entry: filename extension never proves an entry is
/// not Rust input (rustc accepts a `#[path]` module file with any
/// extension). Each dep-info entry passes ONLY by scanner
/// provenance: mapped by the resolver (module, `include!`, literal
/// `include_str!`/`include_bytes!` target, or evaluated
/// `OUT_DIR`-concat target — any extension). Data-only mappings
/// additionally need an allowlist row each (checked before this
/// comparison); anything here unexplained is a typed refusal naming
/// the file: resolver-only entries, dep-info-only `.rs` files
/// (unmapped sources), and dep-info-only non-`.rs` files with
/// unknown provenance (unmapped, whatever their bytes).
pub fn compare_sets(
    source_root: &Path,
    crate_rel: &str,
    resolver: &HashMap<String, FileProvenance>,
    depinfo: &[String],
) -> Result<(), String> {
    let mut resolver_set = HashSet::new();
    for rel in resolver.keys() {
        resolver_set.insert(canon_path(source_root, rel)?);
    }
    let mut depinfo_set = HashSet::new();
    for entry in depinfo {
        depinfo_set.insert(canon_path(source_root, entry)?);
    }
    let mut only_resolver: Vec<String> = resolver_set
        .difference(&depinfo_set)
        .map(|path| display_path(source_root, path))
        .collect();
    let mut only_source: Vec<String> = Vec::new();
    let mut unknown_provenance: Vec<String> = Vec::new();
    for path in depinfo_set.difference(&resolver_set) {
        let shown = display_path(source_root, path);
        if shown.ends_with(".rs") {
            only_source.push(shown);
        } else {
            // Unmapped, whatever the bytes: no scanner provenance,
            // no passage (round-7 F2: content sniffing removed).
            unknown_provenance.push(shown);
        }
    }
    only_resolver.sort();
    only_source.sort();
    unknown_provenance.sort();
    if !only_resolver.is_empty() || !only_source.is_empty() || !unknown_provenance.is_empty() {
        return Err(format!(
            "depcheck {crate_rel}: resolver-only: [{}]; dep-info-only: [{}]{}",
            only_resolver.join(", "),
            only_source.join(", "),
            if unknown_provenance.is_empty() {
                String::new()
            } else {
                format!("; unknown-provenance: [{}]", unknown_provenance.join(", "))
            }
        ));
    }
    Ok(())
}

/// Cross-check the naive resolver file set for the crate rooted at
/// `crate_rel` against rustc dep-info text EXACTLY. `out_dirs` are
/// the unit's supplied OUT_DIR candidates (typed provenance): when
/// the walk recorded `concat!(env!("OUT_DIR"), ...)` suffixes, the
/// unique candidate whose evaluated paths all appear in dep-info is
/// selected and its paths map as data; zero or several consistent
/// candidates refuse. `allow` authorizes data-only mappings by site:
/// every data-only-mapped site needs a row, and every data row must
/// fire (staleness). Returns the mapped file count on success.
/// Refuses when the dep-info does not even list the crate root
/// (wrong or stale unit selected); any other unexplained entry
/// (either side, any extension) is a typed refusal naming the file
/// (see `compare_sets`).
pub fn depcheck(
    source_root: &Path,
    crate_rel: &str,
    depinfo_text: &str,
    is_active: &dyn Fn(&str) -> bool,
    out_dirs: &[PathBuf],
    allow: &Allowlist,
) -> Result<usize, String> {
    let prereqs = parse_depinfo(depinfo_text)?;
    let mut closure = closure_files_lenient(source_root, crate_rel, is_active)?;
    let root_canon = canon_path(source_root, crate_rel)?;
    let mut listed = false;
    for entry in &prereqs {
        if canon_path(source_root, entry).is_ok_and(|path| path == root_canon) {
            listed = true;
            break;
        }
    }
    if !listed {
        return Err(format!(
            "depcheck {crate_rel}: dep-info does not list the crate root (wrong unit?)"
        ));
    }
    map_out_dir_targets(source_root, crate_rel, &mut closure, &prereqs, out_dirs)?;
    let mut used: std::collections::HashSet<usize> = std::collections::HashSet::new();
    check_triple_rows(crate_rel, &closure, allow, &mut used)?;
    let count = closure.files.len();
    compare_sets(source_root, crate_rel, &closure.files, &prereqs)?;
    allow.check_stale(
        &used,
        &[
            "include",
            "include_str",
            "include_bytes",
            "include_bytes_aligned",
            "attribute-doc",
        ],
        crate_rel,
    )?;
    Ok(count)
}

/// Every include-family site needs an exact triple row
/// (round 9 rule 2): `(including file, macro kind, literal
/// target-or-suffix)`, with attribute position forcing the
/// `attribute-doc` kind. Matching is exact and lineless: identical
/// sites share one row, and no row authorizes another target.
/// Unrowed sites refuse as ambiguous (a data include may launder
/// compilation; an `include!` site needs explicit compilation
/// authorization). Non-literal shapes without a recorded literal
/// belong to the gate (absolute). Consumed row indices go into
/// `used` for the staleness check.
fn check_triple_rows(
    crate_rel: &str,
    closure: &LenientClosure,
    allow: &Allowlist,
    used: &mut std::collections::HashSet<usize>,
) -> Result<(), String> {
    let mut unrowed: Vec<String> = Vec::new();
    for (rel, raw) in &closure.raw {
        let last = raw.path.rsplit("::").next().unwrap_or(&raw.path);
        let known = last == "include"
            || last == "include_str"
            || last == "include_bytes"
            || last == "include_bytes_aligned";
        if !known {
            continue;
        }
        let kind = if raw.pos == MacroPos::Attr {
            "attribute-doc"
        } else {
            last
        };
        let detail = match &raw.shape {
            LenientArgShape::Literal(target) => target.clone(),
            LenientArgShape::OutDirConcat(suffix) | LenientArgShape::ManifestConcat(suffix) => {
                suffix.clone()
            }
            LenientArgShape::Other => continue,
        };
        let site = format!("{rel}:{}", raw.line);
        if !allow.consume_triple(used, rel, kind, &detail) {
            unrowed.push(format!("{site} -> {detail}"));
        }
    }
    unrowed.sort();
    unrowed.dedup();
    if !unrowed.is_empty() {
        return Err(format!(
            "depcheck {crate_rel}: ambiguous-provenance: [{}]",
            unrowed.join(", ")
        ));
    }
    Ok(())
}

/// Evaluate recorded `OUT_DIR`-concat suffixes against the supplied
/// candidates. A candidate is consistent when every evaluated path
/// resolves into the dep-info set; exactly one consistent candidate
/// maps its paths as data (data rows still authorize each site).
/// Vacuous (returns `None`) when no suffix was recorded. Refusals
/// name the suffixes and the candidate count: the caller must supply
/// the unit's OUT_DIR (twin: build-layout discovery; CLI: --out-dir).
/// Returns the selected candidate for per-site target resolution.
fn map_out_dir_targets(
    source_root: &Path,
    crate_rel: &str,
    closure: &mut LenientClosure,
    prereqs: &[String],
    out_dirs: &[PathBuf],
) -> Result<Option<PathBuf>, String> {
    let mut suffixes = closure.out_dir_suffixes.clone();
    suffixes.sort();
    suffixes.dedup();
    if suffixes.is_empty() {
        return Ok(None);
    }
    let mut depinfo_set = HashSet::new();
    for entry in prereqs {
        if let Ok(canon) = canon_path(source_root, entry) {
            depinfo_set.insert(canon);
        }
    }
    let mut consistent: Vec<&PathBuf> = Vec::new();
    for candidate in out_dirs {
        let base = candidate.display().to_string();
        let mut ok = true;
        for suffix in &suffixes {
            // String concatenation, exactly like `concat!` (the
            // suffix starts with `/`, so this is not path joining).
            let evaluated = format!("{base}{suffix}");
            match canon_path(source_root, &evaluated) {
                Ok(canon) if depinfo_set.contains(&canon) => {}
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            consistent.push(candidate);
        }
    }
    if consistent.len() != 1 {
        return Err(format!(
            "depcheck {crate_rel}: OUT_DIR unestablished for {} recorded suffix(es) \
             ({} of {} candidate(s) consistent with dep-info)",
            suffixes.len(),
            consistent.len(),
            out_dirs.len(),
        ));
    }
    let base = consistent[0].display().to_string();
    for suffix in &suffixes {
        record_include_mapping(
            &mut closure.files,
            format!("{base}{suffix}"),
            FileProvenance::IncludeData,
        );
    }
    Ok(Some(consistent[0].clone()))
}

/// One explicit allowlist row: a site plus its kind, detail, and
/// human reason. Triple rows authorize an include-family use by
/// exact `(including file, macro kind, literal target-or-suffix)`.
/// Shape rows authorize one `use`/macro token hit by exact site.
/// Every row must be consumed every run — an unconsumed row is a
/// stale-row error, never silently kept.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AllowRow {
    /// Including file (bare, for triple kinds) or `rel/path.rs:LINE`
    /// (for `use-alias`/`macro-def` shape rows).
    pub site: String,
    /// `include`, `include_str`, `include_bytes`,
    /// `include_bytes_aligned`, `attribute-doc`, `use-alias`, or
    /// `macro-def`.
    pub kind: String,
    /// Recorded target-or-suffix, use rendering, or macro name.
    pub detail: String,
    /// Human reason, reviewed per row.
    pub reason: String,
}

/// Parsed allowlist with consumption tracking.
#[derive(Clone, Debug, Default)]
pub struct Allowlist {
    pub rows: Vec<AllowRow>,
}

impl Allowlist {
    /// Parse the committed JSON allowlist (`{"version": 2, ...}`).
    /// Anything malformed (bad JSON, wrong version, bad site shape,
    /// unknown kind, empty detail/reason) is a typed refusal: the
    /// authorization basis must never be guessed. Triple rows carry
    /// a bare including file; shape rows carry `file:LINE`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|error| format!("allowlist: bad JSON: {error}"))?;
        if value.get("version") != Some(&serde_json::Value::from(2)) {
            return Err("allowlist: want {\"version\": 2}".to_string());
        }
        let Some(list) = value.get("rows").and_then(serde_json::Value::as_array) else {
            return Err("allowlist: missing \"rows\" array".to_string());
        };
        let mut rows = Vec::new();
        for (index, entry) in list.iter().enumerate() {
            let row: AllowRow = serde_json::from_value(entry.clone())
                .map_err(|error| format!("allowlist row {index}: bad shape: {error}"))?;
            let triple = matches!(
                row.kind.as_str(),
                "include"
                    | "include_str"
                    | "include_bytes"
                    | "include_bytes_aligned"
                    | "attribute-doc"
            );
            let shaped = row.kind.as_str() == "use-alias" || row.kind.as_str() == "macro-def";
            let bad_site = if triple {
                row.site.contains(':') || row.site.is_empty()
            } else if shaped {
                match row.site.rsplit_once(':') {
                    Some((_, line)) => line.parse::<u32>().map_or(true, |line| line < 1),
                    None => true,
                }
            } else {
                true
            };
            if bad_site || row.detail.is_empty() || row.reason.is_empty() {
                return Err(format!(
                    "allowlist row {index}: bad site/kind/detail/reason"
                ));
            }
            rows.push(row);
        }
        Ok(Allowlist { rows })
    }

    /// Consume the row exactly matching `site`/`kind`/`detail`,
    /// recording its index in `used`. Returns false when no row
    /// matches (the caller refuses the site).
    pub fn consume(
        &self,
        used: &mut std::collections::HashSet<usize>,
        site: &str,
        kind: &str,
        detail: &str,
    ) -> bool {
        for (index, row) in self.rows.iter().enumerate() {
            if row.site == site && row.kind == kind && row.detail == detail {
                used.insert(index);
                return true;
            }
        }
        false
    }

    /// Consume the triple row exactly matching `(file, kind,
    /// detail)` — lineless, so identical sites share one row, and no
    /// row authorizes another target.
    pub fn consume_triple(
        &self,
        used: &mut std::collections::HashSet<usize>,
        file: &str,
        kind: &str,
        detail: &str,
    ) -> bool {
        self.consume(used, file, kind, detail)
    }

    /// Staleness error for allowlist rows of `kinds` never consumed
    /// this run, or `Ok` when every such row fired.
    pub fn check_stale(
        &self,
        used: &std::collections::HashSet<usize>,
        kinds: &[&str],
        crate_rel: &str,
    ) -> Result<(), String> {
        let mut stale: Vec<String> = Vec::new();
        for (index, row) in self.rows.iter().enumerate() {
            if kinds.contains(&row.kind.as_str()) && !used.contains(&index) {
                stale.push(format!("{} ({})", row.site, row.kind));
            }
        }
        stale.sort();
        if stale.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "depcheck {crate_rel}: stale allowlist row(s): {}",
                stale.join(", ")
            ))
        }
    }
}

/// Committed shape gate over a walked closure: `use` items naming
/// the include family refuse (R2), `macro_rules!` bodies mentioning
/// include/concat or any nested invocation refuse (R3), and known
/// include-family invocations in unmodelable shapes (non-literal
/// without a recorded literal) refuse absolutely. Literal and
/// concat-suffix sites belong to depcheck's triple rows, not here.
/// Refusals name the site; R2/R3 take allowlist rows, absolute shapes
/// do not (remove the code). Unrecognized macro names (no `include`
/// substring) are invisible to both scanner and gate and stay
/// diff-backstopped.
pub fn check_include_shapes(
    closure: &LenientClosure,
    crate_rel: &str,
    allow: &Allowlist,
) -> Result<(), String> {
    let mut used: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut violations: Vec<String> = Vec::new();
    for (rel, raw) in &closure.raw {
        let site = format!("{rel}:{}", raw.line);
        let last = raw.path.rsplit("::").next().unwrap_or(&raw.path);
        let known = last == "include"
            || last == "include_str"
            || last == "include_bytes"
            || last == "include_bytes_aligned";
        if !known {
            // Adjacent-but-unknown macro names refuse absolutely:
            // no row can authorize an unknowable expansion.
            violations.push(format!(
                "{site}: unmodeled include-adjacent macro {}",
                raw.path
            ));
            continue;
        }
        // Known-macro sites with a recorded literal (target or
        // concat suffix) belong to depcheck's triple rows. Shapes
        // without one (non-concat dynamic arguments) refuse
        // absolutely: no triple can name them.
        if matches!(raw.shape, LenientArgShape::Other) {
            violations.push(format!("{site}: unmodelable {} arguments refuse", raw.path));
        }
    }
    for (rel, hit) in &closure.use_aliases {
        // R2: aliases make macro identity unprovable from syntax.
        let site = format!("{rel}:{}", hit.line);
        if !allow.consume(&mut used, &site, "use-alias", &hit.path) {
            violations.push(format!("{site}: use of the include family refuses"));
        }
    }
    for (rel, hit) in &closure.macro_defs {
        // R3: macro bodies mentioning include/concat expand
        // unknowably.
        let site = format!("{rel}:{}", hit.line);
        if !allow.consume(&mut used, &site, "macro-def", &hit.name) {
            violations.push(format!(
                "{site}: macro_rules! {} mentions include/concat and refuses",
                hit.name
            ));
        }
    }
    violations.sort();
    violations.dedup();
    if !violations.is_empty() {
        return Err(format!(
            "depcheck {crate_rel}: refused include shape(s): {}",
            violations.join("; ")
        ));
    }
    allow.check_stale(&used, &["use-alias", "macro-def"], crate_rel)
}
