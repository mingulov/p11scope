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

/// Lenient discovery output: naive declarations plus literal include
/// targets (`include!`/`include_str!`/`include_bytes!`) with their
/// kind. Returned without error: anything undecidable is skipped,
/// and the dep-info SET COMPARISON backstops every skip (a missed or
/// wrongly-mapped file always surfaces as a diff refusal, never a
/// silent gap).
#[derive(Default, Debug)]
pub struct LenientOut {
    pub decls: Vec<LenientDecl>,
    pub includes: Vec<LenientInclude>,
}

/// A literal include target: the file-relative path plus whether the
/// macro treats it as inert data (`include_str!`/`include_bytes!`)
/// or compiles it (`include!`). Either way the target joins the file
/// set without its content being walked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LenientInclude {
    pub target: String,
    pub data_only: bool,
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

    /// Record a literal include target (`include!`/`include_str!`/
    /// `include_bytes!`), file-relative like rustc, classed by macro
    /// kind. Non-literal arguments are skipped (diff-backstopped).
    fn record_include(&mut self, node: &syn::Macro) {
        let Some(last) = node.path.segments.last() else {
            return;
        };
        let data_only = if last.ident == "include" {
            false
        } else if last.ident == "include_str" || last.ident == "include_bytes" {
            true
        } else {
            return;
        };
        let mut tokens = node.tokens.clone().into_iter();
        let Some(proc_macro2::TokenTree::Literal(literal)) = tokens.next() else {
            return;
        };
        if let Ok(target) = syn::parse_str::<syn::LitStr>(&literal.to_string()) {
            self.out.includes.push(LenientInclude {
                target: target.value(),
                data_only,
            });
        }
    }
}

impl<'ast> syn::visit::Visit<'ast> for LenientCollector<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        // File-backed declarations are reported wherever they appear
        // with their inline-module path (the dep-info diff judges
        // position mistakes). Unresolvable path forms are skipped.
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
            return;
        }
        self.inline_stack.push(node.ident.to_string());
        syn::visit::visit_item_mod(self, node);
        self.inline_stack.pop();
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        // Item-position invocation: record include targets (cfg-gated),
        // ignore everything else (expansion gaps surface as diffs).
        // Macro tokens are opaque: no recursion into them.
        if self.attrs_active(&node.attrs) {
            self.record_include(&node.mac);
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // Statement/expression-position invocation: record include
        // targets; ignore the rest. Macro tokens are opaque.
        // (Attributes on the enclosing statement are not tracked: an
        // inactive-gated include would surface as a diff refusal.)
        self.record_include(node);
    }
}

// ---------------------------------------------------------------------------
// `#[cfg]` predicate evaluation (depcheck pruning).
// ---------------------------------------------------------------------------

/// Evaluate `#[cfg(...)]` predicate tokens against active flags.
/// Grammar: `flag | not(p) | all(p,...) | any(p,...)` with optional
/// trailing commas. ANYTHING else (unknown operators, target
/// predicates, malformed shapes) is conservative-true: the item is
/// kept, and a real mismatch surfaces as a dep-info diff refusal.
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

/// Lenient closure file set from `rel` with per-file provenance:
/// filename-naive ownership plus exact inline-path and path-loaded
/// base tracking, first-visit wins, first-existing pick,
/// cfg-pruned, include targets mapped, everything undecidable
/// skipped (the dep-info comparison backstops every skip).
pub fn closure_files_lenient(
    source_root: &Path,
    rel: &str,
    is_active: &dyn Fn(&str) -> bool,
) -> Result<HashMap<String, FileProvenance>, String> {
    if !source_root.join(rel).is_file() {
        return Err(format!("depcheck {rel}: crate root is not a readable file"));
    }
    let mut walked = HashSet::new();
    let mut files = HashMap::new();
    collect_lenient(source_root, rel, false, is_active, &mut walked, &mut files);
    Ok(files)
}

/// Logical directory for declarations nested inside the inline
/// modules of `rel`: the file's own base (mod-rs-like for `mod.rs`/
/// `main.rs`/`lib.rs` names, top-level test roots, and `#[path]`-loaded
/// files; `<stem>/` otherwise) plus the inline segments. The
/// `main.rs`/`lib.rs` filename rule stays naive by design (only the
/// dep-info diff can tell a non-root `lib.rs` apart); everything else
/// here matches rustc exactly.
fn lenient_inline_base(rel: &str, via_path: bool, inline_path: &[String]) -> String {
    let file_name = rel.rsplit('/').next().unwrap_or(rel);
    let mut base = if via_path
        || file_name == "mod.rs"
        || file_name == "main.rs"
        || file_name == "lib.rs"
        || is_top_level_tests_file(rel)
    {
        parent_dir(rel)
    } else {
        let stem = file_name.strip_suffix(".rs").unwrap_or(file_name);
        join_segment(&parent_dir(rel), stem)
    };
    for segment in inline_path {
        base = join_segment(&base, segment);
    }
    base
}

/// Base directory for one naive declaration. Plain mods resolve
/// from the logical directory always. Explicit `#[path]` joins the
/// file's own directory at top level (probed: a top-level path
/// ignores the stem rule) but the logical directory when
/// inline-nested (probed: `m.rs` + `mod outer` + `#[path]` lands under
/// `m/outer/`).
fn lenient_decl_base(rel: &str, via_path: bool, decl: &LenientDecl) -> String {
    if decl.path.is_some() && decl.inline_path.is_empty() {
        parent_dir(rel)
    } else {
        lenient_inline_base(rel, via_path, &decl.inline_path)
    }
}

fn collect_lenient(
    root: &Path,
    rel: &str,
    via_path: bool,
    is_active: &dyn Fn(&str) -> bool,
    walked: &mut HashSet<String>,
    files: &mut HashMap<String, FileProvenance>,
) {
    // First visit wins (naive aliasing included: a `#[path]` alias of
    // an already-walked file walks nothing new, and any ownership
    // divergence surfaces as a dep-info diff).
    if !walked.insert(rel.to_string()) {
        return;
    }
    let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
        return;
    };
    // A walked file is module provenance even if an include recorded
    // it first: the walk (which governs recursion) already happened.
    files.insert(rel.to_string(), FileProvenance::Module);
    let found = mods_of_source_lenient(&text, is_active);
    for decl in found.decls {
        let base = lenient_decl_base(rel, via_path, &decl);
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
            collect_lenient(root, &child, decl.path.is_some(), is_active, walked, files);
        }
    }
    // Include targets join the set WITHOUT marking walked: finding a
    // file through `include!` must never block its later module walk
    // (and vice versa). Content is never walked: modules hiding in
    // included content surface as dep-info diffs. First record wins
    // among includes; a later module walk overwrites (see above).
    for include in found.includes {
        let joined = join_unbounded(&parent_dir(rel), &include.target);
        if root.join(&joined).is_file() {
            files.entry(joined).or_insert(if include.data_only {
                FileProvenance::IncludeData
            } else {
                FileProvenance::Include
            });
        }
    }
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
/// extension). Each dep-info entry passes only by provenance: mapped
/// by the resolver (module, `include!`, or `include_str!`/
/// `include_bytes!` target, any extension), or proven inert because
/// its bytes are not valid UTF-8 (probed: rustc refuses non-UTF-8
/// module files with "stream did not contain valid UTF-8", and
/// `include!`/`include_str!` parse their input the same way, so only
/// the `include_bytes!` family can have read it). Anything else is a
/// typed refusal naming the file: resolver-only entries,
/// dep-info-only `.rs` files (unmapped sources), dep-info-only
/// non-`.rs` files with unknown provenance (valid UTF-8: could be a
/// compiled module), and dep-info-only non-`.rs` files whose bytes
/// cannot be read (byte-artifacthood unprovable).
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
    let mut unprovable: Vec<String> = Vec::new();
    for path in depinfo_set.difference(&resolver_set) {
        let shown = display_path(source_root, path);
        if shown.ends_with(".rs") {
            only_source.push(shown);
            continue;
        }
        match std::fs::read(path) {
            // Proven byte artifact: not valid UTF-8, so no Rust
            // input form except `include_bytes!` could have read it.
            Ok(bytes) if std::str::from_utf8(&bytes).is_err() => {}
            // Valid UTF-8 but unmapped: could be a compiled module
            // (e.g. a macro-generated `#[path = "secret.txt"]`).
            Ok(_) => unknown_provenance.push(shown),
            // Unreadable: byte-artifacthood cannot be proven.
            Err(_) => unprovable.push(shown),
        }
    }
    only_resolver.sort();
    only_source.sort();
    unknown_provenance.sort();
    unprovable.sort();
    if !only_resolver.is_empty()
        || !only_source.is_empty()
        || !unknown_provenance.is_empty()
        || !unprovable.is_empty()
    {
        return Err(format!(
            "depcheck {crate_rel}: resolver-only: [{}]; dep-info-only: [{}]{}",
            only_resolver.join(", "),
            only_source.join(", "),
            match (unknown_provenance.is_empty(), unprovable.is_empty(),) {
                (true, true) => String::new(),
                (false, true) =>
                    format!("; unknown-provenance: [{}]", unknown_provenance.join(", ")),
                (true, false) => format!("; unprovable-artifact: [{}]", unprovable.join(", ")),
                (false, false) => format!(
                    "; unknown-provenance: [{}]; unprovable-artifact: [{}]",
                    unknown_provenance.join(", "),
                    unprovable.join(", ")
                ),
            }
        ));
    }
    Ok(())
}

/// Cross-check the naive resolver file set for the crate rooted at
/// `crate_rel` against rustc dep-info text EXACTLY. Returns the mapped
/// file count on success. Refuses when the dep-info does not even list
/// the crate root (wrong or stale unit selected); any other
/// unexplained entry (either side, any extension) is a typed refusal
/// naming the file (see `compare_sets`).
pub fn depcheck(
    source_root: &Path,
    crate_rel: &str,
    depinfo_text: &str,
    is_active: &dyn Fn(&str) -> bool,
) -> Result<usize, String> {
    let prereqs = parse_depinfo(depinfo_text)?;
    let mapped = closure_files_lenient(source_root, crate_rel, is_active)?;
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
    let count = mapped.len();
    compare_sets(source_root, crate_rel, &mapped, &prereqs)?;
    Ok(count)
}
