//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/cutscan/src/mods.rs

use super::*;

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

pub(super) struct LenientCollector<'a> {
    pub(super) out: &'a mut LenientOut,
    pub(super) is_active: &'a dyn Fn(&str) -> bool,
    pub(super) inline_stack: Vec<String>,
}

impl LenientCollector<'_> {
    /// True unless the item carries a `#[cfg]` evaluating to false.
    /// Unknown predicate shapes are conservative-true (kept; a real
    /// mismatch then surfaces as a dep-info diff refusal).
    pub(super) fn attrs_active(&self, attrs: &[syn::Attribute]) -> bool {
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
    pub(super) fn record_include(&mut self, node: &syn::Macro, pos: MacroPos) {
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
    pub(super) fn record_include_at(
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
    pub(super) fn record_nested_uses(&mut self, tokens: &proc_macro2::TokenStream, pos: MacroPos) {
        self.record_body_uses(tokens, pos, pos != MacroPos::Body);
    }

    /// Record include-family invocations inside a token stream
    /// (macro invocation arguments at `pos`, or a `macro_rules!`
    /// body at Body). Bodies never map (unexpanded bodies read
    /// nothing); invocation arguments map exactly like direct sites.
    /// Nested sites recurse: an include hidden two macros deep is
    /// still recorded.
    pub(super) fn record_body_uses(
        &mut self,
        tokens: &proc_macro2::TokenStream,
        pos: MacroPos,
        map: bool,
    ) {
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
    pub(super) fn record_cfg_attr(&mut self, node: &syn::Attribute) {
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
    pub(super) fn record_attr_marker(
        &mut self,
        node: &syn::Attribute,
        tokens: &proc_macro2::TokenStream,
    ) {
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
pub(super) fn macro_path(node: &syn::Macro) -> String {
    node.path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

/// One string literal's value, or `None` for any other token tree.
pub(super) fn lit_str_value(tree: &proc_macro2::TokenTree) -> Option<String> {
    let proc_macro2::TokenTree::Literal(literal) = tree else {
        return None;
    };
    syn::parse_str::<syn::LitStr>(&literal.to_string())
        .ok()
        .map(|lit| lit.value())
}

/// True for a `!` punct.
pub(super) fn is_bang(tree: &proc_macro2::TokenTree) -> bool {
    matches!(tree, proc_macro2::TokenTree::Punct(mark) if mark.as_char() == '!')
}

/// Classify include-macro arguments: a single string literal, the
/// exact `concat!(env!("OUT_DIR"|"CARGO_MANIFEST_DIR"), lit, ...)`
/// shape (suffix concatenated like rustc), or `Other`. Anything
/// inexact (extra tokens, non-literal parts, another variable) is
/// `Other`: unmodeled by construction.
pub(super) fn classify_include_args(tokens: &proc_macro2::TokenStream) -> LenientArgShape {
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
