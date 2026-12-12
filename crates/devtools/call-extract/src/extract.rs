//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Syn-based call extraction: resolved call paths, argument facts,
//! per-function bindings, definitions, opaque macro bodies, and
//! test/product attribution.
//!
//! Soundness notes (fail-closed throughout): bindings are tracked flat
//! per function with line ordering (a later binding never shadows);
//! imports apply scope-wide (items hoist); anything unresolvable or
//! ambiguous is reported, never dropped; macro bodies are re-parsed
//! as expressions where possible, else reported opaque with their
//! idents; files that fail to parse produce a typed error the checker
//! must refuse on. Calls inside type annotations are not walked
//! (const-evaluated positions cannot perform reads).
//!
//! Attribution: a call/def/macro is test-gated when any ancestor
//! item/module/impl/fn/statement/match-arm/field/element/argument
//! carries `cfg(P)` with P true only under `test`, or (functions
//! only) `#[test]` (arm/field/element/argument stripping verified
//! against rustc by probe; parameters gate nothing: they hold no
//! calls). Macro-invocation items reset the
//! context (expansion is opaque): calls inside are product unless
//! the invocation itself is test-gated. Anything unclear (unknown
//! predicates, `cfg_attr`, malformed lists, verbatim nodes) is
//! product: an extra row is safe, a hidden product site is not.

use std::collections::{HashMap, HashSet};

use syn::parse::Parser as _;
use syn::spanned::Spanned as _;

use super::model::{ArgDoc, CallDoc, DefDoc, ErrorDoc, FileDoc, FnDoc, LetDoc, MacroDoc, SpanDoc};
use super::scope::{Resolved, Resolver};

/// Which callee names to report: final path segments and method names.
#[derive(Debug, Clone, Default)]
pub struct Config {
    pub path_names: HashSet<String>,
    pub method_names: HashSet<String>,
}

/// Byte offsets of each line start for span slicing.
struct Lines {
    starts: Vec<usize>,
}

impl Lines {
    fn new(src: &str) -> Self {
        let mut starts = vec![0];
        for (index, byte) in src.bytes().enumerate() {
            if byte == b'\n' {
                starts.push(index + 1);
            }
        }
        Self { starts }
    }

    /// 1-based last line number (one per `\n`, plus the tail).
    fn count(&self) -> usize {
        self.starts.len()
    }

    /// Slice source between two (line, col) points (1-based lines,
    /// 0-based byte columns, proc-macro2 conventions).
    fn slice(&self, src: &str, start: (usize, usize), end: (usize, usize)) -> String {
        let (start_line, start_col) = start;
        let (end_line, end_col) = end;
        if start_line == 0 || end_line == 0 {
            return String::new();
        }
        let start_base = *self.starts.get(start_line - 1).unwrap_or(&src.len());
        let end_base = *self.starts.get(end_line - 1).unwrap_or(&src.len());
        let from = (start_base + start_col).min(src.len());
        let to = (end_base + end_col).min(src.len());
        if to < from {
            return String::new();
        }
        src.get(from..to).unwrap_or("").to_string()
    }
}

/// Collect every binding ident under a pattern (`x`, `(a, b)`,
/// `S { f }`, `Some(q)`, `r @ ...`).
fn pat_idents(pat: &syn::Pat, out: &mut Vec<String>) {
    struct Collector<'a> {
        out: &'a mut Vec<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Collector<'_> {
        fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
            self.out.push(node.ident.to_string());
            syn::visit::visit_pat_ident(self, node);
        }
    }
    Collector { out }.visit_pat(pat);
}

/// Collect value idents referenced by an expression: bare single-
/// segment paths only. Qualified paths (`a::b`) name modules, types
/// or items rather than variables; member slots are skipped, while
/// field-chain roots (`a` in `a.b.c`) surface as single-segment
/// paths on the base and are collected. Transparent macros
/// (`format!`, `vec!`, `matches!`) are re-parsed so their argument
/// idents count; opaque ones contribute every ident token
/// (fail-closed superset); `stringify!` contributes nothing (its
/// contents are names-as-text, never evaluated).
fn expr_idents(expr: &syn::Expr, out: &mut Vec<String>) {
    struct Collector<'a> {
        out: &'a mut Vec<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Collector<'_> {
        fn visit_path(&mut self, node: &'ast syn::Path) {
            if node.segments.len() == 1
                && let Some(segment) = node.segments.first()
            {
                self.out.push(segment.ident.to_string());
            }
        }
        fn visit_member(&mut self, _node: &'ast syn::Member) {}
        fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
            if is_format_macro(&node.mac.path) {
                macro_string_captures(&node.mac.tokens, self.out);
            }
            match FileWalker::macro_parse(&node.mac.path, &node.mac.tokens) {
                Reparsed::Expr(expr) => self.visit_expr(&expr),
                Reparsed::Exprs(exprs) => {
                    for expr in &exprs {
                        self.visit_expr(expr);
                    }
                }
                Reparsed::Block(block) => self.visit_block(&block),
                Reparsed::File(file) => {
                    for item in &file.items {
                        self.visit_item(item);
                    }
                }
                Reparsed::Opaque => {
                    token_idents(node.mac.tokens.clone(), self.out);
                }
                Reparsed::Skipped => {}
            }
        }
    }
    Collector { out }.visit_expr(expr);
}

/// Collect every ident token in a token stream (macro fallback).
fn token_idents(stream: proc_macro2::TokenStream, out: &mut Vec<String>) {
    use proc_macro2::TokenTree;
    for tree in stream {
        match tree {
            TokenTree::Group(group) => token_idents(group.stream(), out),
            TokenTree::Ident(ident) => out.push(ident.to_string()),
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
}

/// Inline format captures (`{pid}` in `format!("/proc/{pid}/exe")`):
/// the captured ident appears nowhere as a token, so flow analysis
/// must read it out of the string. Scans every ident-like word inside
/// top-level `{...}` spans (`{{`/`}}` are literal braces); a superset
/// on malformed input (fail-closed). Width/precision idents (`{x:>w$}`)
/// count (they are evaluated).
fn capture_idents(fmt: &str, out: &mut Vec<String>) {
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut Vec<String>| {
        if word
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
        {
            out.push(std::mem::take(word));
        } else {
            word.clear();
        }
    };
    let mut chars = fmt.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
                continue;
            }
            let mut depth = 1;
            for c in chars.by_ref() {
                if c == '{' {
                    depth += 1;
                    flush(&mut word, out);
                } else if c == '}' {
                    depth -= 1;
                    flush(&mut word, out);
                    if depth == 0 {
                        break;
                    }
                } else if c.is_alphanumeric() || c == '_' {
                    word.push(c);
                } else {
                    flush(&mut word, out);
                }
            }
            flush(&mut word, out);
        } else if ch == '}' && chars.peek() == Some(&'}') {
            chars.next();
        }
    }
}

/// Captures from every string literal in a macro's tokens (superset:
/// non-format strings contribute too, fail-closed). Only meaningful
/// for the format family; anything else passes its tokens through
/// `token_idents` instead.
fn macro_string_captures(stream: &proc_macro2::TokenStream, out: &mut Vec<String>) {
    use proc_macro2::TokenTree;
    fn unquote(lit: &str) -> Option<&str> {
        let s = lit
            .strip_prefix(['b', 'c']) // byte/char markers ride along; harmless
            .unwrap_or(lit);
        if let Some(rest) = s.strip_prefix('r') {
            let hashes = rest.chars().take_while(|&c| c == '#').count();
            let rest = &rest[hashes..];
            let rest = rest.strip_prefix('"')?;
            return rest.strip_suffix(&format!("\"{}", "#".repeat(hashes)));
        }
        let rest = s.strip_prefix('"')?;
        rest.strip_suffix('"')
    }
    for tree in stream.clone() {
        match tree {
            TokenTree::Group(group) => {
                macro_string_captures(&group.stream(), out);
            }
            TokenTree::Ident(_) | TokenTree::Punct(_) => {}
            TokenTree::Literal(literal) => {
                if let Some(content) = unquote(&literal.to_string()) {
                    capture_idents(content, out);
                }
            }
        }
    }
}

/// True for strict and reserved Rust keywords (never variable names;
/// filtered from token-derived binding positions).
fn is_rust_keyword(word: &str) -> bool {
    matches!(
        word,
        "as" | "break"
            | "const"
            | "continue"
            | "crate"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "async"
            | "await"
            | "dyn"
            | "abstract"
            | "become"
            | "box"
            | "do"
            | "final"
            | "macro"
            | "override"
            | "priv"
            | "typeof"
            | "unsized"
            | "virtual"
            | "yield"
            | "try"
    )
}

/// True for the formatting macros whose arguments evaluate into a
/// value or a buffer (`write!`/`writeln!` mutate their first
/// argument; the rest only matter through their idents).
fn is_format_macro(path: &syn::Path) -> bool {
    path_segments(path).last().is_some_and(|name| {
        matches!(
            name.as_str(),
            "format" | "format_args" | "write" | "writeln"
        )
    })
}

fn is_bare_str(expr: &syn::Expr) -> bool {
    matches!(expr, syn::Expr::Lit(lit) if matches!(&lit.lit, syn::Lit::Str(_) | syn::Lit::ByteStr(_) | syn::Lit::CStr(_)))
}

fn path_segments(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|seg| seg.ident.to_string())
        .collect()
}

/// True when attributes gate the node to test-only builds: any
/// `cfg(P)` with P true only under `test`, or (functions only)
/// `#[test]`. `cfg_attr` never gates (the item still compiles in
/// product builds); unknown predicates and malformed lists are
/// product (fail-closed).
fn attrs_test_only(attrs: &[syn::Attribute], is_fn: bool) -> bool {
    attrs.iter().any(|attr| {
        if is_fn && attr.path().is_ident("test") {
            return true;
        }
        cfg_implies_test(attr)
    })
}

/// True when `attr` is `cfg(P)` with P true only under `test`.
fn cfg_implies_test(attr: &syn::Attribute) -> bool {
    if !attr.path().is_ident("cfg") {
        return false;
    }
    let Ok(list) = attr.meta.require_list() else {
        return false;
    };
    let Ok(pred) = syn::parse2::<syn::Meta>(list.tokens.clone()) else {
        return false;
    };
    implies_test(&pred)
}

/// Comma-separated `cfg` predicates, if well-formed.
fn cfg_preds(tokens: &proc_macro2::TokenStream) -> Option<Vec<syn::Meta>> {
    let parse = |input: syn::parse::ParseStream| {
        syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated(input)
    };
    parse
        .parse2(tokens.clone())
        .ok()
        .map(|punct| punct.into_iter().collect())
}

/// True when P true entails a test build. `all` needs one
/// test-implying member; `any` needs every member to imply test;
/// `not` swaps to the dual. Unknown atoms (features, targets,
/// versions) imply neither side.
fn implies_test(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(path) => path.is_ident("test"),
        syn::Meta::NameValue(_) => false,
        syn::Meta::List(list) => {
            if list.path.is_ident("all") {
                cfg_preds(&list.tokens).is_some_and(|ps| ps.iter().any(implies_test))
            } else if list.path.is_ident("any") {
                cfg_preds(&list.tokens)
                    .is_some_and(|ps| !ps.is_empty() && ps.iter().all(implies_test))
            } else if list.path.is_ident("not") {
                cfg_preds(&list.tokens).is_some_and(|ps| ps.len() == 1 && implies_nottest(&ps[0]))
            } else {
                false
            }
        }
    }
}

/// True when P true entails a product (non-test) build: the dual of
/// [`implies_test`], so `not` nests evaluate exactly.
fn implies_nottest(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(_) | syn::Meta::NameValue(_) => false,
        syn::Meta::List(list) => {
            if list.path.is_ident("all") {
                cfg_preds(&list.tokens).is_some_and(|ps| ps.iter().any(implies_nottest))
            } else if list.path.is_ident("any") {
                cfg_preds(&list.tokens)
                    .is_some_and(|ps| !ps.is_empty() && ps.iter().all(implies_nottest))
            } else if list.path.is_ident("not") {
                cfg_preds(&list.tokens).is_some_and(|ps| ps.len() == 1 && implies_test(&ps[0]))
            } else {
                false
            }
        }
    }
}

/// (attributes, span, is_fn) of an item. Verbatim and future items
/// carry nothing (fail-closed: product).
fn item_gating(item: &syn::Item) -> (&[syn::Attribute], proc_macro2::Span, bool) {
    match item {
        syn::Item::Const(node) => (&node.attrs, node.span(), false),
        syn::Item::Enum(node) => (&node.attrs, node.span(), false),
        syn::Item::ExternCrate(node) => (&node.attrs, node.span(), false),
        syn::Item::Fn(node) => (&node.attrs, node.span(), true),
        syn::Item::ForeignMod(node) => (&node.attrs, node.span(), false),
        syn::Item::Impl(node) => (&node.attrs, node.span(), false),
        syn::Item::Macro(node) => (&node.attrs, node.span(), false),
        syn::Item::Mod(node) => (&node.attrs, node.span(), false),
        syn::Item::Static(node) => (&node.attrs, node.span(), false),
        syn::Item::Struct(node) => (&node.attrs, node.span(), false),
        syn::Item::Trait(node) => (&node.attrs, node.span(), false),
        syn::Item::TraitAlias(node) => (&node.attrs, node.span(), false),
        syn::Item::Type(node) => (&node.attrs, node.span(), false),
        syn::Item::Union(node) => (&node.attrs, node.span(), false),
        syn::Item::Use(node) => (&node.attrs, node.span(), false),
        syn::Item::Verbatim(_) => (&[], item.span(), false),
        _ => (&[], item.span(), false),
    }
}

/// (attributes, span, is_fn) of an impl item.
fn impl_item_gating(item: &syn::ImplItem) -> (&[syn::Attribute], proc_macro2::Span, bool) {
    match item {
        syn::ImplItem::Const(node) => (&node.attrs, node.span(), false),
        syn::ImplItem::Fn(node) => (&node.attrs, node.span(), true),
        syn::ImplItem::Type(node) => (&node.attrs, node.span(), false),
        syn::ImplItem::Macro(node) => (&node.attrs, node.span(), false),
        syn::ImplItem::Verbatim(_) => (&[], item.span(), false),
        _ => (&[], item.span(), false),
    }
}

/// (attributes, span, is_fn) of a trait item.
fn trait_item_gating(item: &syn::TraitItem) -> (&[syn::Attribute], proc_macro2::Span, bool) {
    match item {
        syn::TraitItem::Const(node) => (&node.attrs, node.span(), false),
        syn::TraitItem::Fn(node) => (&node.attrs, node.span(), true),
        syn::TraitItem::Type(node) => (&node.attrs, node.span(), false),
        syn::TraitItem::Macro(node) => (&node.attrs, node.span(), false),
        syn::TraitItem::Verbatim(_) => (&[], item.span(), false),
        _ => (&[], item.span(), false),
    }
}

/// Gating attributes leading an expression in a strippable
/// position (statement, argument, element). syn hangs leading
/// attributes on the leftmost operand of `as`/binary/range/assign
/// expressions, so descend the left spine; anything found there is
/// exactly the leading attribute set (inner list-position
/// attributes live on their own nodes, never on this spine).
fn stmt_expr_attrs(mut expr: &syn::Expr) -> &[syn::Attribute] {
    loop {
        let outer = expr_attrs(expr);
        if !outer.is_empty() {
            return outer;
        }
        match expr {
            syn::Expr::Cast(node) => expr = node.expr.as_ref(),
            syn::Expr::Binary(node) => expr = node.left.as_ref(),
            syn::Expr::Assign(node) => expr = node.left.as_ref(),
            syn::Expr::Range(node) => match node.start.as_deref() {
                Some(start) => expr = start,
                None => return &[],
            },
            _ => return &[],
        }
    }
}

/// Outer attributes of an expression. Consulted only through
/// [`stmt_expr_attrs`], for the outermost expression of a
/// statement/argument/element (where the language allows gating
/// attributes); nested expressions never gate.
#[allow(clippy::too_many_lines)]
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
        syn::Expr::Index(node) => &node.attrs,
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
        syn::Expr::While(node) => &node.attrs,
        syn::Expr::Yield(node) => &node.attrs,
        syn::Expr::Verbatim(_) => &[],
        _ => &[],
    }
}

/// Macro tokens re-parsed as code, opaque, or skipped.
enum Reparsed {
    Expr(syn::Expr),
    Exprs(Vec<syn::Expr>),
    Block(syn::Block),
    File(syn::File),
    Opaque,
    Skipped,
}

/// Split `matches!` tokens into scrutinee plus optional guard.
/// Groups are opaque at the top level, so top-level commas and the
/// top-level `if` are found by direct iteration.
fn matches_parts(tokens: &proc_macro2::TokenStream) -> Option<(syn::Expr, Option<syn::Expr>)> {
    use proc_macro2::TokenTree;
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let comma = trees
        .iter()
        .position(|tree| matches!(tree, TokenTree::Punct(punct) if punct.as_char() == ','))?;
    let mut before = proc_macro2::TokenStream::new();
    let mut after = proc_macro2::TokenStream::new();
    for (index, tree) in trees.into_iter().enumerate() {
        if index < comma {
            before.extend([tree]);
        } else if index > comma {
            after.extend([tree]);
        }
    }
    let scrutinee: syn::Expr = syn::parse2(before).ok()?;
    let mut guard_tokens: Option<proc_macro2::TokenStream> = None;
    for tree in after {
        if guard_tokens.is_none()
            && let TokenTree::Ident(ident) = &tree
            && ident == "if"
        {
            guard_tokens = Some(proc_macro2::TokenStream::new());
            continue;
        }
        if let Some(guard) = guard_tokens.as_mut() {
            guard.extend([tree]);
        }
    }
    let guard = match guard_tokens {
        Some(tokens) if !tokens.is_empty() => Some(syn::parse2::<syn::Expr>(tokens).ok()?),
        _ => None,
    };
    Some((scrutinee, guard))
}

fn span_lines(span: proc_macro2::Span) -> (usize, usize, usize, usize) {
    let start = span.start();
    let end = span.end();
    (start.line, start.column, end.line, end.column)
}

/// Per-file extraction state.
struct FileWalker<'a> {
    lines: &'a Lines,
    src: &'a str,
    config: &'a Config,
    scopes: Resolver,
    mods: Vec<String>,
    /// Current enclosing function (innermost), if any.
    enclosing: Vec<String>,
    defs: Vec<DefDoc>,
    calls: Vec<CallDoc>,
    macros: Vec<MacroDoc>,
    /// Lets per enclosing function, in walk order.
    lets: HashMap<String, Vec<LetDoc>>,
    fn_spans: HashMap<String, SpanDoc>,
    fn_params: HashMap<String, Vec<String>>,
    /// Enclosing `impl` self-type stack (`None` inside traits, which
    /// resolve to implementors, and outside any impl).
    impl_stack: Vec<Option<String>>,
    /// Test context stack: each attributed ancestor pushes (parent
    /// || own); macro-invocation items push their own gating fresh.
    test_ctx: Vec<bool>,
    /// Depth inside macro-invocation-item bodies, where inner
    /// attributes are ignored (expansion is opaque: only the
    /// invocation's own gating counts).
    in_item_macro: usize,
    /// Line spans of test-gated constructs (exact-layer lookup).
    test_spans: Vec<SpanDoc>,
    /// Whole-file gating from `#![cfg(test)]`.
    file_test: bool,
}

impl<'a> FileWalker<'a> {
    fn new(lines: &'a Lines, src: &'a str, config: &'a Config) -> Self {
        Self {
            lines,
            src,
            config,
            scopes: Resolver::new(),
            mods: Vec::new(),
            enclosing: Vec::new(),
            defs: Vec::new(),
            calls: Vec::new(),
            macros: Vec::new(),
            lets: HashMap::new(),
            fn_spans: HashMap::new(),
            fn_params: HashMap::new(),
            impl_stack: Vec::new(),
            test_ctx: Vec::new(),
            in_item_macro: 0,
            test_spans: Vec::new(),
            file_test: false,
        }
    }

    fn current_test(&self) -> bool {
        self.test_ctx.last().copied().unwrap_or(self.file_test)
    }

    /// Own gating of an attributed node; forced false inside
    /// macro-invocation bodies (only the invocation's own attrs
    /// count there).
    fn own_test(&self, attrs: &[syn::Attribute], is_fn: bool) -> bool {
        if self.in_item_macro > 0 {
            return false;
        }
        attrs_test_only(attrs, is_fn)
    }

    /// Record a test-gated span, starting at the first attribute
    /// line (attributes precede the node; the lines between hold no
    /// code, only attributes and blanks).
    fn push_test_span(&mut self, attrs: &[syn::Attribute], span: proc_macro2::Span) {
        let start_line = attrs
            .first()
            .map(|attr| attr.pound_token.span().start().line)
            .unwrap_or_else(|| span.start().line);
        let end_line = span.end().line;
        self.test_spans.push(SpanDoc {
            start_line,
            end_line,
        });
    }

    fn enclosing_name(&self) -> Option<String> {
        self.enclosing.last().cloned()
    }

    fn slice_span(&self, span: proc_macro2::Span) -> String {
        let (sl, sc, el, ec) = span_lines(span);
        self.lines.slice(self.src, (sl, sc), (el, ec))
    }

    fn line_of(&self, span: proc_macro2::Span) -> (usize, usize) {
        let start = span.start();
        (start.line, start.column)
    }

    /// Signature facts: bound names, each name's input index, one raw
    /// type per input (`"self"` for the receiver), and the arity.
    /// Destructured patterns bind several names to one input.
    fn sig_facts(&self, sig: &syn::Signature) -> (Vec<String>, Vec<usize>, Vec<String>, usize) {
        let mut params = Vec::new();
        let mut inputs = Vec::new();
        let mut types = Vec::new();
        for (index, arg) in sig.inputs.iter().enumerate() {
            match arg {
                syn::FnArg::Receiver(_) => {
                    params.push("self".to_string());
                    inputs.push(index);
                    types.push("self".to_string());
                }
                syn::FnArg::Typed(typed) => {
                    let mut names = Vec::new();
                    pat_idents(&typed.pat, &mut names);
                    for name in names {
                        params.push(name);
                        inputs.push(index);
                    }
                    types.push(self.slice_span(typed.ty.span()));
                }
            }
        }
        let arity = sig.inputs.len();
        (params, inputs, types, arity)
    }

    fn record_let(
        &mut self,
        name: &str,
        rhs_text: String,
        rhs_idents: Vec<String>,
        pos: (usize, usize),
    ) {
        if let Some(current) = self.enclosing_name() {
            self.scopes.record_bound(name, pos);
            self.lets.entry(current).or_default().push(LetDoc {
                name: name.to_string(),
                rhs_text,
                rhs_idents,
            });
        } else {
            self.scopes.record_bound(name, pos);
        }
    }

    /// Argument facts for one call argument expression.
    fn arg_doc(&self, expr: &syn::Expr) -> ArgDoc {
        let mut idents = Vec::new();
        expr_idents(expr, &mut idents);
        ArgDoc {
            text: self.slice_span(expr.span()),
            idents,
            is_bare_str: is_bare_str(expr),
        }
    }

    /// Emit a path call when its final segment is of interest.
    fn path_call(
        &mut self,
        path: &syn::Path,
        qself: bool,
        args: &syn::punctuated::Punctuated<syn::Expr, syn::token::Comma>,
        call_span: proc_macro2::Span,
    ) {
        let segments = path_segments(path);
        let Some(last) = segments.last() else { return };
        if !(self.config.path_names.contains(last.as_str()) || self.config.path_names.contains("*"))
        {
            return;
        }
        let (line, col) = self.line_of(call_span);
        // `<T>::assoc` needs type resolution; fail closed.
        let resolved = if qself {
            Resolved::Unresolved
        } else {
            self.scopes.resolve(&segments, (line, col))
        };
        let (resolution, resolved) = match resolved {
            Resolved::Path(full) => ("resolved".to_string(), Some(full)),
            Resolved::Shadowed => ("shadowed".to_string(), None),
            Resolved::Ambiguous => ("ambiguous".to_string(), None),
            Resolved::Unresolved => ("unresolved".to_string(), None),
        };
        self.calls.push(CallDoc {
            line,
            col,
            enclosing: self.enclosing_name(),
            form: "path".to_string(),
            segments,
            resolved,
            resolution,
            receiver_text: None,
            receiver_idents: Vec::new(),
            receiver_simple: None,
            args: args.iter().map(|arg| self.arg_doc(arg)).collect(),
            test_context: self.current_test(),
        });
    }

    /// Emit a method call when its name is of interest.
    fn method_call(
        &mut self,
        receiver: &syn::Expr,
        method: &syn::Ident,
        args: &syn::punctuated::Punctuated<syn::Expr, syn::token::Comma>,
        call_span: proc_macro2::Span,
    ) {
        // `*` reports every method call (single-run §6b survey).
        if !(self
            .config
            .method_names
            .contains(method.to_string().as_str())
            || self.config.method_names.contains("*"))
        {
            return;
        }
        let (line, col) = self.line_of(call_span);
        let mut receiver_idents = Vec::new();
        expr_idents(receiver, &mut receiver_idents);
        let receiver_simple = match receiver {
            syn::Expr::Path(path) if path.path.segments.len() == 1 && path.qself.is_none() => {
                path.path.segments.first().map(|seg| seg.ident.to_string())
            }
            _ => None,
        };
        self.calls.push(CallDoc {
            line,
            col,
            enclosing: self.enclosing_name(),
            form: "method".to_string(),
            segments: vec![method.to_string()],
            resolved: None,
            resolution: "method".to_string(),
            receiver_text: Some(self.slice_span(receiver.span())),
            receiver_idents,
            receiver_simple,
            args: args.iter().map(|arg| self.arg_doc(arg)).collect(),
            test_context: self.current_test(),
        });
    }

    /// Classify macro tokens: re-parse as code where possible.
    /// `matches!` gets targeted handling (scrutinee plus optional
    /// guard); `stringify!` contents are never code and are skipped.
    fn macro_parse(path: &syn::Path, tokens: &proc_macro2::TokenStream) -> Reparsed {
        if path_segments(path)
            .last()
            .is_some_and(|name| name == "stringify")
        {
            return Reparsed::Skipped;
        }
        if path_segments(path)
            .last()
            .is_some_and(|name| name == "matches")
        {
            return match matches_parts(tokens) {
                Some((scrutinee, guard)) => {
                    let mut exprs = vec![scrutinee];
                    if let Some(guard) = guard {
                        exprs.push(guard);
                    }
                    Reparsed::Exprs(exprs)
                }
                None => Reparsed::Opaque,
            };
        }

        // Single expression (`proven!(f(x))`).
        if let Ok(expr) = syn::parse2::<syn::Expr>(tokens.clone()) {
            return Reparsed::Expr(expr);
        }
        // Comma-separated expressions (`format!(..)`, `vec![..]`).
        let exprs = |input: syn::parse::ParseStream| {
            syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated(input)
        };
        if let Ok(exprs) = exprs.parse2(tokens.clone()) {
            return Reparsed::Exprs(exprs.into_iter().collect());
        }
        // Statement list (wrap in braces without touching spans).
        let mut braced = proc_macro2::TokenStream::new();
        braced.extend([proc_macro2::TokenTree::Group(proc_macro2::Group::new(
            proc_macro2::Delimiter::Brace,
            tokens.clone(),
        ))]);
        if let Ok(block) = syn::parse2::<syn::Block>(braced) {
            return Reparsed::Block(block);
        }
        // Item list (macro-generated items).
        if let Ok(file) = syn::parse2::<syn::File>(tokens.clone()) {
            return Reparsed::File(file);
        }
        Reparsed::Opaque
    }

    /// Record an invocation whose tokens did not re-parse.
    fn macro_opaque(
        &mut self,
        path: &syn::Path,
        tokens: &proc_macro2::TokenStream,
        span: proc_macro2::Span,
    ) {
        let mut idents = Vec::new();
        token_idents(tokens.clone(), &mut idents);
        let (line, _) = self.line_of(span);
        self.macros.push(MacroDoc {
            line,
            enclosing: self.enclosing_name(),
            path: path_segments(path).join("::"),
            idents,
            test_context: self.current_test(),
        });
    }

    /// Function scope holds bindings flat (over-approximate but
    /// line-ordered, which is fail-closed: a spurious shadow yields an
    /// ambiguous record, never a silent miss, since genuine API calls
    /// always carry an import or a glob that the ambiguity check sees).
    fn in_fn_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        self.scopes.push();
        let out = f(self);
        self.scopes.pop();
        out
    }
}

use syn::visit::Visit as _Visit;

/// Full traversal: items for definitions and scopes, expressions
/// for calls, bindings, and macros.
struct Walker<'a, 'b> {
    file: &'b mut FileWalker<'a>,
}

impl<'ast> syn::visit::Visit<'ast> for Walker<'_, '_> {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        if let syn::Item::Macro(mac) = node {
            // Macro-invocation items reset the context (expansion is
            // opaque): calls inside are product unless the invocation
            // itself is test-gated. Inner attributes are ignored.
            let own = attrs_test_only(&mac.attrs, false);
            if own {
                self.file.push_test_span(&mac.attrs, node.span());
            }
            self.file.test_ctx.push(own);
            self.file.in_item_macro += 1;
            self.walk_macro(&mac.mac);
            self.file.in_item_macro -= 1;
            self.file.test_ctx.pop();
            return;
        }
        let (attrs, span, is_fn) = item_gating(node);
        self.gated(attrs, span, is_fn, |me| {
            syn::visit::visit_item(me, node);
        });
    }

    fn visit_impl_item(&mut self, node: &'ast syn::ImplItem) {
        let (attrs, span, is_fn) = impl_item_gating(node);
        self.gated(attrs, span, is_fn, |me| {
            syn::visit::visit_impl_item(me, node);
        });
    }

    fn visit_trait_item(&mut self, node: &'ast syn::TraitItem) {
        let (attrs, span, is_fn) = trait_item_gating(node);
        self.gated(attrs, span, is_fn, |me| {
            syn::visit::visit_trait_item(me, node);
        });
    }

    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        match node {
            syn::Stmt::Local(local) => self.gated(&local.attrs, local.span(), false, |me| {
                syn::visit::visit_stmt(me, node);
            }),
            syn::Stmt::Macro(mac) => self.gated(&mac.attrs, mac.span(), false, |me| {
                syn::visit::visit_stmt(me, node);
            }),
            // `#[cfg(test)]` on a statement expression lives on the
            // outer expression node; nested expressions never gate.
            syn::Stmt::Expr(expr, _) => {
                self.gated(stmt_expr_attrs(expr), expr.span(), false, |me| {
                    syn::visit::visit_stmt(me, node);
                });
            }
            syn::Stmt::Item(_) => {
                syn::visit::visit_stmt(self, node);
            }
        }
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        self.file.scopes.record_mod(&node.ident.to_string());
        if let Some((_, items)) = &node.content {
            self.file.mods.push(node.ident.to_string());
            self.file.scopes.push();
            self.collect_module(items);
            for item in items {
                self.visit_item(item);
            }
            self.file.scopes.pop();
            self.file.mods.pop();
        }
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        self.file.scopes.record_use(node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.fn_item(&node.sig, node.span(), true);
        self.in_fn_body(&node.sig, &node.block);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.fn_item(&node.sig, node.span(), true);
        self.in_fn_body(&node.sig, &node.block);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.fn_item(&node.sig, node.span(), node.default.is_some());
        if let Some(block) = &node.default {
            self.in_fn_body(&node.sig, block);
        }
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        self.file.scopes.record_item(&node.ident.to_string());
        self.item_def("const", &node.ident, node.span(), true);
        self.visit_expr(&node.expr);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        self.file.scopes.record_item(&node.ident.to_string());
        self.item_def("static", &node.ident, node.span(), true);
        self.visit_expr(&node.expr);
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        self.file.scopes.record_item(&node.ident.to_string());
        self.item_def("type", &node.ident, node.span(), true);
    }

    fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
        self.file.scopes.record_item(&node.ident.to_string());
        self.item_def("const", &node.ident, node.span(), true);
        self.visit_expr(&node.expr);
    }

    fn visit_impl_item_type(&mut self, node: &'ast syn::ImplItemType) {
        self.file.scopes.record_item(&node.ident.to_string());
        self.item_def("type", &node.ident, node.span(), true);
    }

    fn visit_trait_item_const(&mut self, node: &'ast syn::TraitItemConst) {
        self.file.scopes.record_item(&node.ident.to_string());
        self.item_def("const", &node.ident, node.span(), node.default.is_some());
        if let Some((_, expr)) = &node.default {
            self.visit_expr(expr);
        }
    }

    fn visit_trait_item_type(&mut self, node: &'ast syn::TraitItemType) {
        self.file.scopes.record_item(&node.ident.to_string());
        self.item_def("type", &node.ident, node.span(), node.default.is_some());
    }

    fn visit_foreign_item_static(&mut self, node: &'ast syn::ForeignItemStatic) {
        self.file.scopes.record_item(&node.ident.to_string());
        self.item_def("static", &node.ident, node.span(), false);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        // Methods record their impl scope for definition paths.
        let scope = self_type_name(&node.self_ty);
        let pushed = scope.is_some();
        if let Some(name) = scope {
            self.file.mods.push(name);
        }
        // Trait impls (`impl Trait for Type`) still bind `self` to the
        // self-type (methods resolve through the implementor).
        self.file.impl_stack.push(self_type_name(&node.self_ty));
        for item in &node.items {
            self.visit_impl_item(item);
        }
        self.file.impl_stack.pop();
        if pushed {
            self.file.mods.pop();
        }
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        self.file.scopes.record_item(&node.ident.to_string());
        self.item_def("trait", &node.ident, node.span(), true);
        self.file.mods.push(node.ident.to_string());
        self.file.impl_stack.push(None);
        for item in &node.items {
            self.visit_trait_item(item);
        }
        self.file.impl_stack.pop();
        self.file.mods.pop();
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = node.func.as_ref() {
            // Record at the callee; arguments may nest calls.
            self.file
                .path_call(&path.path, path.qself.is_some(), &node.args, path.span());
        }
        // The callee itself may hide a body (immediately invoked closure).
        self.visit_expr(&node.func);
        // `#[cfg]` strips call arguments (verified by probe), so
        // each argument carries its own gating.
        for arg in &node.args {
            self.gated(stmt_expr_attrs(arg), arg.span(), false, |me| {
                me.visit_expr(arg);
            });
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.file.method_call(
            &node.receiver,
            &node.method,
            &node.args,
            node.dot_token.span(),
        );
        self.visit_expr(&node.receiver);
        for arg in &node.args {
            self.gated(stmt_expr_attrs(arg), arg.span(), false, |me| {
                me.visit_expr(arg);
            });
        }
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        self.walk_macro(&node.mac);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        self.walk_macro(&node.mac);
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init {
            self.visit_expr(&init.expr);
            if let Some((_, diverge)) = &init.diverge {
                self.visit_expr(diverge);
            }
            let mut names = Vec::new();
            pat_idents(&node.pat, &mut names);
            let end = init.expr.span().end();
            let pos = (end.line, end.column);
            let mut rhs_idents = Vec::new();
            expr_idents(&init.expr, &mut rhs_idents);
            let rhs_text = self.file.slice_span(init.expr.span());
            for name in names {
                self.file
                    .record_let(&name, rhs_text.clone(), rhs_idents.clone(), pos);
            }
        }
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.visit_expr(&node.right);
        // Only a bare-ident target rebinds a variable for flow.
        if let syn::Expr::Path(path) = node.left.as_ref()
            && path.path.segments.len() == 1
            && path.qself.is_none()
        {
            let name = path.path.segments[0].ident.to_string();
            let end = node.right.span().end();
            let pos = (end.line, end.column);
            let mut rhs_idents = Vec::new();
            expr_idents(&node.right, &mut rhs_idents);
            let rhs_text = self.file.slice_span(node.right.span());
            self.file.record_let(&name, rhs_text, rhs_idents, pos);
        }
        self.visit_expr(node.left.as_ref());
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.visit_expr(&node.expr);
        let mut names = Vec::new();
        pat_idents(&node.pat, &mut names);
        let end = node.expr.span().end();
        let pos = (end.line, end.column);
        let mut rhs_idents = Vec::new();
        expr_idents(&node.expr, &mut rhs_idents);
        let rhs_text = self.file.slice_span(node.expr.span());
        for name in names {
            self.file
                .record_let(&name, rhs_text.clone(), rhs_idents.clone(), pos);
        }
        self.visit_block(&node.body);
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        // `#[cfg]` strips arms (verified by probe), so the arm body
        // carries the arm's gating. Arm bindings shadow only;
        // fixpoint parity excludes them.
        self.gated(&node.attrs, node.span(), false, |me| {
            let mut names = Vec::new();
            pat_idents(&node.pat, &mut names);
            let start = match &node.guard {
                Some((if_token, _)) => if_token.span().start(),
                None => node.body.span().start(),
            };
            let pos = (start.line, start.column);
            for name in names {
                me.file.scopes.record_bound(&name, pos);
            }
            syn::visit::visit_arm(me, node);
        });
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        // `#[cfg]` strips struct-literal fields (verified by probe),
        // so each value carries its field's gating.
        self.visit_path(&node.path);
        for field in &node.fields {
            self.gated(&field.attrs, field.expr.span(), false, |me| {
                me.visit_expr(&field.expr);
            });
        }
        if let Some(rest) = &node.rest {
            self.visit_expr(rest);
        }
    }

    fn visit_expr_array(&mut self, node: &'ast syn::ExprArray) {
        // `#[cfg]` strips array elements (verified by probe).
        for elem in &node.elems {
            self.gated(stmt_expr_attrs(elem), elem.span(), false, |me| {
                me.visit_expr(elem);
            });
        }
    }

    fn visit_expr_tuple(&mut self, node: &'ast syn::ExprTuple) {
        // `#[cfg]` strips tuple elements (verified by probe).
        for elem in &node.elems {
            self.gated(stmt_expr_attrs(elem), elem.span(), false, |me| {
                me.visit_expr(elem);
            });
        }
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        self.file.scopes.record_item(&node.ident.to_string());
        self.item_def("struct", &node.ident, node.span(), true);
        for field in node.fields.iter() {
            self.field_span(field);
        }
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        self.file.scopes.record_item(&node.ident.to_string());
        self.item_def("enum", &node.ident, node.span(), true);
        for variant in &node.variants {
            for field in variant.fields.iter() {
                self.field_span(field);
            }
        }
    }

    fn visit_item_union(&mut self, node: &'ast syn::ItemUnion) {
        self.file.scopes.record_item(&node.ident.to_string());
        self.item_def("union", &node.ident, node.span(), true);
        for field in node.fields.named.iter() {
            self.field_span(field);
        }
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        // Closure params shadow only.
        let start = node.body.span().start();
        let pos = (start.line, start.column);
        for input in &node.inputs {
            let mut names = Vec::new();
            pat_idents(input, &mut names);
            for name in names {
                self.file.scopes.record_bound(&name, pos);
            }
        }
        syn::visit::visit_expr_closure(self, node);
    }

    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        self.visit_expr(&node.expr);
        let mut names = Vec::new();
        pat_idents(&node.pat, &mut names);
        let end = node.expr.span().end();
        let pos = (end.line, end.column);
        let mut rhs_idents = Vec::new();
        expr_idents(&node.expr, &mut rhs_idents);
        let rhs_text = self.file.slice_span(node.expr.span());
        for name in names {
            self.file
                .record_let(&name, rhs_text.clone(), rhs_idents.clone(), pos);
        }
    }
}

impl Walker<'_, '_> {
    /// Run `f` under this node's test context (parent || own),
    /// recording a span when the node itself is test-gated.
    fn gated<R>(
        &mut self,
        attrs: &[syn::Attribute],
        span: proc_macro2::Span,
        is_fn: bool,
        f: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let own = self.file.own_test(attrs, is_fn);
        if own {
            self.file.push_test_span(attrs, span);
        }
        let gated = self.file.current_test() || own;
        self.file.test_ctx.push(gated);
        let out = f(self);
        self.file.test_ctx.pop();
        out
    }

    /// Span for a cfg-gated definition field (fields hold no calls;
    /// the span serves the exact layer). Types stay unwalked.
    fn field_span(&mut self, field: &syn::Field) {
        if self.file.own_test(&field.attrs, false) {
            self.file.push_test_span(&field.attrs, field.span());
        }
    }

    /// Pre-collect module-level imports, submodules, and item names so
    /// order within the module never matters (items hoist).
    fn collect_module(&mut self, items: &[syn::Item]) {
        for item in items {
            match item {
                syn::Item::Use(node) => self.file.scopes.record_use(node),
                syn::Item::Mod(node) => {
                    self.file.scopes.record_mod(&node.ident.to_string());
                }
                syn::Item::Fn(node) => {
                    self.file.scopes.record_item(&node.sig.ident.to_string());
                }
                syn::Item::Struct(node) => {
                    self.file.scopes.record_item(&node.ident.to_string());
                }
                syn::Item::Enum(node) => {
                    self.file.scopes.record_item(&node.ident.to_string());
                }
                syn::Item::Union(node) => {
                    self.file.scopes.record_item(&node.ident.to_string());
                }
                syn::Item::Const(node) => {
                    self.file.scopes.record_item(&node.ident.to_string());
                }
                syn::Item::Static(node) => {
                    self.file.scopes.record_item(&node.ident.to_string());
                }
                syn::Item::Type(node) => {
                    self.file.scopes.record_item(&node.ident.to_string());
                }
                syn::Item::Trait(node) => {
                    self.file.scopes.record_item(&node.ident.to_string());
                }
                _ => {}
            }
        }
    }

    /// Pre-collect `use` items in a function body at any block depth
    /// (nested functions excluded: they own their scope). Macro bodies
    /// are skipped here; their imports resolve order-dependently during
    /// the walk instead (fail-closed on a miss).
    fn collect_body_uses(&mut self, block: &syn::Block) {
        collect_uses_stmt(&mut self.file.scopes, block);
    }

    fn walk_macro(&mut self, mac: &syn::Macro) {
        // `write!`/`writeln!` mutate their first argument like an
        // assignment: the buffer's roots flow from the remaining
        // arguments plus any inline format captures.
        if path_segments(&mac.path)
            .last()
            .is_some_and(|name| name == "write" || name == "writeln")
        {
            self.record_write_let(mac);
        }
        match FileWalker::macro_parse(&mac.path, &mac.tokens) {
            Reparsed::Expr(expr) => self.visit_expr(&expr),
            Reparsed::Exprs(exprs) => {
                for expr in &exprs {
                    self.visit_expr(expr);
                }
            }
            Reparsed::Block(block) => self.visit_block(&block),
            Reparsed::File(file) => {
                for item in &file.items {
                    self.visit_item(item);
                }
            }
            Reparsed::Opaque => {
                let span = mac.path.span();
                self.file.macro_opaque(&mac.path.clone(), &mac.tokens, span);
            }
            Reparsed::Skipped => {}
        }
    }

    /// Assignment-like flow for `write!`/`writeln!`: buffer roots
    /// (first comma-separated chunk) flow from the rest plus inline
    /// captures. Top-level comma split (groups atomic); unparseable
    /// input falls back to every ident token on both sides.
    fn record_write_let(&mut self, mac: &syn::Macro) {
        use proc_macro2::TokenTree;
        let mut chunks: Vec<proc_macro2::TokenStream> = vec![proc_macro2::TokenStream::new()];
        for tree in mac.tokens.clone() {
            if let TokenTree::Punct(punct) = &tree
                && punct.as_char() == ','
            {
                chunks.push(proc_macro2::TokenStream::new());
            } else {
                chunks.last_mut().expect("chunk").extend([tree]);
            }
        }
        let mut buf_idents = Vec::new();
        let mut src_idents = Vec::new();
        let (buf, rest) = chunks.split_first().expect("first chunk");
        token_idents(buf.clone(), &mut buf_idents);
        for chunk in rest {
            token_idents(chunk.clone(), &mut src_idents);
        }
        macro_string_captures(&mac.tokens, &mut src_idents);
        let end = mac.tokens.span().end();
        let pos = (end.line, end.column);
        let rhs_text = self.file.slice_span(mac.tokens.span());
        for name in buf_idents {
            if is_rust_keyword(&name) {
                continue;
            }
            self.file
                .record_let(&name, rhs_text.clone(), src_idents.clone(), pos);
        }
    }

    /// Record a non-function item definition (const, static, struct,
    /// enum, union, type, trait). Modules, variants and fields are not
    /// items for mirror resolution and stay uninventoried.
    fn item_def(
        &mut self,
        kind: &str,
        ident: &syn::Ident,
        span: proc_macro2::Span,
        has_body: bool,
    ) {
        let name = ident.to_string();
        let mut path = self.file.mods.clone();
        path.push(name.clone());
        let (start_line, _, end_line, _) = span_lines(span);
        self.file.defs.push(DefDoc {
            name,
            kind: kind.to_string(),
            path,
            span: SpanDoc {
                start_line,
                end_line,
            },
            keyword_line: ident.span().start().line,
            params: Vec::new(),
            has_body,
            arity: 0,
            param_types: Vec::new(),
            param_inputs: Vec::new(),
            impl_self: self.file.impl_stack.last().and_then(|x| x.clone()),
            test_context: self.file.current_test(),
        });
    }

    fn fn_item(&mut self, sig: &syn::Signature, span: proc_macro2::Span, has_body: bool) {
        let name = sig.ident.to_string();
        self.file.scopes.record_item(&name);
        let mut path = self.file.mods.clone();
        path.push(name.clone());
        let (params, param_inputs, param_types, arity) = self.file.sig_facts(sig);
        let (start_line, _, end_line, _) = span_lines(span);
        let keyword_line = sig.fn_token.span().start().line;
        self.file.defs.push(DefDoc {
            name: name.clone(),
            kind: "fn".to_string(),
            path,
            span: SpanDoc {
                start_line,
                end_line,
            },
            keyword_line,
            params: params.clone(),
            has_body,
            arity,
            param_types,
            param_inputs,
            impl_self: self.file.impl_stack.last().and_then(|x| x.clone()),
            test_context: self.file.current_test(),
        });
        self.file.fn_spans.insert(
            name.clone(),
            SpanDoc {
                start_line,
                end_line,
            },
        );
        self.file.fn_params.insert(name, params);
    }

    fn in_fn_body(&mut self, sig: &syn::Signature, block: &syn::Block) {
        let name = sig.ident.to_string();
        let (params, _, _, _) = self.file.sig_facts(sig);
        self.file.enclosing.push(name.clone());
        let keyword_line = sig.fn_token.span().start().line;
        self.file.in_fn_scope(|walker| {
            for param in &params {
                walker.scopes.record_bound(param, (keyword_line, 0));
            }
            let mut inner = Walker { file: walker };
            inner.collect_body_uses(block);
            inner.visit_block(block);
        });
        self.file.enclosing.pop();
    }
}

/// Collect `use` items under a block, skipping nested functions.
fn collect_uses_stmt(scopes: &mut Resolver, block: &syn::Block) {
    struct Uses<'r> {
        scopes: &'r mut Resolver,
    }
    impl syn::visit::Visit<'_> for Uses<'_> {
        fn visit_item_use(&mut self, node: &syn::ItemUse) {
            self.scopes.record_use(node);
        }
        fn visit_item_fn(&mut self, _node: &syn::ItemFn) {}
    }
    for stmt in &block.stmts {
        match stmt {
            syn::Stmt::Item(syn::Item::Use(node)) => scopes.record_use(node),
            syn::Stmt::Item(syn::Item::Fn(_)) => {}
            _ => {
                let mut collector = Uses {
                    scopes: &mut *scopes,
                };
                syn::visit::Visit::visit_stmt(&mut collector, stmt);
            }
        }
    }
}

/// Last path segment of a plain-path self type, if nameable.
fn self_type_name(ty: &syn::Type) -> Option<String> {
    if let syn::Type::Path(path) = ty
        && path.qself.is_none()
        && let Some(segment) = path.path.segments.last()
    {
        return Some(segment.ident.to_string());
    }
    None
}

/// Extract one parsed file.
fn extract_parsed(path: &str, src: &str, file: &syn::File, config: &Config) -> FileDoc {
    let lines = Lines::new(src);
    let mut walker = FileWalker::new(&lines, src, config);
    walker.file_test = attrs_test_only(&file.attrs, false);
    if walker.file_test {
        walker.test_spans.push(SpanDoc {
            start_line: 1,
            end_line: lines.count(),
        });
    }
    {
        let mut visit = Walker { file: &mut walker };
        visit.collect_module(&file.items);
        for item in &file.items {
            visit.visit_item(item);
        }
    }
    // Binding facts only for functions containing reported calls.
    let mut with_calls = HashSet::new();
    for call in &walker.calls {
        if let Some(enclosing) = &call.enclosing {
            with_calls.insert(enclosing.clone());
        }
    }
    let mut fns = Vec::new();
    for (name, span) in &walker.fn_spans {
        if !with_calls.contains(name) {
            continue;
        }
        fns.push(FnDoc {
            name: name.clone(),
            span: span.clone(),
            params: walker.fn_params.get(name).cloned().unwrap_or_default(),
            lets: walker.lets.remove(name).unwrap_or_default(),
        });
    }
    fns.sort_by_key(|item| item.span.start_line);
    FileDoc {
        path: path.to_string(),
        defs: walker.defs,
        fns,
        calls: walker.calls,
        macros: walker.macros,
        test_spans: walker.test_spans,
        error: None,
    }
}

/// Extract calls from source text.
pub fn extract_source(path: &str, src: &str, config: &Config) -> FileDoc {
    match syn::parse_file(src) {
        Ok(file) => extract_parsed(path, src, &file, config),
        Err(error) => FileDoc {
            path: path.to_string(),
            defs: Vec::new(),
            fns: Vec::new(),
            calls: Vec::new(),
            macros: Vec::new(),
            test_spans: Vec::new(),
            error: Some(ErrorDoc {
                code: "parse-error".to_string(),
                detail: error.to_string(),
            }),
        },
    }
}

/// Extract calls from one file on disk.
pub fn extract_file(path: &std::path::Path, config: &Config) -> FileDoc {
    let display = path.to_string_lossy().to_string();
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return FileDoc {
                path: display,
                defs: Vec::new(),
                fns: Vec::new(),
                calls: Vec::new(),
                macros: Vec::new(),
                test_spans: Vec::new(),
                error: Some(ErrorDoc {
                    code: "read-error".to_string(),
                    detail: error.to_string(),
                }),
            };
        }
    };
    match String::from_utf8(bytes) {
        Ok(src) => extract_source(&display, &src, config),
        Err(_) => FileDoc {
            path: display,
            defs: Vec::new(),
            fns: Vec::new(),
            calls: Vec::new(),
            macros: Vec::new(),
            test_spans: Vec::new(),
            error: Some(ErrorDoc {
                code: "decode-error".to_string(),
                detail: "file is not valid UTF-8".to_string(),
            }),
        },
    }
}
