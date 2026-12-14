//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Mention collection: the parent-aware walk that finds every
//! counted-ident mention in the BPF tree (see `mention` for the
//! tables, the checks and the pinned expectation).

use std::collections::{BTreeMap, HashSet};

use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Block, Expr, Item, Stmt};

use super::counted_tables::{bare, call_name};
use super::mention::{COUNTED_MAPS, Mention, counted_segment};

/// Short file name for records.
fn short(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

// ---------------------------------------------------------------------------
// Mention collection.
// ---------------------------------------------------------------------------

/// Whitespace-normalized source slice of a span (BPF sources are
/// ASCII, so byte columns slice cleanly).
fn slice_span(lines: &[&str], span: proc_macro2::Span) -> String {
    let (start_line, start_col) = (span.start().line, span.start().column);
    let (end_line, end_col) = (span.end().line, span.end().column);
    if lines.is_empty() || start_line == 0 {
        return String::new();
    }
    fn cut(line: &str, from: usize, to: usize) -> &str {
        let from = from.min(line.len());
        let to = to.min(line.len()).max(from);
        line.get(from..to).unwrap_or("")
    }
    let mut parts = Vec::new();
    if start_line == end_line {
        if let Some(line) = lines.get(start_line - 1) {
            parts.push(cut(line, start_col, end_col).to_string());
        }
    } else {
        for lineno in start_line..=end_line {
            let Some(line) = lines.get(lineno - 1) else {
                continue;
            };
            if lineno == start_line {
                parts.push(cut(line, start_col, line.len()).to_string());
            } else if lineno == end_line {
                parts.push(cut(line, 0, end_col).to_string());
            } else {
                parts.push((*line).to_string());
            }
        }
    }
    parts
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

struct MentionWalk<'a> {
    file: String,
    func: String,
    in_helper: bool,
    lines: &'a [&'a str],
    /// Source spans already pinned by an outer role: each ident
    /// occurrence records exactly once, under its outermost role.
    consumed: Vec<(usize, usize, usize, usize)>,
    out: Vec<Mention>,
}

impl MentionWalk<'_> {
    fn detail<T: Spanned>(&self, node: &T) -> String {
        slice_span(self.lines, node.span())
    }

    fn key(span: proc_macro2::Span) -> (usize, usize, usize, usize) {
        (
            span.start().line,
            span.start().column,
            span.end().line,
            span.end().column,
        )
    }

    fn consume(&mut self, span: proc_macro2::Span) {
        self.consumed.push(Self::key(span));
    }

    fn is_consumed(&self, span: proc_macro2::Span) -> bool {
        self.consumed.contains(&Self::key(span))
    }

    fn emit(&mut self, ident: String, role: String, detail: String) {
        if self.in_helper {
            // Helper bodies are pinned exactly by the body
            // verifiers instead of the mention table.
            return;
        }
        self.out.push(Mention {
            file: self.file.clone(),
            func: self.func.clone(),
            ident,
            role,
            detail,
        });
    }

    /// Every counted ident in raw tokens (macro bodies, unknown
    /// shapes): the fail-closed fallback when the AST walk has no
    /// precise role.
    fn emit_tokens(&mut self, tokens: &proc_macro2::TokenStream, role: &str, detail: &str) {
        use proc_macro2::TokenTree;
        fn walk(stream: &proc_macro2::TokenStream, found: &mut Vec<String>) {
            for tree in stream.clone() {
                match tree {
                    TokenTree::Ident(ident) => {
                        let name = ident.to_string();
                        if COUNTED_MAPS.contains(&name.as_str()) {
                            found.push(name);
                        }
                    }
                    TokenTree::Group(group) => walk(&group.stream(), found),
                    _ => {}
                }
            }
        }
        let mut found = Vec::new();
        walk(tokens, &mut found);
        for ident in found {
            self.emit(ident, role.to_string(), detail.to_string());
        }
    }

    /// Token-scan a source span (attributes are scanned by the
    /// caller): used for shapes with no precisementions.
    fn emit_span_tokens(&mut self, span: proc_macro2::Span, role: &str) {
        let detail = slice_span(self.lines, span);
        if let Ok(tokens) = detail.parse::<proc_macro2::TokenStream>() {
            self.emit_tokens(&tokens, role, &detail);
        }
    }

    fn walk_items(&mut self, items: &[Item], prefix: &str, helpers: &HashSet<(String, String)>) {
        for item in items {
            self.walk_item(item, prefix, helpers);
        }
    }

    fn walk_item(&mut self, item: &Item, prefix: &str, helpers: &HashSet<(String, String)>) {
        // Attributes are scanned on the walked shapes: an ident
        // hiding in attribute args is still a mention.
        let attrs: &[syn::Attribute] = match item {
            Item::Fn(func) => &func.attrs,
            Item::Impl(block) => &block.attrs,
            Item::Mod(module) => &module.attrs,
            Item::Trait(tr) => &tr.attrs,
            Item::Static(item) => &item.attrs,
            Item::Const(item) => &item.attrs,
            Item::Use(item) => &item.attrs,
            _ => &[],
        };
        for attr in attrs {
            let detail = self.detail(attr);
            if let Ok(tokens) = detail.parse::<proc_macro2::TokenStream>() {
                self.emit_tokens(&tokens, "attr", &detail);
            }
        }
        match item {
            Item::Fn(func) => {
                let outer = std::mem::take(&mut self.func);
                let outer_helper = self.in_helper;
                self.func = format!("{prefix}{}", func.sig.ident);
                self.in_helper = helpers.contains(&(self.file.clone(), self.func.clone()));
                self.walk_block(&func.block);
                self.func = outer;
                self.in_helper = outer_helper;
            }
            Item::Impl(block) => {
                let ty = match &*block.self_ty {
                    syn::Type::Path(path) => path
                        .path
                        .segments
                        .iter()
                        .map(|segment| segment.ident.to_string())
                        .collect::<Vec<_>>()
                        .join("::"),
                    _ => "?".to_string(),
                };
                for inner in &block.items {
                    if let syn::ImplItem::Fn(method) = inner {
                        let outer = std::mem::take(&mut self.func);
                        let outer_helper = self.in_helper;
                        self.func = format!("{prefix}{ty}::{}", method.sig.ident);
                        self.in_helper = helpers.contains(&(self.file.clone(), self.func.clone()));
                        self.walk_block(&method.block);
                        self.func = outer;
                        self.in_helper = outer_helper;
                    } else {
                        self.emit_span_tokens(inner.span(), "item");
                    }
                }
            }
            Item::Mod(module) => {
                if let Some((_, content)) = &module.content {
                    let nested = format!("{prefix}{}::", module.ident);
                    self.walk_items(content, &nested, helpers);
                }
            }
            Item::Trait(tr) => {
                for inner in &tr.items {
                    if let syn::TraitItem::Fn(method) = inner
                        && let Some(default) = &method.default
                    {
                        let outer = std::mem::take(&mut self.func);
                        let outer_helper = self.in_helper;
                        self.func = format!("{prefix}{}::{}", tr.ident, method.sig.ident);
                        self.in_helper = helpers.contains(&(self.file.clone(), self.func.clone()));
                        self.walk_block(default);
                        self.func = outer;
                        self.in_helper = outer_helper;
                    } else {
                        self.emit_span_tokens(inner.span(), "item");
                    }
                }
            }
            Item::Static(item) => {
                let name = item.ident.to_string();
                if COUNTED_MAPS.contains(&name.as_str()) {
                    // The definition without doc comments or
                    // attributes: docs may change freely, the
                    // binding (name, type, size) may not.
                    let detail = format!(
                        "static {name} : {} = {} ;",
                        self.detail(&item.ty),
                        self.detail(&item.expr)
                    );
                    self.emit(name, "def".to_string(), detail);
                }
                // The type and initializer are scanned separately:
                // a nested mention of another counted map records
                // as `item` (there is none today).
                self.emit_span_tokens(item.ty.span(), "item");
                self.emit_span_tokens(item.expr.span(), "item");
            }
            Item::Const(item) => {
                self.emit_span_tokens(item.span(), "item");
            }
            Item::Use(item) => {
                let detail = self.detail(&item.tree);
                if let Ok(tokens) = detail.parse::<proc_macro2::TokenStream>() {
                    self.emit_tokens(&tokens, "use", &detail);
                }
            }
            _ => {
                self.emit_span_tokens(item.span(), "item");
            }
        }
    }

    fn walk_block(&mut self, block: &Block) {
        for stmt in &block.stmts {
            self.walk_stmt(stmt);
        }
    }

    fn walk_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    self.walk_expr(&init.expr);
                    if let Some((_, diverge)) = &init.diverge {
                        self.walk_expr(diverge);
                    }
                }
                let detail = self.detail(&local.pat);
                if let Ok(tokens) = detail.parse::<proc_macro2::TokenStream>() {
                    self.emit_tokens(&tokens, "other:pat", &detail);
                }
            }
            Stmt::Expr(expr, _) => self.walk_expr(expr),
            Stmt::Item(item) => {
                // Nested items are refused by the item rule; their
                // mentions still record here so the table drifts too.
                let detail = self.detail(item);
                let kind = match item {
                    Item::Fn(_) => "fn",
                    Item::Impl(_) => "impl",
                    Item::Mod(_) => "mod",
                    Item::Trait(_) => "trait",
                    Item::Use(_) => "use",
                    Item::Macro(_) => "macro",
                    _ => "other",
                };
                if let Ok(tokens) = detail.parse::<proc_macro2::TokenStream>() {
                    self.emit_tokens(&tokens, &format!("nested:{kind}"), &detail);
                }
            }
            Stmt::Macro(mac) => {
                let detail = self.detail(&mac.mac);
                if let Ok(tokens) = detail.parse::<proc_macro2::TokenStream>() {
                    self.emit_tokens(&tokens, "macro", &detail);
                }
            }
        }
    }

    /// Record `arg:<callee>` rows for counted idents directly in
    /// call arguments (outermost call wins; spans already pinned by
    /// an outer role are skipped, then consumed).
    fn record_call_args(
        &mut self,
        callee: &str,
        args: &syn::punctuated::Punctuated<Expr, syn::token::Comma>,
        detail: &str,
    ) {
        struct Spans {
            found: Vec<(String, proc_macro2::Span)>,
        }
        impl<'ast> Visit<'ast> for Spans {
            fn visit_ident(&mut self, node: &'ast proc_macro2::Ident) {
                let name = node.to_string();
                if COUNTED_MAPS.contains(&name.as_str()) {
                    self.found.push((name, node.span()));
                }
            }
            fn visit_member(&mut self, _node: &'ast syn::Member) {}
        }
        for arg in args {
            let mut probe = Spans { found: Vec::new() };
            probe.visit_expr(arg);
            for (name, span) in probe.found {
                if !self.is_consumed(span) {
                    self.consume(span);
                    self.emit(name, format!("arg:{callee}"), detail.to_string());
                }
            }
        }
    }

    fn walk_expr(&mut self, expr: &Expr) {
        match bare(expr) {
            Expr::MethodCall(call) => {
                if let Expr::Path(path) = bare(&call.receiver)
                    && path.path.segments.len() == 1
                    && let Some(ident) = counted_segment(&path.path)
                {
                    self.consume(path.span());
                    self.emit(ident, format!("recv:{}", call.method), self.detail(call));
                }
                let method = call.method.to_string();
                let detail = self.detail(call);
                self.record_call_args(&method, &call.args, &detail);
                self.walk_expr(&call.receiver);
                for arg in &call.args {
                    self.walk_expr(arg);
                }
            }
            Expr::Call(call) => {
                let callee = call_name(&call.func).unwrap_or_else(|| "<expr>".to_string());
                let detail = self.detail(call);
                self.record_call_args(&callee, &call.args, &detail);
                for arg in &call.args {
                    self.walk_expr(arg);
                }
                self.walk_expr(&call.func);
            }
            Expr::Path(path) => {
                if let Some(ident) = counted_segment(&path.path)
                    && !self.is_consumed(path.span())
                {
                    self.emit(ident, "other:path".to_string(), self.detail(path));
                }
            }
            Expr::Field(field) => self.walk_expr(&field.base),
            Expr::Reference(reference) => self.walk_expr(&reference.expr),
            Expr::Unary(unary) => self.walk_expr(&unary.expr),
            Expr::Cast(cast) => self.walk_expr(&cast.expr),
            Expr::Try(inner) => self.walk_expr(&inner.expr),
            Expr::Await(inner) => self.walk_expr(&inner.base),
            Expr::Index(index) => {
                self.walk_expr(&index.expr);
                self.walk_expr(&index.index);
            }
            Expr::Assign(assign) => {
                self.walk_expr(&assign.left);
                self.walk_expr(&assign.right);
            }
            Expr::Binary(binary) => {
                self.walk_expr(&binary.left);
                self.walk_expr(&binary.right);
            }
            Expr::If(branch) => {
                self.walk_expr(&branch.cond);
                self.walk_block(&branch.then_branch);
                if let Some((_, otherwise)) = &branch.else_branch {
                    self.walk_expr(otherwise);
                }
            }
            Expr::Match(matched) => {
                self.walk_expr(&matched.expr);
                for arm in &matched.arms {
                    if let Some((_, guard)) = &arm.guard {
                        self.walk_expr(guard);
                    }
                    self.walk_expr(&arm.body);
                }
            }
            Expr::While(branch) => {
                self.walk_expr(&branch.cond);
                self.walk_block(&branch.body);
            }
            Expr::Loop(block) => self.walk_block(&block.body),
            Expr::ForLoop(branch) => {
                self.walk_expr(&branch.expr);
                self.walk_block(&branch.body);
            }
            Expr::Block(block) => self.walk_block(&block.block),
            Expr::Unsafe(block) => self.walk_block(&block.block),
            Expr::Const(block) => self.walk_block(&block.block),
            Expr::Return(ret) => {
                if let Some(value) = &ret.expr {
                    self.walk_expr(value);
                }
            }
            Expr::Break(value) => {
                if let Some(value) = &value.expr {
                    self.walk_expr(value);
                }
            }
            Expr::Continue(_) | Expr::Lit(_) => {}
            Expr::Closure(closure) => self.walk_expr(&closure.body),
            Expr::Array(array) => {
                for element in &array.elems {
                    self.walk_expr(element);
                }
            }
            Expr::Repeat(repeat) => {
                self.walk_expr(&repeat.expr);
                self.walk_expr(&repeat.len);
            }
            Expr::Tuple(tuple) => {
                for element in &tuple.elems {
                    self.walk_expr(element);
                }
            }
            Expr::Struct(node) => {
                for field in &node.fields {
                    self.walk_expr(&field.expr);
                }
                if let Some(rest) = &node.rest {
                    self.walk_expr(rest);
                }
            }
            Expr::Let(expr_let) => self.walk_expr(&expr_let.expr),
            Expr::Range(range) => {
                if let Some(start) = &range.start {
                    self.walk_expr(start);
                }
                if let Some(end) = &range.end {
                    self.walk_expr(end);
                }
            }
            Expr::RawAddr(raw) => self.walk_expr(&raw.expr),
            Expr::Macro(mac) => {
                let detail = self.detail(&mac.mac);
                if let Ok(tokens) = detail.parse::<proc_macro2::TokenStream>() {
                    self.emit_tokens(&tokens, "macro", &detail);
                }
            }
            // Any future or exotic shape: token-scan the sliced
            // source so its idents still record (fail closed).
            other => {
                let detail = self.detail(other);
                if let Ok(tokens) = detail.parse::<proc_macro2::TokenStream>() {
                    self.emit_tokens(&tokens, "other:tokens", &detail);
                }
            }
        }
    }
}
/// Collect every counted-ident mention in `files` (path -> expanded
/// text), skipping counted helper bodies (covered by the body pins).
/// `helpers` holds `(short file, function)` helper rows.
pub(crate) fn collect_mentions(
    files: &BTreeMap<String, String>,
    helpers: &HashSet<(String, String)>,
) -> Vec<Mention> {
    let mut out = Vec::new();
    let mut paths: Vec<&String> = files.keys().collect();
    paths.sort();
    for path in paths {
        let text = &files[path];
        let lines: Vec<&str> = text.lines().collect();
        let parsed: syn::File =
            syn::parse_str(text).unwrap_or_else(|err| panic!("parse {path}: {err}"));
        let mut walk = MentionWalk {
            file: short(path).to_string(),
            func: String::new(),
            in_helper: false,
            lines: &lines,
            consumed: Vec::new(),
            out: Vec::new(),
        };
        walk.walk_items(&parsed.items, "", helpers);
        out.extend(walk.out);
    }
    out
}
