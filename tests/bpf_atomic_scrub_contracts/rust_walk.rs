//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Rust scanner walker: taint predicates, bindings, flow walk.

use std::collections::HashSet;

use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Block, Expr, Item, Local, Pat, Stmt};

use super::{Site, Violation};

use super::rust_calls::is_compound_assign;
use super::rust_tables::{
    ATOMIC_INTRINSICS, BENIGN_MACROS, Ctx, PROPAGATE_METHODS, PTR_METHODS, READ_METHODS,
    READ_PATHS, WRITE_PATHS, check_macro_def, collect_value_tails, contains_source,
    contains_tainted_macro, is_match_unwrap_pat, is_pure_read_init, is_source_pattern,
    is_unwrap_pattern, last_segment, mentions_tainted, path_text, pattern_idents, strip_parens,
    tokens_mention_tainted,
};

impl<'a> Ctx<'a> {
    pub(crate) fn line_of<T: Spanned>(&self, node: &T) -> usize {
        node.span().start().line
    }

    pub(crate) fn violate(&mut self, function: &str, line: usize, shape: &str, detail: String) {
        if !self.record {
            return;
        }
        self.violations.push(Violation {
            file: self.file.to_string(),
            line,
            function: function.to_string(),
            shape: shape.to_string(),
            detail,
        });
    }

    pub(crate) fn site(&mut self, function: &str, via: String) {
        if !self.record {
            return;
        }
        self.sites.insert(Site {
            file: self.file.to_string(),
            function: function.to_string(),
            via,
        });
    }

    pub(crate) fn tail_tainted(block: &Block, tainted: &HashSet<String>, ctx: &Self) -> bool {
        match block.stmts.last() {
            Some(Stmt::Expr(tail, None)) => ctx.expr_tainted(tail, tainted),
            _ => false,
        }
    }

    /// Taint carried by a value expression.
    pub(crate) fn expr_tainted(&self, expr: &Expr, tainted: &HashSet<String>) -> bool {
        let bare = strip_parens(expr);
        if contains_source(bare) {
            return true;
        }
        match bare {
            Expr::Path(path) if path.path.segments.len() == 1 => {
                tainted.contains(&path.path.segments[0].ident.to_string())
            }
            Expr::Reference(reference) => {
                reference.mutability.is_some() && mentions_tainted(&reference.expr, tainted)
            }
            Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => false,
            Expr::Cast(cast) => {
                // Fail closed (M8b): a cast never launders taint. The
                // old Ptr-target gate let `value as usize` wash the
                // binding clean, so a later `as *mut` recast
                // dereferenced untainted. Any re-binding of taint
                // stays tainted; only never-dereferenced integers
                // stay harmless (taint alone is not a violation).
                mentions_tainted(&cast.expr, tainted)
            }
            Expr::MethodCall(call) => {
                let method = call.method.to_string();
                let recv =
                    mentions_tainted(&call.receiver, tainted) || contains_source(&call.receiver);
                (PTR_METHODS.contains(&method.as_str())
                    || PROPAGATE_METHODS.contains(&method.as_str()))
                    && recv
            }
            Expr::Call(call) => {
                if let Expr::Path(path) = strip_parens(&call.func) {
                    if path.path.segments.len() == 1 {
                        let name = path.path.segments[0].ident.to_string();
                        if self.return_tainted.get(&name).copied().unwrap_or(false) {
                            return true;
                        }
                        if self.closures_return.get(&name).copied().unwrap_or(false) {
                            return true;
                        }
                        // Captured taint is call-site-sensitive: a
                        // closure returning a captured ident is clean
                        // where the capture is clean and tainted where
                        // it is not, so evaluate the body against the
                        // caller set with parameters bound to argument
                        // taint. (Internal sources are marked at
                        // definition time in `walk_local`.)
                        if let Some((params, body)) = self.closures.get(&name) {
                            let mut inner = tainted.clone();
                            for (param, arg) in params.iter().zip(call.args.iter()) {
                                if self.taint_visible(arg, tainted) || contains_source(arg) {
                                    inner.insert(param.clone());
                                }
                            }
                            if self.closure_tail_tainted(body, &inner) {
                                return true;
                            }
                        }
                    } else {
                        // Intrinsics and value-returning paths yield
                        // scalars, never map pointers, no matter how
                        // tainted their inputs are.
                        let full = path_text(&path.path);
                        let last = last_segment(&path.path);
                        if ATOMIC_INTRINSICS.contains(&last.as_str())
                            || READ_PATHS.contains(&full.as_str())
                            || WRITE_PATHS.contains(&full.as_str())
                        {
                            return false;
                        }
                    }
                }
                // Closure arguments are code, not values: a callee that
                // returns a closure's captured map pointer would need a
                // visible local wrapper. Closure BODIES are still walked
                // for stores through their own path.
                call.args
                    .iter()
                    .filter(|arg| !matches!(strip_parens(arg), Expr::Closure(_)))
                    .any(|arg| mentions_tainted(arg, tainted))
            }
            Expr::Try(inner) => self.expr_tainted(&inner.expr, tainted),
            // Value of a block is its tail expression (`unsafe {
            // atomic_cxchg(..) }` yields scalars, not pointers).
            Expr::Block(block) => Self::tail_tainted(&block.block, tainted, self),
            Expr::Unsafe(block) => Self::tail_tainted(&block.block, tainted, self),
            Expr::Const(block) => Self::tail_tainted(&block.block, tainted, self),
            _ => mentions_tainted(bare, tainted),
        }
    }

    /// Taint visible in an operand: inferred taint, a mentioned
    /// tainted ident, or a tainted ident inside macro tokens (which
    /// the ident visitor cannot see).
    pub(crate) fn taint_visible(&self, expr: &Expr, tainted: &HashSet<String>) -> bool {
        self.expr_tainted(expr, tainted)
            || mentions_tainted(expr, tainted)
            || contains_tainted_macro(expr, tainted)
    }

    /// Bind a pattern against its initializer under the re-binding
    /// allowlist. The initializer is evaluated against the
    /// PRE-binding set (shadowing never launders by order), and a
    /// tainted initializer outside the accepted forms refuses and
    /// still taints (fail closed). Accepted forms: pure reads and
    /// read-method results (data is clean), source bindings,
    /// `Some`/`?` unwraps, call results (tracked, with closure
    /// bodies counting as code rather than values), and compound
    /// (`if`/`match`/block) values with clean tails.
    pub(crate) fn bind_pattern(
        &mut self,
        pat: &Pat,
        init: &Expr,
        tainted: &mut HashSet<String>,
        function: &str,
        line: usize,
    ) {
        let bound = pattern_idents(pat);
        if bound.is_empty() {
            return;
        }
        let top = strip_parens(init);
        // Immediately-invoked closures and values used as callee
        // paths have no form: refuse, do not evaluate.
        if let Expr::Call(call) = top {
            let func = strip_parens(&call.func);
            if !matches!(func, Expr::Path(_)) || mentions_tainted(func, tainted) {
                self.violate(
                    function,
                    line,
                    "rebind_tainted",
                    "call binding outside the accepted callee forms".to_string(),
                );
                for name in bound {
                    tainted.insert(name);
                }
                return;
            }
        }
        // Compound values: walk a copy for the inner bindings,
        // then judge only what can flow out (conditions,
        // scrutinees, branch tails). Inner statements are walked
        // again for real afterwards; recording is idempotent.
        if matches!(
            top,
            Expr::If(_)
                | Expr::Match(_)
                | Expr::Block(_)
                | Expr::Unsafe(_)
                | Expr::Const(_)
                | Expr::Loop(_)
        ) {
            let mut inner = tainted.clone();
            self.walk_expr(init, function, &mut inner);
            let mut tails = Vec::new();
            collect_value_tails(init, &mut tails);
            // A pure-read tail yields data even when it mentions
            // taint; every other tainted tail refuses below.
            if tails
                .iter()
                .all(|tail| !self.taint_visible(tail, &inner) || is_pure_read_init(tail))
            {
                for name in bound {
                    tainted.remove(&name);
                }
                return;
            }
            if tails.iter().any(|tail| contains_source(tail)) && is_source_pattern(pat) {
                for name in bound {
                    tainted.insert(name);
                }
                return;
            }
            if is_unwrap_pattern(pat) {
                for name in bound {
                    tainted.insert(name);
                }
                return;
            }
            self.violate(
                function,
                line,
                "rebind_tainted",
                "compound binding with a tainted value outside the allowlist".to_string(),
            );
            for name in bound {
                tainted.insert(name);
            }
            return;
        }
        if !self.taint_visible(init, tainted) {
            for name in bound {
                tainted.remove(&name);
            }
            return;
        }
        if is_pure_read_init(init) {
            for name in bound {
                tainted.remove(&name);
            }
            return;
        }
        // Copy-out values (`.map(|row| unsafe { *row })` over
        // `get_ptr`, plus `unwrap_or_default` over one) produce
        // owned data: the binding is clean. The shape check is
        // exact — a non-copy closure, a `get_ptr_mut` base or a
        // deeper chain falls through to the source rule below and
        // stays tainted.
        if super::mention::is_copy_out_value(init) {
            for name in bound {
                tainted.remove(&name);
            }
            return;
        }
        if contains_source(init) {
            if !is_source_pattern(pat) {
                self.violate(
                    function,
                    line,
                    "rebind_tainted",
                    "taint-source binding outside the accepted patterns".to_string(),
                );
            }
            for name in bound {
                tainted.insert(name);
            }
            return;
        }
        if is_unwrap_pattern(pat) {
            for name in bound {
                tainted.insert(name);
            }
            return;
        }
        if let Expr::Try(inner) = top
            && self.taint_visible(&inner.expr, tainted)
        {
            for name in bound {
                tainted.insert(name);
            }
            return;
        }
        if let Expr::Call(call) = top {
            // Value taint of a path call: inferred return taint
            // plus taint in non-closure arguments (macro tokens
            // included). Taint confined to closure bodies is code,
            // not values, and leaves the binding clean.
            let args_tainted = call.args.iter().filter(|arg| {
                !matches!(strip_parens(arg), Expr::Closure(_))
                    && (self.taint_visible(arg, tainted) || contains_tainted_macro(arg, tainted))
            });
            if self.expr_tainted(init, tainted) || args_tainted.count() > 0 {
                for name in bound {
                    tainted.insert(name);
                }
            } else {
                for name in bound {
                    tainted.remove(&name);
                }
            }
            return;
        }
        if let Expr::MethodCall(call) = top
            && READ_METHODS.contains(&call.method.to_string().as_str())
        {
            for name in bound {
                tainted.remove(&name);
            }
            return;
        }
        self.violate(
            function,
            line,
            "rebind_tainted",
            "re-binding of a tainted value outside the allowlist".to_string(),
        );
        for name in bound {
            tainted.insert(name);
        }
    }

    pub(crate) fn walk_expr(&mut self, expr: &Expr, function: &str, tainted: &mut HashSet<String>) {
        match strip_parens(expr) {
            Expr::Assign(assign) => self.walk_assign(
                &assign.left,
                Some(&assign.right),
                false,
                expr,
                function,
                tainted,
            ),
            Expr::Binary(binary) => {
                if is_compound_assign(binary) {
                    self.walk_assign(
                        &binary.left,
                        Some(&binary.right),
                        true,
                        expr,
                        function,
                        tainted,
                    );
                } else {
                    self.walk_expr(&binary.left, function, tainted);
                    self.walk_expr(&binary.right, function, tainted);
                }
            }
            Expr::Call(call) => self.walk_call(call, function, tainted),
            Expr::MethodCall(call) => self.walk_method_call(call, function, tainted),
            Expr::Macro(mac) => self.walk_macro(mac, function, tainted),
            Expr::Block(block) => self.walk_block(&block.block, function, tainted),
            Expr::Unsafe(unsafe_block) => self.walk_block(&unsafe_block.block, function, tainted),
            Expr::Const(const_block) => self.walk_block(&const_block.block, function, tainted),
            Expr::If(expr_if) => {
                self.walk_expr(&expr_if.cond, function, tainted);
                self.walk_block(&expr_if.then_branch, function, tainted);
                if let Some((_, otherwise)) = &expr_if.else_branch {
                    self.walk_expr(otherwise, function, tainted);
                }
            }
            Expr::Match(expr_match) => {
                let scrutinee_source = contains_source(&expr_match.expr);
                let scrutinee_tainted =
                    self.taint_visible(&expr_match.expr, tainted) || scrutinee_source;
                self.walk_expr(&expr_match.expr, function, tainted);
                if scrutinee_tainted
                    && !scrutinee_source
                    && !expr_match
                        .arms
                        .iter()
                        .all(|arm| is_match_unwrap_pat(&arm.pat))
                {
                    self.violate(
                        function,
                        self.line_of(expr),
                        "match_tainted",
                        "match over a tainted value outside the unwrap arms".to_string(),
                    );
                }
                for arm in &expr_match.arms {
                    let mut inner = tainted.clone();
                    if scrutinee_tainted {
                        for name in pattern_idents(&arm.pat) {
                            inner.insert(name);
                        }
                    }
                    if let Some((_, guard)) = &arm.guard {
                        self.walk_expr(guard, function, &mut inner);
                    }
                    self.walk_expr(&arm.body, function, &mut inner);
                }
            }
            Expr::While(expr_while) => {
                self.walk_expr(&expr_while.cond, function, tainted);
                self.walk_block(&expr_while.body, function, tainted);
            }
            Expr::Loop(expr_loop) => self.walk_block(&expr_loop.body, function, tainted),
            Expr::ForLoop(expr_for) => {
                let mut inner = tainted.clone();
                let line = self.line_of(expr);
                self.bind_pattern(&expr_for.pat, &expr_for.expr, &mut inner, function, line);
                self.walk_expr(&expr_for.expr, function, tainted);
                self.walk_block(&expr_for.body, function, &mut inner);
            }
            Expr::Return(ret) => {
                if let Some(value) = &ret.expr {
                    // A returned closure escapes the pre-pass: its
                    // calls in the caller would bind clean. Refuse.
                    if matches!(strip_parens(value), Expr::Closure(_)) {
                        self.violate(
                            function,
                            self.line_of(value),
                            "closure_return",
                            "closure value returned from a function".to_string(),
                        );
                    }
                    if self.taint_visible(value, tainted) {
                        self.return_tainted.insert(function.to_string(), true);
                    }
                    self.walk_expr(value, function, tainted);
                }
            }
            Expr::Break(brk) => {
                if let Some(value) = &brk.expr {
                    self.walk_expr(value, function, tainted);
                }
            }
            Expr::Closure(closure) => {
                self.walk_expr(&closure.body, function, &mut tainted.clone());
            }
            Expr::Reference(reference) => self.walk_expr(&reference.expr, function, tainted),
            Expr::Unary(unary) => self.walk_expr(&unary.expr, function, tainted),
            Expr::Cast(cast) => {
                // No allowlisted cast form exists: production never
                // casts a map-value pointer. The refusal is
                // order-independent, so shadowing cannot launder.
                if self.taint_visible(&cast.expr, tainted) {
                    self.violate(
                        function,
                        self.line_of(expr),
                        "cast_tainted",
                        "cast of a tainted value outside the allowlist".to_string(),
                    );
                }
                self.walk_expr(&cast.expr, function, tainted);
            }
            Expr::Try(inner) => self.walk_expr(&inner.expr, function, tainted),
            Expr::Await(inner) => self.walk_expr(&inner.base, function, tainted),
            Expr::Field(field) => self.walk_expr(&field.base, function, tainted),
            Expr::Index(index) => {
                self.walk_expr(&index.expr, function, tainted);
                self.walk_expr(&index.index, function, tainted);
            }
            Expr::Array(array) => {
                for element in &array.elems {
                    self.walk_expr(element, function, tainted);
                }
            }
            Expr::Repeat(repeat) => {
                self.walk_expr(&repeat.expr, function, tainted);
                self.walk_expr(&repeat.len, function, tainted);
            }
            Expr::Tuple(tuple) => {
                for element in &tuple.elems {
                    self.walk_expr(element, function, tainted);
                }
            }
            Expr::Struct(expr_struct) => {
                for field in &expr_struct.fields {
                    self.walk_expr(&field.expr, function, tainted);
                }
                if let Some(rest) = &expr_struct.rest {
                    self.walk_expr(rest, function, tainted);
                }
            }
            Expr::Let(expr_let) => {
                let mut inner = tainted.clone();
                let line = self.line_of(expr);
                self.bind_pattern(&expr_let.pat, &expr_let.expr, &mut inner, function, line);
                // let-chains stabilize the binding in the enclosing scope.
                *tainted = inner;
                self.walk_expr(&expr_let.expr, function, tainted);
            }
            Expr::Range(range) => {
                if let Some(start) = &range.start {
                    self.walk_expr(start, function, tainted);
                }
                if let Some(end) = &range.end {
                    self.walk_expr(end, function, tainted);
                }
            }
            Expr::RawAddr(raw) => self.walk_expr(&raw.expr, function, tainted),
            Expr::Paren(paren) => self.walk_expr(&paren.expr, function, tainted),
            Expr::Group(group) => self.walk_expr(&group.expr, function, tainted),
            Expr::Path(_) | Expr::Lit(_) | Expr::Continue(_) => {}
            // Anything else (`async`/`try` blocks, `yield`,
            // verbatim, future syntax) refuses: the walker cannot
            // see inside, so it must not pretend it did.
            other => self.violate(
                function,
                self.line_of(other),
                "unknown_expr",
                format!("unwalked expression {}", expr_kind(other)),
            ),
        }
    }
}

/// Short variant name of an expression for refusal messages.
fn expr_kind(expr: &Expr) -> &'static str {
    match expr {
        Expr::Array(_) => "array",
        Expr::Assign(_) => "assign",
        Expr::Async(_) => "async-block",
        Expr::Await(_) => "await",
        Expr::Binary(_) => "binary",
        Expr::Block(_) => "block",
        Expr::Break(_) => "break",
        Expr::Call(_) => "call",
        Expr::Cast(_) => "cast",
        Expr::Closure(_) => "closure",
        Expr::Const(_) => "const-block",
        Expr::Continue(_) => "continue",
        Expr::Field(_) => "field",
        Expr::ForLoop(_) => "for",
        Expr::Group(_) => "group",
        Expr::If(_) => "if",
        Expr::Index(_) => "index",
        Expr::Let(_) => "let",
        Expr::Lit(_) => "lit",
        Expr::Loop(_) => "loop",
        Expr::Macro(_) => "macro",
        Expr::Match(_) => "match",
        Expr::MethodCall(_) => "method-call",
        Expr::Paren(_) => "paren",
        Expr::Path(_) => "path",
        Expr::Range(_) => "range",
        Expr::RawAddr(_) => "raw-addr",
        Expr::Reference(_) => "reference",
        Expr::Repeat(_) => "repeat",
        Expr::Return(_) => "return",
        Expr::Struct(_) => "struct",
        Expr::Try(_) => "try",
        Expr::TryBlock(_) => "try-block",
        Expr::Tuple(_) => "tuple",
        Expr::Unary(_) => "unary",
        Expr::Unsafe(_) => "unsafe-block",
        Expr::Verbatim(_) => "verbatim",
        Expr::While(_) => "while",
        Expr::Yield(_) => "yield",
        _ => "unknown",
    }
}

impl<'a> Ctx<'a> {
    pub(crate) fn walk_stmt(&mut self, stmt: &Stmt, function: &str, tainted: &mut HashSet<String>) {
        match stmt {
            Stmt::Local(local) => self.walk_local(local, function, tainted),
            Stmt::Expr(expr, _) => self.walk_expr(expr, function, tainted),
            Stmt::Item(item) => self.walk_item(item, function),
            Stmt::Macro(mac) => {
                let name = last_segment(&mac.mac.path);
                if tokens_mention_tainted(&mac.mac.tokens, tainted)
                    && !BENIGN_MACROS.contains(&name.as_str())
                    && name != "addr_of_mut"
                    && name != "addr_of"
                {
                    self.violate(
                        function,
                        self.line_of(mac),
                        "macro_tainted",
                        format!("tainted ident inside {name}!"),
                    );
                }
            }
        }
    }

    pub(crate) fn walk_local(
        &mut self,
        local: &Local,
        function: &str,
        tainted: &mut HashSet<String>,
    ) {
        if let Pat::Ident(binding) = &local.pat
            && binding.ident == "_"
        {
            if let Some(init) = &local.init {
                self.walk_expr(&init.expr, function, tainted);
            }
            return;
        }
        let Some(init) = &local.init else {
            for name in pattern_idents(&local.pat) {
                tainted.remove(&name);
            }
            return;
        };
        if matches!(strip_parens(&init.expr), Expr::Closure(_)) {
            // Recorded in the closure pre-pass; analyze the body inline too.
            // A closure whose body contains a source returns taint
            // through any call, even when the tail names only an
            // internal binding: mark it now, while statement order
            // still makes the mark visible to later call-site binds.
            if let Pat::Ident(binding) = &local.pat
                && contains_source(&init.expr)
            {
                self.closures_return.insert(binding.ident.to_string(), true);
            }
            self.walk_expr(&init.expr, function, tainted);
            return;
        }
        let line = self.line_of(local);
        self.bind_pattern(&local.pat, &init.expr, tainted, function, line);
        self.walk_expr(&init.expr, function, tainted);
        // The `else` divergence runs when the pattern does not
        // match: walk it under the outer environment (the bindings
        // do not apply there). Skipping it would hide stores.
        if let Some((_, otherwise)) = &init.diverge {
            self.walk_expr(otherwise, function, tainted);
        }
    }

    pub(crate) fn walk_block(
        &mut self,
        block: &Block,
        function: &str,
        tainted: &mut HashSet<String>,
    ) {
        for stmt in &block.stmts {
            self.walk_stmt(stmt, function, tainted);
        }
    }

    pub(crate) fn walk_item(&mut self, item: &Item, parent: &str) {
        match item {
            Item::Fn(func) => {
                let name = format!("{parent}::{}", func.sig.ident);
                let mut tainted = HashSet::new();
                self.walk_block(&func.block, &name, &mut tainted);
            }
            // An in-body import hides no code (production has three
            // type imports). An in-body macro definition must match
            // the pin: its template is code the walker cannot
            // expand. Every other in-body item refuses: an
            // `impl`/`mod`/`trait`/const could carry a store the
            // walker never visits.
            Item::Use(_) => {}
            Item::Macro(item) => {
                if let Some(detail) = check_macro_def(self.file, parent, item) {
                    self.violate(parent, self.line_of(item), "macro_def", detail);
                }
            }
            _ => self.violate(
                parent,
                self.line_of(item),
                "in_body_item",
                format!("in-body {} is not walked", super::counted::item_kind(item)),
            ),
        }
    }

    /// Record a function-body tail expression that carries taint: a
    /// value returned without `return` propagates like one. A tail
    /// closure is a returned closure: refuse, like `return`.
    pub(crate) fn record_tail_return(
        &mut self,
        name: &str,
        body: &Block,
        tainted: &HashSet<String>,
    ) {
        let Some(Stmt::Expr(tail, None)) = body.stmts.last() else {
            return;
        };
        if matches!(strip_parens(tail), Expr::Closure(_)) {
            self.violate(
                name,
                self.line_of(tail),
                "closure_return",
                "closure value returned from a function".to_string(),
            );
        }
        if self.taint_visible(tail, tainted) {
            self.return_tainted.insert(name.to_string(), true);
        }
    }

    /// True when a let-bound closure body returns taint: a block
    /// tail or the bare body expression.
    pub(crate) fn closure_tail_tainted(&self, body: &Expr, tainted: &HashSet<String>) -> bool {
        match strip_parens(body) {
            Expr::Block(block) => match block.block.stmts.last() {
                Some(Stmt::Expr(tail, None)) => self.taint_visible(tail, tainted),
                _ => false,
            },
            other => self.taint_visible(other, tainted),
        }
    }

    pub(crate) fn analyze_all(&mut self) {
        // Entry environments start EMPTY: taint flows from map lookups
        // and through caller edges only. Seeding `*mut` params as
        // tainted would misclassify every ringbuf-owned or stack-owned
        // pointer parameter (object tails, discovery entries) as a map
        // value. Same-file stores through params are still caught: each
        // tainted call site re-analyzes the callee body with tainted
        // params. Cross-file tainted calls have no local edge and fail
        // as unknown hand-offs instead of going silently blind.
        let snapshot: Vec<(String, &Block)> = self
            .fns
            .values()
            .map(|info| (info.name.clone(), info.body))
            .collect();
        for (name, body) in &snapshot {
            let mut tainted = HashSet::new();
            self.walk_block(body, name, &mut tainted);
            self.record_tail_return(name, body, &tainted);
        }
    }

    pub(crate) fn collect_closures(&mut self, body: &'a Block) {
        struct Finder<'x> {
            found: Vec<(String, Vec<String>, &'x Expr)>,
        }
        impl<'x, 'ast> Visit<'ast> for Finder<'x>
        where
            'ast: 'x,
        {
            fn visit_local(&mut self, node: &'ast Local) {
                if let Pat::Ident(binding) = &node.pat
                    && let Some(init) = &node.init
                    && let Expr::Closure(closure) = strip_parens(&init.expr)
                {
                    let params: Vec<String> =
                        closure.inputs.iter().flat_map(pattern_idents).collect();
                    self.found
                        .push((binding.ident.to_string(), params, &closure.body));
                }
                syn::visit::visit_local(self, node);
            }
        }
        let mut finder = Finder { found: Vec::new() };
        finder.visit_block(body);
        for (name, params, body) in finder.found {
            self.closures.insert(name, (params, body));
        }
    }
}
