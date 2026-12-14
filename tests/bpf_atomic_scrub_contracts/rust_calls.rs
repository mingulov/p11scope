//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Rust scanner calls: edges, calls, methods, macros, stores.

use std::collections::HashSet;

use syn::visit::Visit;
use syn::{Expr, ExprBinary, ExprCall, ExprClosure, ExprMacro, ExprMethodCall};

use super::rust_tables::{
    ATOMIC_INTRINSICS, BENIGN_MACROS, Ctx, FLOW_CTORS, FLOW_PATHS, LOCAL_SINKS, PROPAGATE_METHODS,
    PTR_METHODS, READ_METHODS, READ_PATHS, WRITE_METHODS, WRITE_PATHS, contains_source,
    contains_tainted_macro, last_segment, lhs_shape, mentions_tainted, path_text, pattern_idents,
    rhs_descriptor, shape_base, strip_parens, tokens_mention_tainted,
};

impl<'a> Ctx<'a> {
    pub(crate) fn analyze_edge(
        &mut self,
        callee: &str,
        caller: &str,
        line: usize,
        args: &[&Expr],
        tainted: &HashSet<String>,
    ) {
        if self.fns.contains_key(callee) {
            if self.analyzing.contains(callee) {
                return;
            }
            self.analyzing.insert(callee.to_string());
            let (params, body, name) = {
                let info = self.fns.get(callee).unwrap();
                (info.params.clone(), info.body, info.name.clone())
            };
            let mut inner = HashSet::new();
            for (param, arg) in params.iter().zip(args.iter()) {
                if self.taint_visible(arg, tainted) || contains_source(arg) {
                    inner.insert(param.clone());
                }
            }
            self.walk_block(body, &name, &mut inner);
            self.record_tail_return(&name, body, &inner);
            self.analyzing.remove(callee);
        } else if self.closures.contains_key(callee) {
            let (params, body) = {
                let (params, body) = self.closures.get(callee).unwrap();
                (params.clone(), *body)
            };
            let mut inner = tainted.clone();
            for (param, arg) in params.iter().zip(args.iter()) {
                if self.taint_visible(arg, tainted) || contains_source(arg) {
                    inner.insert(param.clone());
                }
            }
            self.walk_expr(body, caller, &mut inner);
            if self.closure_tail_tainted(body, &inner) {
                self.closures_return.insert(callee.to_string(), true);
            }
        } else if callee.contains("::") {
            self.violate(
                caller,
                line,
                "call_path",
                format!("tainted hand-off to {callee}"),
            );
        } else {
            self.violate(
                caller,
                line,
                "call_unknown",
                format!("tainted hand-off to {callee}"),
            );
        }
    }

    pub(crate) fn walk_call(
        &mut self,
        call: &ExprCall,
        function: &str,
        tainted: &mut HashSet<String>,
    ) {
        for arg in &call.args {
            self.walk_closures_in(arg, function, tainted);
        }
        let direct: Vec<&Expr> = call
            .args
            .iter()
            .filter(|arg| {
                let bare = strip_parens(arg);
                !matches!(bare, Expr::Closure(_)) && self.taint_visible(bare, tainted)
            })
            .collect();
        if direct.is_empty() {
            for arg in &call.args {
                self.walk_expr(arg, function, tainted);
            }
            return;
        }
        // Tainted arguments are walked as well as handed off, so a
        // refusing form nested inside an argument (a cast, an
        // unlisted method) cannot hide behind the call.
        for arg in &call.args {
            self.walk_expr(arg, function, tainted);
        }
        let func = strip_parens(&call.func);
        let Expr::Path(path) = func else {
            self.violate(
                function,
                self.line_of(call),
                "call_indirect",
                "tainted callee".to_string(),
            );
            return;
        };

        let full = path_text(&path.path);
        if path.path.segments.len() == 1 {
            if FLOW_CTORS.contains(&full.as_str()) {
                return;
            }
            if LOCAL_SINKS.contains(&full.as_str()) {
                self.site(function, format!("sink:{full}"));
                // The sink's own body is analyzed when its defining file
                // is scanned; a cross-file call has no local edge and
                // must not be an unknown hand-off.
                if !self.fns.contains_key(&full) && !self.closures.contains_key(&full) {
                    return;
                }
            }
            let arg_refs: Vec<&Expr> = call.args.iter().collect();
            self.analyze_edge(&full, function, self.line_of(call), &arg_refs, tainted);
            return;
        }
        let last = last_segment(&path.path);
        if ATOMIC_INTRINSICS.contains(&last.as_str()) {
            self.site(function, format!("sink:{full}"));
            return;
        }
        if READ_PATHS.contains(&full.as_str()) || FLOW_PATHS.contains(&full.as_str()) {
            return;
        }
        if WRITE_PATHS.contains(&full.as_str()) {
            let rhs = call
                .args
                .iter()
                .nth(1)
                .map(|arg| rhs_descriptor(arg, tainted))
                .unwrap_or_else(|| "none".to_string());
            let shape = format!("ptr_write:{last}");
            match self
                .allow
                .consume("rust", self.file, function, &shape, &rhs)
            {
                Some(id) => self.site(function, format!("allow:{id}")),
                None => self.violate(
                    function,
                    self.line_of(call),
                    &shape,
                    format!("unallowlisted write path ({rhs})"),
                ),
            }
            return;
        }
        self.violate(
            function,
            self.line_of(call),
            "call_path",
            format!("tainted hand-off to {full}"),
        );
    }

    pub(crate) fn walk_method_call(
        &mut self,
        call: &ExprMethodCall,
        function: &str,
        tainted: &mut HashSet<String>,
    ) {
        let method = call.method.to_string();
        for arg in &call.args {
            self.walk_closures_in(arg, function, tainted);
        }
        self.walk_closures_in(&call.receiver, function, tainted);
        let recv_tainted = mentions_tainted(&call.receiver, tainted)
            || contains_source(&call.receiver)
            || contains_tainted_macro(&call.receiver, tainted);
        let args_tainted = call
            .args
            .iter()
            .any(|arg| self.taint_visible(strip_parens(arg), tainted));
        if !recv_tainted {
            if args_tainted {
                self.violate(
                    function,
                    self.line_of(call),
                    "method_arg",
                    format!("tainted argument to .{method}()"),
                );
            }
            self.walk_expr(&call.receiver, function, tainted);
            for arg in &call.args {
                self.walk_expr(arg, function, tainted);
            }
            return;
        }
        // Transparent chain combinators (copy-out `map`, existence
        // and fallibility predicates, copy-chain defaulting): the
        // shared check verifies the exact shape, so the closure is
        // proven a pure deref-copy and needs no walk — only the
        // receiver still walks. Anything else falls through to the
        // tables and the refusal below.
        {
            let args: Vec<&Expr> = call.args.iter().collect();
            if super::mention::check_chain_call(&method, &call.receiver, &args).is_none() {
                self.walk_expr(&call.receiver, function, tainted);
                return;
            }
        }
        if READ_METHODS.contains(&method.as_str()) {
            return;
        }
        if PTR_METHODS.contains(&method.as_str()) || PROPAGATE_METHODS.contains(&method.as_str()) {
            for arg in &call.args {
                if let Expr::Closure(closure) = strip_parens(arg) {
                    let mut inner = tainted.clone();
                    for input in &closure.inputs {
                        for name in pattern_idents(input) {
                            inner.insert(name);
                        }
                    }
                    self.walk_expr(&closure.body, function, &mut inner);
                } else {
                    self.walk_expr(arg, function, tainted);
                }
            }
            return;
        }
        if WRITE_METHODS.contains(&method.as_str()) {
            let rhs = call
                .args
                .first()
                .map(|arg| rhs_descriptor(arg, tainted))
                .unwrap_or_else(|| "none".to_string());
            let shape = format!("method_write:{method}");
            match self
                .allow
                .consume("rust", self.file, function, &shape, &rhs)
            {
                Some(id) => self.site(function, format!("allow:{id}")),
                None => self.violate(
                    function,
                    self.line_of(call),
                    &shape,
                    format!("unallowlisted pointer write ({rhs})"),
                ),
            }
            return;
        }
        self.violate(
            function,
            self.line_of(call),
            "method_call",
            format!("tainted receiver method .{method}()"),
        );
    }

    pub(crate) fn walk_closures_in(
        &mut self,
        expr: &Expr,
        function: &str,
        tainted: &mut HashSet<String>,
    ) {
        struct Finder<'x> {
            found: Vec<&'x ExprClosure>,
        }
        impl<'x, 'ast> Visit<'ast> for Finder<'x>
        where
            'ast: 'x,
        {
            fn visit_expr_closure(&mut self, node: &'ast ExprClosure) {
                self.found.push(node);
            }
        }
        let mut finder = Finder { found: Vec::new() };
        finder.visit_expr(expr);
        for closure in finder.found {
            self.walk_expr(&closure.body, function, &mut tainted.clone());
        }
    }

    pub(crate) fn walk_macro(
        &mut self,
        mac: &ExprMacro,
        function: &str,
        tainted: &mut HashSet<String>,
    ) {
        let name = last_segment(&mac.mac.path);
        if !tokens_mention_tainted(&mac.mac.tokens, tainted) {
            return;
        }
        if name == "addr_of_mut" || name == "addr_of" {
            match syn::parse2::<Expr>(mac.mac.tokens.clone()) {
                Ok(inner) => self.walk_expr(&inner, function, tainted),
                Err(err) => self.violate(
                    function,
                    self.line_of(mac),
                    "macro_unparsed",
                    format!("{name}: {err}"),
                ),
            }
            return;
        }
        if BENIGN_MACROS.contains(&name.as_str()) {
            return;
        }
        self.violate(
            function,
            self.line_of(mac),
            "macro_tainted",
            format!("tainted ident inside {name}!"),
        );
    }

    pub(crate) fn walk_assign(
        &mut self,
        left: &Expr,
        right: Option<&Expr>,
        compound: bool,
        expr: &Expr,
        function: &str,
        tainted: &mut HashSet<String>,
    ) {
        // A closure assigned anywhere but a direct let-binding is
        // invisible to the closure pre-pass, so its calls would
        // bind clean: refuse (direct `let c = || ...` is the only
        // closure-binding form).
        if let Some(rhs) = right {
            let mut tails = Vec::new();
            super::rust_tables::collect_value_tails(rhs, &mut tails);
            if tails
                .iter()
                .any(|tail| matches!(strip_parens(tail), Expr::Closure(_)))
            {
                self.violate(
                    function,
                    self.line_of(expr),
                    "closure_assign",
                    "closure value assigned outside a direct let-binding".to_string(),
                );
            }
        }
        if let Some((shape, member)) = lhs_shape(left, tainted) {
            let base = match strip_parens(left) {
                Expr::Field(field) => shape_base(&field.base),
                Expr::Unary(unary) => shape_base(&unary.expr),
                Expr::Index(index) => shape_base(&index.expr),
                _ => "?".to_string(),
            };
            let mut shape = if member.is_empty() {
                shape
            } else {
                format!("{shape}:{base}.{member}")
            };
            if compound {
                shape = shape.replacen("_store", "_compound", 1);
            }
            let rhs = right
                .map(|rhs| rhs_descriptor(rhs, tainted))
                .unwrap_or_else(|| "none".to_string());
            match self
                .allow
                .consume("rust", self.file, function, &shape, &rhs)
            {
                Some(id) => self.site(function, format!("allow:{id}")),
                None => self.violate(
                    function,
                    self.line_of(expr),
                    &shape,
                    format!("unallowlisted map-value store ({rhs})"),
                ),
            }
            if let Some(rhs) = right {
                self.walk_expr(rhs, function, tainted);
            }
            return;
        }
        if let Expr::Path(path) = strip_parens(left)
            && path.path.segments.len() == 1
        {
            let name = path.path.segments[0].ident.to_string();
            let keep = right
                .map(|rhs| self.taint_visible(rhs, tainted))
                .unwrap_or(false);
            if keep {
                // Assigning over a name is a re-binding: outside
                // the allowlist it refuses and still taints.
                self.violate(
                    function,
                    self.line_of(expr),
                    "assign_tainted",
                    "assignment of a tainted value outside the allowlist".to_string(),
                );
                tainted.insert(name);
            } else {
                tainted.remove(&name);
            }
        }
        if let Some(rhs) = right {
            self.walk_expr(rhs, function, tainted);
        }
    }
}

pub(crate) fn is_compound_assign(binary: &ExprBinary) -> bool {
    // syn 2 operator variants carry their token spans.
    matches!(
        binary.op,
        syn::BinOp::AddAssign(_)
            | syn::BinOp::SubAssign(_)
            | syn::BinOp::MulAssign(_)
            | syn::BinOp::DivAssign(_)
            | syn::BinOp::RemAssign(_)
            | syn::BinOp::BitXorAssign(_)
            | syn::BinOp::BitAndAssign(_)
            | syn::BinOp::BitOrAssign(_)
            | syn::BinOp::ShlAssign(_)
            | syn::BinOp::ShrAssign(_)
    )
}
