//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! C scanner call handling: sinks, hand-offs, macro calls.

use super::c_tables::{
    Ctx, Env, READ_MACROS, SINK_MACROS, SKIP_CALLS, STORE_MACROS, SYNC_SINKS, WRITE_BUILTINS,
    call_args, find_call, strip_casts, top_binop,
};
use super::c_tokens::{Tok, TokKind, match_forward};
use super::{Site, Violation};

impl<'a> Ctx<'a> {
    pub(crate) fn violate(
        &mut self,
        file: &str,
        line: usize,
        function: &str,
        shape: &str,
        detail: String,
    ) {
        if !self.record {
            return;
        }
        self.violations.push(Violation {
            file: file.to_string(),
            line,
            function: function.to_string(),
            shape: shape.to_string(),
            detail,
        });
    }

    pub(crate) fn site(&mut self, file: &str, function: &str, via: String) {
        if !self.record {
            return;
        }
        self.sites.insert(Site {
            file: file.to_string(),
            function: function.to_string(),
            via,
        });
    }

    pub(crate) fn find_fn(&self, file: &str, name: &str) -> Option<(String, usize)> {
        for entry in &self.files {
            if entry.file == file
                && let Some(index) = entry.index.get(name)
            {
                return Some((entry.file.to_string(), *index));
            }
        }
        // Cross-file edge: only non-static functions are visible.
        for entry in &self.files {
            if entry.file == file {
                continue;
            }
            if let Some(index) = entry.index.get(name)
                && !entry.fns[*index].is_static
            {
                return Some((entry.file.to_string(), *index));
            }
        }
        None
    }

    /// True when an argument expression passes a tainted POINTER (as
    /// opposed to a loaded value like `x->f`, `*x` or `x[i]`).
    pub(crate) fn arg_ptr_tainted(&self, tokens: &[Tok], env: &Env, file: &str) -> bool {
        let tokens = strip_casts(tokens);
        if tokens.is_empty() {
            return false;
        }
        // Bare tainted ident.
        if tokens.len() == 1 && tokens[0].kind == TokKind::Ident {
            return env.is_tainted(&tokens[0].text);
        }
        // Address-of something mentioning taint.
        if tokens[0].is_punct("&") {
            return tokens
                .iter()
                .any(|tok| tok.kind == TokKind::Ident && env.is_tainted(&tok.text));
        }
        // Nested source call or tainted-returning call.
        if let Some(call) = find_call(tokens) {
            let callee = call.0;
            if self.summary_tainted(file, &callee) {
                return true;
            }
            for arg in call_args(tokens, call.1, call.2) {
                if self.arg_ptr_tainted(&tokens[arg.0..arg.1], env, file) {
                    return true;
                }
            }
            return false;
        }
        false
    }

    /// Right-hand-side descriptor for allowlist matching. Deliberately
    /// CONTEXT-FREE (source shape only, never taint): the same store is
    /// analyzed under direct and edge contexts, and a taint-sensitive
    /// descriptor would split one line into disagreeing entries.
    pub(crate) fn rhs_descriptor(&self, tokens: &[Tok], _env: &Env) -> String {
        let tokens = strip_casts(tokens);
        if tokens.len() == 1 {
            if tokens[0].kind == TokKind::Ident {
                return format!("ident:{}", tokens[0].text);
            }
            if tokens[0].kind == TokKind::Number {
                return format!("lit:{}", tokens[0].text);
            }
            if tokens[0].kind == TokKind::Str {
                return "lit:str".to_string();
            }
        }
        // Peel one redundant paren layer for classification.
        let mut inner = tokens;
        if inner.len() >= 2
            && inner[0].is_punct("(")
            && let Some(close) = match_forward(inner, 0, "(", ")")
            && close == inner.len() - 1
        {
            inner = &inner[1..inner.len() - 1];
            if inner.len() == 1 && inner[0].kind == TokKind::Ident {
                return format!("ident:{}", inner[0].text);
            }
        }
        // Outermost call: `call:name`.
        let mut index = 0;
        while index < inner.len() {
            if inner[index].kind == TokKind::Ident
                && inner.get(index + 1).is_some_and(|next| next.is_punct("("))
                && !self.is_member_position(inner, index)
            {
                return format!("call:{}", inner[index].text);
            }
            index += 1;
        }
        // Member/index/deref/address roots.
        if inner.first().is_some_and(|tok| tok.is_punct("*")) {
            if let Some(op) = top_binop(&inner[1..]) {
                return format!("deref-binop:{op}");
            }
            return "deref".to_string();
        }
        if inner.first().is_some_and(|tok| tok.is_punct("&")) {
            if let Some(op) = top_binop(&inner[1..]) {
                return format!("addrof-binop:{op}");
            }
            return "addrof".to_string();
        }
        if inner.len() >= 3
            && inner[0].kind == TokKind::Ident
            && (inner[1].is_punct(".") || inner[1].is_punct("->"))
            && inner[2].kind == TokKind::Ident
        {
            return format!("member:{}.{}", inner[0].text, inner[2].text);
        }
        if inner.len() >= 2 && inner[0].kind == TokKind::Ident && inner[1].is_punct("[") {
            return format!("index:{}", inner[0].text);
        }
        // First top-level binary operator.
        if let Some(op) = top_binop(inner) {
            return format!("binop:{op}");
        }
        if inner.iter().any(|tok| tok.is_punct("?")) {
            return "ternary".to_string();
        }
        "complex".to_string()
    }

    pub(crate) fn check_store(
        &mut self,
        file: &str,
        function: &str,
        line: usize,
        shape: String,
        rhs: String,
    ) {
        match self.allow.consume("c", file, function, &shape, &rhs) {
            Some(id) => self.site(file, function, format!("allow:{id}")),
            None => self.violate(
                file,
                line,
                function,
                &shape,
                format!("unallowlisted map-value store ({rhs})"),
            ),
        }
    }

    pub(crate) fn handle_call(
        &mut self,
        file: &str,
        function: &str,
        callee: &str,
        args: &[Vec<Tok>],
        line: usize,
        env: &mut Env,
    ) {
        if SKIP_CALLS.contains(&callee) {
            return;
        }
        // Recurse into arguments first (nested calls and assigns).
        for arg in args {
            self.walk_expr(arg, file, function, env);
        }
        // Store-shaped macros run BEFORE the pointer-taint gate: their
        // destination is an lvalue (member access), not a pointer, and
        // carries its own mention-based test.
        if let Some((_, dest_index, value_index)) =
            STORE_MACROS.iter().find(|(name, _, _)| *name == callee)
        {
            // Only a tainted destination is a store: the destination is
            // an LVALUE (cell or member access), so the test is whether
            // it mentions taint, not whether it is a tainted pointer. A
            // tainted stored value, or a tainted source operand of the
            // probe-read family, is flow/read, not a store.
            let dest_tainted = args
                .get(*dest_index)
                .is_some_and(|arg| self.range_tainted(arg, env, file));
            if dest_tainted {
                let shape = format!("macro_store:{callee}");
                let rhs = args
                    .get(*value_index)
                    .map(|arg| self.rhs_descriptor(arg, env))
                    .unwrap_or_else(|| "none".to_string());
                self.check_store(file, function, line, shape, rhs);
            }
            return;
        }
        let tainted_args: Vec<bool> = args
            .iter()
            .map(|arg| self.arg_ptr_tainted(arg, env, file))
            .collect();
        if !tainted_args.iter().any(|flag| *flag) {
            return;
        }
        if SYNC_SINKS.contains(&callee) {
            self.site(file, function, format!("sink:{callee}"));
            return;
        }
        if callee.starts_with("__sync_") {
            self.violate(
                file,
                line,
                function,
                "unknown_sync",
                format!("unreviewed {callee}"),
            );
            return;
        }
        if self.is_source(callee) || self.is_keyed_op(callee) {
            return;
        }
        if callee.contains("lookup")
            || callee.contains("storage_get")
            || callee.contains("map_delete")
            || callee.contains("map_update")
            || callee.contains("storage_delete")
            || callee.contains("get_next_key")
        {
            self.violate(
                file,
                line,
                function,
                "unknown_map_op",
                format!("unlisted map op {callee}"),
            );
            return;
        }
        if WRITE_BUILTINS.contains(&callee) {
            // Copy builtins write their first argument only: a tainted
            // source is a read, not a store.
            if tainted_args.first().copied().unwrap_or(false) {
                let shape = format!("builtin:{callee}");
                let rhs = args
                    .get(1)
                    .map(|arg| self.rhs_descriptor(arg, env))
                    .unwrap_or_else(|| "none".to_string());
                self.check_store(file, function, line, shape, rhs);
            }
            return;
        }
        if callee.starts_with("__builtin_") {
            self.violate(
                file,
                line,
                function,
                "unknown_builtin",
                format!("tainted args to {callee}"),
            );
            return;
        }
        if SINK_MACROS.contains(&callee) {
            self.site(file, function, format!("sink:{callee}"));
            return;
        }
        if READ_MACROS.contains(&callee) {
            return;
        }
        if self.is_macro(callee) {
            self.violate(
                file,
                line,
                function,
                "macro_unknown",
                format!("tainted args to {callee}"),
            );
            return;
        }
        if let Some((target_file, index)) = self.find_fn(file, callee) {
            let key = (target_file.clone(), callee.to_string());
            if self.analyzing.contains(&key) {
                return;
            }
            self.analyzing.insert(key.clone());
            let (params, body, typedefs) = {
                let entry = self
                    .files
                    .iter()
                    .find(|entry| entry.file == target_file)
                    .unwrap();
                let info = &entry.fns[index];
                (
                    info.params.clone(),
                    info.body.to_vec(),
                    entry.typedefs.clone(),
                )
            };
            let mut inner = Env::default();
            for (param, tainted) in params.iter().zip(tainted_args.iter()) {
                if let Some(name) = param {
                    inner.star.insert(name.clone(), true);
                    if *tainted {
                        inner.tainted.insert(name.clone());
                    }
                }
            }
            self.walk_stmt_list(&body, &target_file, callee, &mut inner, &typedefs);
            self.analyzing.remove(&key);
            return;
        }
        self.violate(
            file,
            line,
            function,
            "call_unknown",
            format!("tainted hand-off to {callee}"),
        );
    }

    pub(crate) fn is_macro(&self, name: &str) -> bool {
        self.macro_names.contains(name)
    }
}
