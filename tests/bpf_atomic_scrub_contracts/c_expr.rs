//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! C scanner expression walkers: assigns, stores, patterns.

use super::c_tables::{
    Ctx, Env, KEYED_HELPERS, KEYED_LITERALS, SKIP_CALLS, SOURCE_HELPERS, SOURCE_LITERALS,
    base_root, is_assign_op, is_incr_op, is_postfix_position,
};
use super::c_tokens::{Tok, TokKind, match_forward, mentioned_idents, split_top_commas};

impl<'a> Ctx<'a> {
    pub(crate) fn walk_expr(&mut self, tokens: &[Tok], file: &str, function: &str, env: &mut Env) {
        let mut index = 0;
        while index < tokens.len() {
            let token = &tokens[index];
            // Nested block: recurse with scope save/restore.
            if token.is_punct("{")
                && let Some(close) = match_forward(tokens, index, "{", "}")
            {
                let typedefs = self.typedefs.get(file).cloned().unwrap_or_default();
                let saved = self.snapshot(&tokens[index + 1..close], env, &typedefs);
                self.walk_stmt_list(&tokens[index + 1..close], file, function, env, &typedefs);
                self.restore(env, saved);
                index = close + 1;
                continue;
            }
            // Call or macro invocation: IDENT `(`.
            if token.kind == TokKind::Ident
                && tokens.get(index + 1).is_some_and(|next| next.is_punct("("))
                && let Some(close) = match_forward(tokens, index + 1, "(", ")")
            {
                let name = token.text.clone();
                let line = token.line;
                let mut args = Vec::new();
                for (start, finish) in split_top_commas(&tokens[index + 2..close.max(index + 2)]) {
                    args.push(tokens[index + 2 + start..index + 2 + finish].to_vec());
                }
                if self.is_member_position(tokens, index) {
                    // Call through a member function pointer: unresolvable.
                    for arg in &args {
                        self.walk_expr(arg, file, function, env);
                    }
                    if args.iter().any(|arg| {
                        self.arg_ptr_tainted(arg, env, file)
                            || arg
                                .iter()
                                .any(|tok| tok.kind == TokKind::Ident && env.is_tainted(&tok.text))
                    }) {
                        self.violate(
                            file,
                            line,
                            function,
                            "call_member",
                            format!("tainted args to member call .{name}()"),
                        );
                    }
                    index = close + 1;
                    continue;
                }
                // Skip unevaluated operands entirely.
                if !SKIP_CALLS.contains(&name.as_str()) {
                    self.handle_call(file, function, &name, &args, line, env);
                }
                index = close + 1;
                continue;
            }
            // Non-call paren groups: recurse into the contents
            // (grouped expressions, casts).
            if token.is_punct("(") && !(index > 0 && tokens[index - 1].kind == TokKind::Ident) {
                if index > 0
                    && (tokens[index - 1].is_punct(".") || tokens[index - 1].is_punct("->"))
                {
                    // Member call handled at its callee; nothing to do here.
                } else if let Some(close) = match_forward(tokens, index, "(", ")") {
                    self.walk_expr(&tokens[index + 1..close], file, function, env);
                    index = close + 1;
                    continue;
                }
            }
            // Index subscripts: recurse into the contents without consuming
            // (the LHS scan needs the brackets in place).
            if token.is_punct("[")
                && let Some(close) = match_forward(tokens, index, "[", "]")
            {
                self.walk_expr(&tokens[index + 1..close], file, function, env);
            }
            // Pre-incr/decr: ++x / --x (postfix is handled by the op scan).
            if is_incr_op(&token.text)
                && !is_postfix_position(tokens, index)
                && let Some(close) = self.walk_prefix_incr(tokens, index, file, function, env)
            {
                index = close;
                continue;
            }
            // Assignment and postfix-incr operators.
            if (is_assign_op(&token.text) || is_incr_op(&token.text))
                && !self.in_parens(tokens, index)
            {
                self.walk_assign_at(tokens, index, file, function, env);
                index += 1;
                continue;
            }
            index += 1;
        }
    }

    pub(crate) fn in_parens(&self, tokens: &[Tok], index: usize) -> bool {
        // True when the token sits inside a paren/bracket group whose
        // opener precedes it: nested calls and index expressions are
        // processed through their own recursion, not the flat op scan.
        let mut depth = 0;
        for token in &tokens[..index] {
            if token.is_punct("(") || token.is_punct("[") {
                depth += 1;
            } else if token.is_punct(")") || token.is_punct("]") {
                depth -= 1;
            }
        }
        depth > 0
    }

    /// Operand classification for prefix `++`/`--`. Returns the index to
    /// continue from, or None to fall through to the op scan.
    pub(crate) fn walk_prefix_incr(
        &mut self,
        tokens: &[Tok],
        index: usize,
        file: &str,
        function: &str,
        env: &mut Env,
    ) -> Option<usize> {
        let mut cursor = index + 1;
        let mut stars = 0;
        while cursor < tokens.len() && tokens[cursor].is_punct("*") {
            stars += 1;
            cursor += 1;
        }
        // Optional single paren group around the operand: `++(*p)`.
        let mut group: Option<&[Tok]> = None;
        if cursor < tokens.len()
            && tokens[cursor].is_punct("(")
            && let Some(close) = match_forward(tokens, cursor, "(", ")")
        {
            // Recurse into the group for nested calls, then classify.
            self.walk_expr(&tokens[cursor + 1..close], file, function, env);
            group = Some(&tokens[cursor + 1..close]);
            cursor = close + 1;
        }
        if let Some(range) = group {
            if stars == 0 {
                // `++(operand)`: classify the peeled operand.
                let mut inner = range;
                loop {
                    if inner.len() >= 2
                        && inner[0].is_punct("(")
                        && let Some(close) = match_forward(inner, 0, "(", ")")
                        && close == inner.len() - 1
                    {
                        inner = &inner[1..inner.len() - 1];
                        continue;
                    }
                    break;
                }
                let line = tokens[index].line;
                if inner.first().is_some_and(|tok| tok.is_punct("*"))
                    && inner
                        .iter()
                        .any(|tok| tok.kind == TokKind::Ident && env.is_tainted(&tok.text))
                {
                    self.check_store(
                        file,
                        function,
                        line,
                        "deref_incr".to_string(),
                        "none".to_string(),
                    );
                    return Some(cursor);
                }
                if inner.len() >= 3
                    && inner[0].kind == TokKind::Ident
                    && (inner[1].is_punct(".") || inner[1].is_punct("->"))
                    && inner[2].kind == TokKind::Ident
                    && env.is_tainted(&inner[0].text)
                {
                    let shape = format!("member_incr:{}.{}", inner[0].text, inner[2].text);
                    self.check_store(file, function, line, shape, "none".to_string());
                    return Some(cursor);
                }
                if inner.len() >= 2
                    && inner[0].kind == TokKind::Ident
                    && inner[1].is_punct("[")
                    && env.is_tainted(&inner[0].text)
                {
                    let shape = format!("index_incr:{}", inner[0].text);
                    self.check_store(file, function, line, shape, "none".to_string());
                    return Some(cursor);
                }
                // `++(p)`: a pointer bump, not a store.
                return Some(cursor);
            }
            return Some(cursor);
        }
        if cursor < tokens.len() && tokens[cursor].kind == TokKind::Ident && stars == 0 {
            // `++p` / `++p->f`: scan the trailer.
            let root = tokens[cursor].text.clone();
            let mut end = cursor + 1;
            let mut member: Option<(String, String)> = None;
            let mut indexed = false;
            if end + 1 < tokens.len()
                && (tokens[end].is_punct(".") || tokens[end].is_punct("->"))
                && tokens[end + 1].kind == TokKind::Ident
            {
                member = Some((root.clone(), tokens[end + 1].text.clone()));
                end += 2;
            } else if end < tokens.len()
                && tokens[end].is_punct("[")
                && let Some(close) = match_forward(tokens, end, "[", "]")
            {
                self.walk_expr(&tokens[end + 1..close], file, function, env);
                indexed = true;
                end = close + 1;
            }
            if env.is_tainted(&root) {
                if let Some((base, field)) = member {
                    let shape = format!("member_incr:{base}.{field}");
                    self.check_store(
                        file,
                        function,
                        tokens[index].line,
                        shape,
                        "none".to_string(),
                    );
                } else if indexed {
                    let shape = format!("index_incr:{root}");
                    self.check_store(
                        file,
                        function,
                        tokens[index].line,
                        shape,
                        "none".to_string(),
                    );
                }
                // Bare `++p` on a tainted pointer bumps the pointer: no store.
            }
            return Some(end);
        }
        if stars > 0 && cursor < tokens.len() {
            // `++*p...`: value increment through a deref.
            let root = base_root(&tokens[cursor..tokens.len().min(cursor + 8)]);
            if let Some(root) = root
                && env.is_tainted(&root)
            {
                self.check_store(
                    file,
                    function,
                    tokens[index].line,
                    "deref_incr".to_string(),
                    "none".to_string(),
                );
            }
            return Some(cursor + 1);
        }
        None
    }

    /// Classify the left-hand side of the operator at `index`.
    pub(crate) fn walk_assign_at(
        &mut self,
        tokens: &[Tok],
        index: usize,
        file: &str,
        function: &str,
        env: &mut Env,
    ) {
        let op = tokens[index].text.clone();
        let compound = op != "=" && !is_incr_op(&op);
        // Postfix `*p++` / `p++` (not followed by `=`): pure pointer bump.
        if is_incr_op(&op) {
            let followed_by_assign = tokens
                .get(index + 1)
                .is_some_and(|next| is_assign_op(&next.text));
            if !followed_by_assign {
                // `(*p)++`, `p->f++`, `p[i]++` below still classify as stores.
                if let Some((shape, _)) = self.lhs_pattern(tokens, index, env, true) {
                    self.check_store(
                        file,
                        function,
                        tokens[index].line,
                        shape,
                        "none".to_string(),
                    );
                }
                return;
            }
        }
        let (shape, root) = match self.lhs_pattern(tokens, index, env, false) {
            Some(found) => found,
            None => {
                // The right side always runs (nested calls and stores),
                // even when the left side binds nothing.
                let rhs = self.rhs_range(tokens, index);
                self.walk_expr(rhs, file, function, env);
                // Plain identifier target: taint flow.
                if let Some(name) = self.plain_target(tokens, index) {
                    let tainted_rhs = self.range_tainted(rhs, env, file);
                    let star = env.star.get(&name).copied();
                    match star {
                        Some(true) => {
                            if tainted_rhs {
                                env.tainted.insert(name);
                            } else {
                                env.tainted.remove(&name);
                            }
                        }
                        Some(false) => {
                            env.tainted.remove(&name);
                        }
                        None => {
                            if tainted_rhs {
                                self.violate(
                                    file,
                                    tokens[index].line,
                                    function,
                                    "global_store_tainted",
                                    format!("tainted value stored to undeclared {name}"),
                                );
                            }
                        }
                    }
                }
                return;
            }
        };
        let _ = root;
        let shape = if compound {
            shape.replacen("_store", "_compound", 1)
        } else {
            shape
        };
        let rhs = self.rhs_range(tokens, index);
        self.walk_expr(rhs, file, function, env);
        let rhs_desc = if is_incr_op(&op) {
            "none".to_string()
        } else {
            self.rhs_descriptor(rhs, env)
        };
        self.check_store(file, function, tokens[index].line, shape, rhs_desc);
    }

    /// Backward LHS pattern match. Returns (shape, root-ident) for stores
    /// through tainted bases. `postfix_incr` selects the `*p++`-tolerant
    /// reading (bare `*p`/`p` bumps are not stores).
    pub(crate) fn lhs_pattern(
        &self,
        tokens: &[Tok],
        index: usize,
        env: &Env,
        postfix_incr: bool,
    ) -> Option<(String, String)> {
        // Collect the operand backward: [unary *] base [trailers].
        let mut cursor = index;
        // Skip a single trailing `++`/`--` for `*p++ = v`.
        if cursor > 0 && is_incr_op(&tokens[cursor - 1].text) && !postfix_incr {
            cursor -= 1;
        }
        if cursor == 0 {
            return None;
        }
        cursor -= 1;
        // Index trailer: find `[`..`]` ending at cursor.
        if tokens[cursor].is_punct("]") {
            let mut depth = 0;
            let mut scan = cursor + 1;
            while scan > 0 {
                scan -= 1;
                if tokens[scan].is_punct("]") {
                    depth += 1;
                } else if tokens[scan].is_punct("[") {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
            }
            if depth != 0 || scan == 0 {
                return None;
            }
            // Base operand before the bracket: walk back over member
            // steps (`owner->cookies[i]` roots at `owner`, not the
            // member), groups and nested subscripts.
            let (root, trail) = self.index_base(tokens, scan - 1);
            if let Some(root) = root
                && env.is_tainted(&root)
            {
                let shape = if trail.is_empty() {
                    root.clone()
                } else {
                    format!("{root}.{trail}")
                };
                return Some(if postfix_incr {
                    (format!("index_incr:{shape}"), root)
                } else {
                    (format!("index_store:{shape}"), root)
                });
            }
            return None;
        }
        // Member trailer: IDENT preceded by `.`/`->`.
        if tokens[cursor].kind == TokKind::Ident
            && cursor >= 2
            && (tokens[cursor - 1].is_punct(".") || tokens[cursor - 1].is_punct("->"))
        {
            let member = tokens[cursor].text.clone();
            // Base: scan back over one operand: IDENT | `)`...`(` | `]`...`[`...
            let base_end = cursor - 2;
            let (root, deref) = self.base_of_member(tokens, base_end);
            if let Some(root) = root
                && env.is_tainted(&root)
            {
                let shape = if deref {
                    format!("deref_member_store:{root}.{member}")
                } else {
                    format!("member_store:{root}.{member}")
                };
                let shape = if postfix_incr {
                    shape.replacen("_store", "_incr", 1)
                } else {
                    shape
                };
                return Some((shape, root));
            }
            return None;
        }
        // Deref: unary `*` before an operand mentioning taint.
        if tokens[cursor].kind == TokKind::Ident {
            // Find a unary `*` before it (skipping balanced groups).
            let mut scan = cursor;
            let mut deref = false;
            while scan > 0 {
                scan -= 1;
                if tokens[scan].is_punct(")") {
                    let mut depth = 0;
                    while scan > 0 {
                        if tokens[scan].is_punct(")") {
                            depth += 1;
                        } else if tokens[scan].is_punct("(") {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        if scan == 0 {
                            break;
                        }
                        scan -= 1;
                    }
                    continue;
                }
                if tokens[scan].is_punct("*") && self.is_unary_star(tokens, scan) {
                    deref = true;
                    break;
                }
                if tokens[scan].kind == TokKind::Ident
                    || tokens[scan].kind == TokKind::Number
                    || tokens[scan].is_punct("]")
                {
                    break;
                }
                if tokens[scan].is_punct(";")
                    || tokens[scan].is_punct("{")
                    || tokens[scan].is_punct("}")
                    || tokens[scan].is_punct(",")
                    || tokens[scan].is_punct("(")
                {
                    break;
                }
            }
            let name = tokens[cursor].text.clone();
            if deref && env.is_tainted(&name) {
                if postfix_incr {
                    // `*p++`: pointer bump, not a store (plain `*p` shape).
                    // Only parenthesized `(*p)++` increments the value.
                    return None;
                }
                return Some(("deref_store".to_string(), name));
            }
            // Parenthesized deref `(*p)` as the whole operand.
            if postfix_incr && cursor >= 4 {
                // Tokens `( * p )` immediately before the op.
                if tokens[cursor].is_punct(")")
                    && tokens[cursor - 3].is_punct("(")
                    && tokens[cursor - 2].is_punct("*")
                    && tokens[cursor - 1].kind == TokKind::Ident
                    && env.is_tainted(&tokens[cursor - 1].text)
                {
                    return Some(("deref_incr".to_string(), tokens[cursor - 1].text.clone()));
                }
            }
            return None;
        }
        // Operand wrapped in parens: `(*p) = v`, `((*p)) = v`.
        if tokens[cursor].is_punct(")") {
            let mut scan = cursor;
            let mut depth = 0;
            while scan > 0 {
                if tokens[scan].is_punct(")") {
                    depth += 1;
                } else if tokens[scan].is_punct("(") {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                scan -= 1;
            }
            let mut inner = &tokens[scan + 1..cursor];
            // Peel redundant paren layers: `((p))`, `((*p))`.
            loop {
                if inner.len() >= 2
                    && inner[0].is_punct("(")
                    && let Some(close) = match_forward(inner, 0, "(", ")")
                    && close == inner.len() - 1
                {
                    inner = &inner[1..inner.len() - 1];
                    continue;
                }
                break;
            }
            let root = inner
                .iter()
                .find(|tok| tok.kind == TokKind::Ident && env.is_tainted(&tok.text))
                .map(|tok| tok.text.clone());
            // Deref inside the group (`(*p)`), immediately outside it
            // (`*((p))`), or outside through cast groups
            // (`*(u64 *)(value + OFF)`): the value is stored through
            // taint either way.
            let inner_deref = inner.first().is_some_and(|tok| tok.is_punct("*"));
            let mut back = scan;
            let mut outer_deref = false;
            loop {
                if back == 0 {
                    break;
                }
                if tokens[back - 1].is_punct("*") && self.is_unary_star(tokens, back - 1) {
                    outer_deref = true;
                    break;
                }
                if tokens[back - 1].is_punct(")") {
                    let mut depth = 0;
                    let mut paren = back;
                    while paren > 0 {
                        paren -= 1;
                        if tokens[paren].is_punct(")") {
                            depth += 1;
                        } else if tokens[paren].is_punct("(") {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                    }
                    back = paren;
                    continue;
                }
                break;
            }
            if let Some(root) = root {
                // Postfix binds inside-out: `(*p)++` increments the value
                // but `*((p))++` bumps the pointer, so only an inner
                // deref counts for `++`/`--`.
                if postfix_incr {
                    if inner_deref {
                        return Some(("deref_incr".to_string(), root));
                    }
                } else if inner_deref || outer_deref {
                    return Some(("deref_store".to_string(), root));
                }
            }
            return None;
        }
        None
    }

    pub(crate) fn is_unary_star(&self, tokens: &[Tok], star: usize) -> bool {
        if star == 0 {
            return true;
        }
        let prev = &tokens[star - 1];
        if prev.kind == TokKind::Ident
            || prev.kind == TokKind::Number
            || prev.is_punct(")")
            || prev.is_punct("]")
        {
            return false;
        }
        true
    }

    /// Base operand ending at `end` for an index trailer: walks back
    /// over member steps, paren groups and nested subscripts. Returns
    /// (root-ident, member-trail for shapes).
    pub(crate) fn index_base(&self, tokens: &[Tok], end: usize) -> (Option<String>, String) {
        let mut trail = Vec::new();
        let mut cursor = end;
        loop {
            if tokens.get(cursor).is_none() {
                return (None, String::new());
            }
            if tokens[cursor].kind == TokKind::Ident {
                if cursor >= 2
                    && (tokens[cursor - 1].is_punct(".") || tokens[cursor - 1].is_punct("->"))
                {
                    trail.push(tokens[cursor].text.clone());
                    cursor -= 2;
                    continue;
                }
                trail.reverse();
                return (Some(tokens[cursor].text.clone()), trail.join("."));
            }
            if tokens[cursor].is_punct(")") {
                let mut scan = cursor;
                let mut depth = 0;
                while scan > 0 {
                    if tokens[scan].is_punct(")") {
                        depth += 1;
                    } else if tokens[scan].is_punct("(") {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    scan -= 1;
                }
                let inner = &tokens[scan + 1..cursor];
                if let Some(root) = base_root(inner) {
                    trail.reverse();
                    return (Some(root), trail.join("."));
                }
                return (None, String::new());
            }
            if tokens[cursor].is_punct("]") {
                let mut scan = cursor;
                let mut depth = 0;
                while scan > 0 {
                    if tokens[scan].is_punct("]") {
                        depth += 1;
                    } else if tokens[scan].is_punct("[") {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    scan -= 1;
                }
                if scan == 0 {
                    return (None, String::new());
                }
                cursor = scan - 1;
                continue;
            }
            return (None, String::new());
        }
    }

    /// Base of a member access ending at `end`: (root-ident, through-deref).
    pub(crate) fn base_of_member(&self, tokens: &[Tok], end: usize) -> (Option<String>, bool) {
        if tokens.get(end).is_none() {
            return (None, false);
        }
        if tokens[end].kind == TokKind::Ident {
            return (Some(tokens[end].text.clone()), false);
        }
        // Subscript base: `rows[i]->field` roots before the bracket.
        if tokens[end].is_punct("]") {
            let mut scan = end;
            let mut depth = 0;
            while scan > 0 {
                if tokens[scan].is_punct("]") {
                    depth += 1;
                } else if tokens[scan].is_punct("[") {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                scan -= 1;
            }
            if scan == 0 {
                return (None, false);
            }
            let (root, _) = self.index_base(tokens, scan - 1);
            return (root, false);
        }
        if tokens[end].is_punct(")") {
            let mut scan = end;
            let mut depth = 0;
            while scan > 0 {
                if tokens[scan].is_punct(")") {
                    depth += 1;
                } else if tokens[scan].is_punct("(") {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                scan -= 1;
            }
            let inner = &tokens[scan + 1..end];
            let deref = inner.first().is_some_and(|tok| tok.is_punct("*"));
            let root = inner
                .iter()
                .find(|tok| tok.kind == TokKind::Ident)
                .map(|tok| tok.text.clone());
            return (root, deref);
        }
        (None, false)
    }

    /// Plain identifier assignment target, if the LHS is exactly a
    /// bare `name = ...`. Anything else (`*p`, `&x`, `a.b`, `f(x)`,
    /// groups) is not a binding of the identifier: treating `*out = v`
    /// as a write OF `out` would taint the pointer from its stored
    /// value.
    pub(crate) fn plain_target(&self, tokens: &[Tok], index: usize) -> Option<String> {
        if index == 0 || tokens[index - 1].kind != TokKind::Ident {
            return None;
        }
        if index >= 2 {
            let prev = &tokens[index - 2];
            if prev.is_punct(".")
                || prev.is_punct("->")
                || prev.is_punct("*")
                || prev.is_punct("&")
                || prev.is_punct("(")
                || prev.is_punct("[")
                || is_incr_op(&prev.text)
            {
                return None;
            }
        }
        Some(tokens[index - 1].text.clone())
    }

    /// Right-hand side range: to the next top-level boundary.
    pub(crate) fn rhs_range<'x>(&self, tokens: &'x [Tok], index: usize) -> &'x [Tok] {
        let mut depth_paren = 0;
        let mut depth_brack = 0;
        let mut depth_brace = 0;
        let mut end = tokens.len();
        for (offset, token) in tokens[index + 1..].iter().enumerate() {
            match token.text.as_str() {
                "(" => depth_paren += 1,
                ")" => {
                    if depth_paren == 0 {
                        end = index + 1 + offset;
                        break;
                    }
                    depth_paren -= 1;
                }
                "[" => depth_brack += 1,
                "]" => {
                    if depth_brack == 0 {
                        end = index + 1 + offset;
                        break;
                    }
                    depth_brack -= 1;
                }
                "{" => depth_brace += 1,
                "}" => {
                    if depth_brace == 0 {
                        end = index + 1 + offset;
                        break;
                    }
                    depth_brace -= 1;
                }
                ";" | "," if depth_paren == 0 && depth_brack == 0 && depth_brace == 0 => {
                    end = index + 1 + offset;
                    break;
                }
                _ => {}
            }
        }
        &tokens[index + 1..end]
    }

    pub(crate) fn is_source(&self, callee: &str) -> bool {
        if SOURCE_LITERALS.contains(&callee) {
            return true;
        }
        self.helpers
            .get(callee)
            .is_some_and(|number| SOURCE_HELPERS.contains(number))
    }

    pub(crate) fn is_keyed_op(&self, callee: &str) -> bool {
        if KEYED_LITERALS.contains(&callee) {
            return true;
        }
        self.helpers
            .get(callee)
            .is_some_and(|number| KEYED_HELPERS.contains(number))
    }

    /// True when a callee yields a tainted map pointer: a raw source
    /// or a body that returns one (same file first, then non-static
    /// cross-file, mirroring edge resolution).
    pub(crate) fn summary_tainted(&self, file: &str, callee: &str) -> bool {
        if self.is_source(callee) {
            return true;
        }
        if self
            .summaries
            .get(&(file.to_string(), callee.to_string()))
            .copied()
            .unwrap_or(false)
        {
            return true;
        }
        for entry in &self.files {
            if entry.file == file {
                continue;
            }
            if let Some(index) = entry.index.get(callee)
                && !entry.fns[*index].is_static
                && self
                    .summaries
                    .get(&(entry.file.clone(), callee.to_string()))
                    .copied()
                    .unwrap_or(false)
            {
                return true;
            }
        }
        false
    }

    pub(crate) fn range_tainted(&self, tokens: &[Tok], env: &Env, file: &str) -> bool {
        if mentioned_idents(tokens)
            .iter()
            .any(|name| env.is_tainted(name))
        {
            return true;
        }
        // Nested source call: raw or summarized, at any depth (over-taint
        // in arithmetic over lookup results is fail-closed).
        let mut index = 0;
        while index < tokens.len() {
            if tokens[index].kind == TokKind::Ident
                && tokens.get(index + 1).is_some_and(|next| next.is_punct("("))
                && !self.is_member_position(tokens, index)
                && self.summary_tainted(file, &tokens[index].text)
            {
                return true;
            }
            index += 1;
        }
        false
    }

    pub(crate) fn is_member_position(&self, tokens: &[Tok], index: usize) -> bool {
        index > 0 && (tokens[index - 1].is_punct(".") || tokens[index - 1].is_punct("->"))
    }
}
