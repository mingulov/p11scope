//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! C scanner flow walkers: declarations, statements, functions.

use std::collections::{BTreeSet, HashSet};

use super::c_tables::{Ctx, Env, TYPE_KEYWORDS, is_qualifier};
use super::c_tokens::{Tok, TokKind, match_forward, split_top_commas};

impl<'a> Ctx<'a> {
    /// Process one declaration statement. Returns true when the range
    /// parsed as a declaration (initializers processed, names registered).
    pub(crate) fn try_declaration(
        &mut self,
        tokens: &[Tok],
        file: &str,
        function: &str,
        env: &mut Env,
        typedefs: &HashSet<String>,
    ) -> bool {
        let mut cursor = 0;
        let mut seen_type = false;
        // Qualifiers and storage classes.
        while cursor < tokens.len()
            && tokens[cursor].kind == TokKind::Ident
            && is_qualifier(&tokens[cursor].text)
        {
            cursor += 1;
        }
        // struct/union/enum tag + optional body.
        if cursor < tokens.len()
            && matches!(tokens[cursor].text.as_str(), "struct" | "union" | "enum")
        {
            seen_type = true;
            cursor += 1;
            if cursor < tokens.len() && tokens[cursor].kind == TokKind::Ident {
                cursor += 1;
            }
            if cursor < tokens.len() && tokens[cursor].is_punct("{") {
                if let Some(close) = match_forward(tokens, cursor, "{", "}") {
                    cursor = close + 1;
                } else {
                    return false;
                }
            }
        }
        // Type names (keywords or typedefs).
        while cursor < tokens.len() && tokens[cursor].kind == TokKind::Ident {
            let name = &tokens[cursor].text;
            if TYPE_KEYWORDS.contains(&name.as_str()) || typedefs.contains(name) {
                seen_type = true;
                cursor += 1;
            } else {
                break;
            }
        }
        // More qualifiers may follow the type.
        while cursor < tokens.len()
            && tokens[cursor].kind == TokKind::Ident
            && is_qualifier(&tokens[cursor].text)
        {
            cursor += 1;
        }
        if !seen_type || cursor >= tokens.len() {
            return false;
        }
        // Bare type declaration (`struct foo;`, `unsigned;`): no declarators.
        if cursor == tokens.len() {
            return true;
        }
        // Declarator list.
        for (start, finish) in split_top_commas(&tokens[cursor..]) {
            let range = &tokens[cursor + start..cursor + finish];
            if !self.walk_declarator(range, file, function, env) {
                return false;
            }
        }
        true
    }

    /// One declarator: `[*] name [dims...] [= init]`, `(*name)(...)`, etc.
    /// Returns false when the shape is not a declarator at all.
    pub(crate) fn walk_declarator(
        &mut self,
        tokens: &[Tok],
        file: &str,
        function: &str,
        env: &mut Env,
    ) -> bool {
        if tokens.is_empty() {
            return false;
        }
        // Initializer split: top-level `=`.
        let mut depth = 0;
        let mut assign_at = None;
        for (index, token) in tokens.iter().enumerate() {
            match token.text.as_str() {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth -= 1,
                "=" if depth == 0 => {
                    assign_at = Some(index);
                    break;
                }
                _ => {}
            }
        }
        let (head, init) = match assign_at {
            Some(at) => (&tokens[..at], Some(&tokens[at + 1..])),
            None => (tokens, None),
        };
        // Function-pointer declarator `(*name)(...)`.
        if head.len() >= 5
            && head[0].is_punct("(")
            && head[1].is_punct("*")
            && head[2].kind == TokKind::Ident
            && head[3].is_punct(")")
        {
            let name = head[2].text.clone();
            env.star.insert(name.clone(), true);
            env.tainted.remove(&name);
            if let Some(init) = init {
                self.walk_expr(init, file, function, env);
                if init
                    .iter()
                    .any(|tok| tok.kind == TokKind::Ident && env.is_tainted(&tok.text))
                {
                    env.tainted.insert(name);
                }
            }
            return true;
        }
        // Count leading stars.
        let mut cursor = 0;
        let mut stars = 0;
        while cursor < head.len() && head[cursor].is_punct("*") {
            stars += 1;
            cursor += 1;
        }
        // Skip qualifiers between stars and the name.
        while cursor < head.len()
            && head[cursor].kind == TokKind::Ident
            && is_qualifier(&head[cursor].text)
        {
            cursor += 1;
        }
        if cursor >= head.len() || head[cursor].kind != TokKind::Ident {
            return false;
        }
        let name = head[cursor].text.clone();
        cursor += 1;
        // Array dimensions imply pointer decay.
        let mut array = false;
        while cursor < head.len() && head[cursor].is_punct("[") {
            array = true;
            if let Some(close) = match_forward(head, cursor, "[", "]") {
                self.walk_expr(&head[cursor + 1..close], file, function, env);
                cursor = close + 1;
            } else {
                return false;
            }
        }
        // A parameter list after the name means a function declaration,
        // not a variable: `int f(void);` inside a body.
        if cursor < head.len() && head[cursor].is_punct("(") {
            return true;
        }
        if cursor != head.len() {
            return false;
        }
        let has_star = stars > 0 || array;
        env.star.insert(name.clone(), has_star);
        env.tainted.remove(&name);
        if let Some(init) = init {
            self.walk_expr(init, file, function, env);
            if has_star && self.range_tainted(init, env, file) {
                env.tainted.insert(name);
            }
        }
        true
    }

    /// Names declared by a statement range (for scope save/restore).
    pub(crate) fn decl_names_in(&self, tokens: &[Tok], typedefs: &HashSet<String>) -> Vec<String> {
        // Mirror try_declaration's prefix match, then collect idents.
        let mut cursor = 0;
        let mut seen_type = false;
        while cursor < tokens.len()
            && tokens[cursor].kind == TokKind::Ident
            && is_qualifier(&tokens[cursor].text)
        {
            cursor += 1;
        }
        if cursor < tokens.len()
            && matches!(tokens[cursor].text.as_str(), "struct" | "union" | "enum")
        {
            seen_type = true;
            cursor += 1;
            if cursor < tokens.len() && tokens[cursor].kind == TokKind::Ident {
                cursor += 1;
            }
            if cursor < tokens.len() && tokens[cursor].is_punct("{") {
                if let Some(close) = match_forward(tokens, cursor, "{", "}") {
                    cursor = close + 1;
                } else {
                    return Vec::new();
                }
            }
        }
        while cursor < tokens.len() && tokens[cursor].kind == TokKind::Ident {
            let name = &tokens[cursor].text;
            if TYPE_KEYWORDS.contains(&name.as_str()) || typedefs.contains(name) {
                seen_type = true;
                cursor += 1;
            } else {
                break;
            }
        }
        while cursor < tokens.len()
            && tokens[cursor].kind == TokKind::Ident
            && is_qualifier(&tokens[cursor].text)
        {
            cursor += 1;
        }
        if !seen_type || cursor >= tokens.len() {
            return Vec::new();
        }
        let mut names = Vec::new();
        for (start, finish) in split_top_commas(&tokens[cursor..]) {
            let range = &tokens[cursor + start..cursor + finish];
            // First ident that is not inside an initializer.
            let mut depth = 0;
            for (index, token) in range.iter().enumerate() {
                match token.text.as_str() {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth -= 1,
                    "=" if depth == 0 => break,
                    _ => {}
                }
                if depth == 0 && token.kind == TokKind::Ident {
                    names.push(token.text.clone());
                    break;
                }
                let _ = index;
            }
        }
        names
    }

    /// Walk a statement list (function body or nested block).
    pub(crate) fn walk_stmt_list(
        &mut self,
        tokens: &[Tok],
        file: &str,
        function: &str,
        env: &mut Env,
        typedefs: &HashSet<String>,
    ) {
        let mut index = 0;
        while index < tokens.len() {
            let token = &tokens[index];
            // Nested block.
            if token.is_punct("{")
                && let Some(close) = match_forward(tokens, index, "{", "}")
            {
                let saved = self.snapshot(&tokens[index + 1..close], env, typedefs);
                self.walk_stmt_list(&tokens[index + 1..close], file, function, env, typedefs);
                self.restore(env, saved);
                index = close + 1;
                continue;
            }
            // Keywords.
            if token.kind == TokKind::Ident {
                match token.text.as_str() {
                    "if" | "while" | "switch" => {
                        if tokens.get(index + 1).is_some_and(|next| next.is_punct("("))
                            && let Some(close) = match_forward(tokens, index + 1, "(", ")")
                        {
                            self.walk_expr(&tokens[index + 2..close], file, function, env);
                            index = close + 1;
                            continue;
                        }
                    }
                    "for" => {
                        if tokens.get(index + 1).is_some_and(|next| next.is_punct("("))
                            && let Some(close) = match_forward(tokens, index + 1, "(", ")")
                        {
                            let header = &tokens[index + 2..close];
                            let mut parts: Vec<&[Tok]> = Vec::new();
                            let mut depth = 0;
                            let mut start = 0;
                            for (offset, tok) in header.iter().enumerate() {
                                match tok.text.as_str() {
                                    "(" | "[" | "{" => depth += 1,
                                    ")" | "]" | "}" => depth -= 1,
                                    ";" if depth == 0 => {
                                        parts.push(&header[start..offset]);
                                        start = offset + 1;
                                    }
                                    _ => {}
                                }
                            }
                            parts.push(&header[start..]);
                            if parts.len() == 3 {
                                if !parts[0].is_empty()
                                    && !self.walk_for_init(parts[0], file, function, env, typedefs)
                                {
                                    self.walk_expr(parts[0], file, function, env);
                                }
                                self.walk_expr(parts[1], file, function, env);
                                self.walk_expr(parts[2], file, function, env);
                            }
                            index = close + 1;
                            continue;
                        }
                    }
                    "else" | "do" => {
                        index += 1;
                        continue;
                    }
                    "case" | "default" => {
                        // Skip to the colon.
                        let mut depth = 0;
                        while index < tokens.len() {
                            if tokens[index].is_punct("(") {
                                depth += 1;
                            } else if tokens[index].is_punct(")") {
                                depth -= 1;
                            } else if tokens[index].is_punct(":") && depth == 0 {
                                index += 1;
                                break;
                            }
                            index += 1;
                        }
                        continue;
                    }
                    "goto" => {
                        while index < tokens.len() && !tokens[index].is_punct(";") {
                            index += 1;
                        }
                        index += 1;
                        continue;
                    }
                    "return" => {
                        let mut end = index + 1;
                        let mut depth = 0;
                        while end < tokens.len() {
                            match tokens[end].text.as_str() {
                                "(" | "[" | "{" => depth += 1,
                                ")" | "]" | "}" => depth -= 1,
                                ";" if depth == 0 => break,
                                _ => {}
                            }
                            end += 1;
                        }
                        let value = &tokens[index + 1..end.min(tokens.len())];
                        // Summarize tainted returns for pointer-returning
                        // functions only: an int-returning function that
                        // mentions taint must not taint its callers.
                        let returns_pointer =
                            self.find_fn(file, function).is_some_and(|(target, index)| {
                                self.files
                                    .iter()
                                    .find(|entry| entry.file == target)
                                    .is_some_and(|entry| entry.fns[index].returns_pointer)
                            });
                        if returns_pointer && self.range_tainted(value, env, file) {
                            self.summaries
                                .insert((file.to_string(), function.to_string()), true);
                        }
                        self.walk_expr(value, file, function, env);
                        index = end + 1;
                        continue;
                    }
                    "typedef" => {
                        while index < tokens.len() && !tokens[index].is_punct(";") {
                            index += 1;
                        }
                        index += 1;
                        continue;
                    }
                    "_Static_assert" => {
                        if tokens.get(index + 1).is_some_and(|next| next.is_punct("("))
                            && let Some(close) = match_forward(tokens, index + 1, "(", ")")
                        {
                            index = close + 1;
                            if index < tokens.len() && tokens[index].is_punct(";") {
                                index += 1;
                            }
                            continue;
                        }
                    }
                    _ => {}
                }
                // Label `name:` (not a ternary: labels sit at statement start).
                if tokens.get(index + 1).is_some_and(|next| next.is_punct(":"))
                    && !matches!(token.text.as_str(), "case" | "default")
                {
                    // Only a label when it starts a statement.
                    let at_start = index == 0
                        || tokens[index - 1].is_punct(";")
                        || tokens[index - 1].is_punct("{")
                        || tokens[index - 1].is_punct("}");
                    if at_start {
                        index += 2;
                        continue;
                    }
                }
            }
            // Struct/union/enum definition inside a body: skip the brace.
            if token.kind == TokKind::Ident
                && matches!(token.text.as_str(), "struct" | "union" | "enum")
            {
                let mut scan = index + 1;
                if scan < tokens.len() && tokens[scan].kind == TokKind::Ident {
                    scan += 1;
                }
                if scan < tokens.len()
                    && tokens[scan].is_punct("{")
                    && let Some(close) = match_forward(tokens, scan, "{", "}")
                {
                    index = close + 1;
                    continue;
                }
            }
            // Ordinary statement: to the next top-level `;`.
            let mut end = index;
            let mut depth = 0;
            while end < tokens.len() {
                match tokens[end].text.as_str() {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => {
                        if depth == 0 {
                            break;
                        }
                        depth -= 1;
                    }
                    ";" if depth == 0 => break,
                    _ => {}
                }
                end += 1;
            }
            let stmt = &tokens[index..end.min(tokens.len())];
            if !stmt.is_empty() && !self.try_declaration(stmt, file, function, env, typedefs) {
                self.walk_expr(stmt, file, function, env);
            }
            index = end + 1;
        }
    }

    /// `for` initializer: declaration or expression. Returns true when it
    /// parsed as a declaration.
    pub(crate) fn walk_for_init(
        &mut self,
        tokens: &[Tok],
        file: &str,
        function: &str,
        env: &mut Env,
        typedefs: &HashSet<String>,
    ) -> bool {
        self.try_declaration(tokens, file, function, env, typedefs)
    }

    pub(crate) fn snapshot(
        &self,
        tokens: &[Tok],
        env: &Env,
        typedefs: &HashSet<String>,
    ) -> Vec<(String, Option<bool>, Option<bool>)> {
        // Declared names in this range (one level: nested blocks re-save).
        let mut names = BTreeSet::new();
        let mut index = 0;
        while index < tokens.len() {
            if tokens[index].is_punct("{")
                && let Some(close) = match_forward(tokens, index, "{", "}")
            {
                index = close + 1;
                continue;
            }
            let mut end = index;
            let mut depth = 0;
            while end < tokens.len() {
                match tokens[end].text.as_str() {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => {
                        if depth == 0 {
                            break;
                        }
                        depth -= 1;
                    }
                    ";" if depth == 0 => break,
                    _ => {}
                }
                end += 1;
            }
            for name in self.decl_names_in(&tokens[index..end.min(tokens.len())], typedefs) {
                names.insert(name);
            }
            // `for` init declarations.
            if !tokens[index..end.min(tokens.len())].is_empty() && tokens[index].is_ident("for") {
                let stmt = &tokens[index..end.min(tokens.len())];
                if stmt.len() > 1
                    && stmt[1].is_punct("(")
                    && let Some(close) = match_forward(stmt, 1, "(", ")")
                {
                    let header = &stmt[2..close];
                    let mut depth = 0;
                    let mut part_end = header.len();
                    for (offset, tok) in header.iter().enumerate() {
                        match tok.text.as_str() {
                            "(" | "[" | "{" => depth += 1,
                            ")" | "]" | "}" => depth -= 1,
                            ";" if depth == 0 => {
                                part_end = offset;
                                break;
                            }
                            _ => {}
                        }
                    }
                    for name in self.decl_names_in(&header[..part_end], typedefs) {
                        names.insert(name);
                    }
                }
            }
            index = end + 1;
        }
        names
            .into_iter()
            .map(|name| {
                (
                    name.clone(),
                    env.tainted.contains(&name).then_some(true),
                    env.star.get(&name).copied(),
                )
            })
            .collect()
    }

    pub(crate) fn restore(&self, env: &mut Env, saved: Vec<(String, Option<bool>, Option<bool>)>) {
        for (name, was_tainted, was_star) in saved {
            match was_tainted {
                Some(true) => {
                    env.tainted.insert(name.clone());
                }
                _ => {
                    env.tainted.remove(&name);
                }
            }
            match was_star {
                Some(star) => {
                    env.star.insert(name, star);
                }
                None => {
                    env.star.remove(&name);
                }
            }
        }
    }

    /// Seed an environment for a function entry: params start with
    /// pointer-ness unknown (set by edges), `void` params skipped.
    pub(crate) fn seed_env(&self, params: &[Option<String>]) -> Env {
        let mut env = Env::default();
        for param in params.iter().flatten() {
            env.star.insert(param.clone(), true);
        }
        env
    }

    pub(crate) fn walk_function(
        &mut self,
        body: &[Tok],
        file: &str,
        function: &str,
        env: &mut Env,
        typedefs: &HashSet<String>,
    ) {
        // Fixpoint rounds: the environment persists across rounds so
        // loop back-edges are covered (over-taint is fail-closed). Only
        // the last round records: earlier rounds would report the same
        // store with half-grown taint as a second, disagreeing shape.
        let record = self.record;
        self.record = false;
        self.walk_stmt_list(body, file, function, env, typedefs);
        self.walk_stmt_list(body, file, function, env, typedefs);
        self.record = record;
        self.walk_stmt_list(body, file, function, env, typedefs);
    }
}
