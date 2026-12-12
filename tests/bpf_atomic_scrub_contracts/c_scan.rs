// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Structural C scanner: a small tokenizer plus taint tracking over map
//! lookup results. Taint starts at `bpf_map_lookup_elem`,
//! `bpf_task_storage_get` and file-local lookup wrappers (via return
//! summaries), flows through aliases, address-of, casts, helper edges and
//! store-shaped macros; every store, compound assign, increment or tainted
//! hand-off to a non-sink callee is either consumed by the allowlist or
//! reported. Token-based throughout: line splits, parens and decoys cannot
//! change a classification.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::allow::Allowlist;
use super::c_tokens::{
    CFunction, Tok, TokKind, extract_helpers, match_forward, mentioned_idents, split_functions,
    split_preproc, split_top_commas, tokenize_lines,
};
use super::{
    NATIVE_ROLES, NativeInputs, Site, Violation, assert_no_violations, assert_sites_and_allowlist,
    read_source, repo_root,
};

/// BPF helper numbers that yield map-value pointers: 1 is
/// `bpf_map_lookup_elem`, 156 is `bpf_task_storage_get`. Bound to names
/// mechanically (helper-pointer initializers); everything else flows
/// from these through visible bodies.
const SOURCE_HELPERS: &[u64] = &[1, 156];
/// BPF helper numbers for keyed map operations (no dereference write):
/// 2 is update, 3 is delete, 157 is storage delete.
const KEYED_HELPERS: &[u64] = &[2, 3, 157];
/// Direct-call spellings, in case a unit calls the helper without going
/// through a bound pointer.
const SOURCE_LITERALS: &[&str] = &["bpf_map_lookup_elem", "bpf_task_storage_get"];
const KEYED_LITERALS: &[&str] = &[
    "bpf_map_delete_elem",
    "bpf_map_update_elem",
    "bpf_map_get_next_key",
];
/// Exact `__sync_*` set used on map values. Anything else with the prefix
/// fails: a new builtin needs an explicit atomicity review.
const SYNC_SINKS: &[&str] = &[
    "__sync_fetch_and_add",
    "__sync_fetch_and_or",
    "__sync_fetch_and_sub",
    "__sync_lock_test_and_set",
    "__sync_val_compare_and_swap",
];

/// Unevaluated-operand constructs: never a hand-off.
const SKIP_CALLS: &[&str] = &["sizeof", "_Alignof", "alignof", "typeof", "__typeof__"];
/// Builtins that write through their first pointer argument.
const WRITE_BUILTINS: &[&str] = &["__builtin_memcpy", "__builtin_memset", "__builtin_memmove"];
/// Store-shaped macros: (name, 0-based index of the destination
/// argument, 0-based index of the stored-value argument). The probe-read
/// family writes its first argument and only reads the second: only a
/// tainted DESTINATION is a store.
const STORE_MACROS: &[(&str, usize, usize)] = &[
    ("IMG_STORE", 0, 1),
    ("INST_PUT", 0, 1),
    ("EXEC_READ", 0, 1),
    ("INST_READ", 0, 1),
    ("MS_READ", 0, 1),
    ("P11_READ", 0, 1),
    ("PW_READ", 0, 1),
];
/// Macros that expand to the shared atomic path.
const SINK_MACROS: &[&str] = &["IMAGE_SAT_CAS", "GATE_SAT_CAS"];
/// Read-only macros over map cells.
const READ_MACROS: &[&str] = &["IMG_READ", "INST_MARKER_EXEC_ID"];
/// Type introducers for declaration recognition (plus `struct`/`union`/
/// `enum` tags and per-file typedef names harvested mechanically).
const TYPE_KEYWORDS: &[&str] = &[
    "static",
    "extern",
    "const",
    "volatile",
    "register",
    "auto",
    "inline",
    "__inline",
    "__inline__",
    "__always_inline",
    "unsigned",
    "signed",
    "long",
    "short",
    "int",
    "char",
    "void",
    "_Bool",
    "float",
    "double",
    "u8",
    "u16",
    "u32",
    "u64",
    "s8",
    "s16",
    "s32",
    "s64",
    "__u8",
    "__u16",
    "__u32",
    "__u64",
    "__s8",
    "__s16",
    "__s32",
    "__s64",
    "size_t",
    "ssize_t",
    "u64_",
];

pub struct CScan {
    pub sites: BTreeSet<Site>,
    pub violations: Vec<Violation>,
    pub return_ptrs: BTreeSet<(String, String)>,
    /// (file, function) pairs whose body returns tainted map pointers.
    pub tainted_returners: BTreeSet<(String, String)>,
    /// Defined static functions (file-local: invisible cross-file).
    pub static_fns: BTreeSet<(String, String)>,
}

struct FileFns<'a> {
    file: String,
    fns: Vec<CFunction<'a>>,
    index: HashMap<String, usize>,
    typedefs: HashSet<String>,
}

struct Ctx<'a> {
    allow: &'a mut Allowlist,
    files: Vec<FileFns<'a>>,
    typedefs: HashMap<String, HashSet<String>>,
    helpers: HashMap<String, u64>,
    macro_names: HashSet<String>,
    summaries: HashMap<(String, String), bool>,
    analyzing: HashSet<(String, String)>,
    record: bool,
    sites: BTreeSet<Site>,
    violations: Vec<Violation>,
}

#[derive(Clone, Default)]
struct Env {
    tainted: HashSet<String>,
    star: HashMap<String, bool>,
}

impl Env {
    fn is_tainted(&self, name: &str) -> bool {
        self.tainted.contains(name)
    }
}

fn is_assign_op(text: &str) -> bool {
    matches!(
        text,
        "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>="
    )
}

fn is_incr_op(text: &str) -> bool {
    text == "++" || text == "--"
}

/// First top-level binary operator word, if any.
fn top_binop(tokens: &[Tok]) -> Option<&str> {
    let mut depth = 0;
    for tok in tokens {
        match tok.text.as_str() {
            "(" | "[" => depth += 1,
            ")" | "]" => depth -= 1,
            op if depth == 0 && is_binop_word(op) => return Some(op),
            _ => {}
        }
    }
    None
}

fn is_binop_word(text: &str) -> bool {
    matches!(
        text,
        "+" | "-"
            | "*"
            | "/"
            | "%"
            | "&"
            | "|"
            | "^"
            | "<<"
            | ">>"
            | "=="
            | "!="
            | "<"
            | "<="
            | ">"
            | ">="
            | "&&"
            | "||"
    )
}

/// Root identifier of a base expression (`p`, `(*p)`, `&p->f`...), if it is
/// a bare tainted ident after stripping.
fn base_root(tokens: &[Tok]) -> Option<String> {
    let mut ids: Vec<&str> = Vec::new();
    let mut skip_member = false;
    for token in tokens {
        if token.kind != TokKind::Ident {
            skip_member = token.is_punct(".") || token.is_punct("->");
            continue;
        }
        if skip_member {
            skip_member = false;
            continue;
        }
        ids.push(token.text.as_str());
    }
    ids.first().map(|id| id.to_string())
}

impl<'a> Ctx<'a> {
    fn violate(&mut self, file: &str, line: usize, function: &str, shape: &str, detail: String) {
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

    fn site(&mut self, file: &str, function: &str, via: String) {
        if !self.record {
            return;
        }
        self.sites.insert(Site {
            file: file.to_string(),
            function: function.to_string(),
            via,
        });
    }

    fn find_fn(&self, file: &str, name: &str) -> Option<(String, usize)> {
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
    fn arg_ptr_tainted(&self, tokens: &[Tok], env: &Env, file: &str) -> bool {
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
    fn rhs_descriptor(&self, tokens: &[Tok], _env: &Env) -> String {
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

    fn check_store(&mut self, file: &str, function: &str, line: usize, shape: String, rhs: String) {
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

    fn handle_call(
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

    fn is_macro(&self, name: &str) -> bool {
        self.macro_names.contains(name)
    }

    /// Process one expression range: calls, assigns, nested groups.
    fn walk_expr(&mut self, tokens: &[Tok], file: &str, function: &str, env: &mut Env) {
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

    fn in_parens(&self, tokens: &[Tok], index: usize) -> bool {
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
    fn walk_prefix_incr(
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
    fn walk_assign_at(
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
    fn lhs_pattern(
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

    fn is_unary_star(&self, tokens: &[Tok], star: usize) -> bool {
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
    fn index_base(&self, tokens: &[Tok], end: usize) -> (Option<String>, String) {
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
    fn base_of_member(&self, tokens: &[Tok], end: usize) -> (Option<String>, bool) {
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
    fn plain_target(&self, tokens: &[Tok], index: usize) -> Option<String> {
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
    fn rhs_range<'x>(&self, tokens: &'x [Tok], index: usize) -> &'x [Tok] {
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

    fn is_source(&self, callee: &str) -> bool {
        if SOURCE_LITERALS.contains(&callee) {
            return true;
        }
        self.helpers
            .get(callee)
            .is_some_and(|number| SOURCE_HELPERS.contains(number))
    }

    fn is_keyed_op(&self, callee: &str) -> bool {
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
    fn summary_tainted(&self, file: &str, callee: &str) -> bool {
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

    fn range_tainted(&self, tokens: &[Tok], env: &Env, file: &str) -> bool {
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

    fn is_member_position(&self, tokens: &[Tok], index: usize) -> bool {
        index > 0 && (tokens[index - 1].is_punct(".") || tokens[index - 1].is_punct("->"))
    }

    /// Process one declaration statement. Returns true when the range
    /// parsed as a declaration (initializers processed, names registered).
    fn try_declaration(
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
    fn walk_declarator(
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
    fn decl_names_in(&self, tokens: &[Tok], typedefs: &HashSet<String>) -> Vec<String> {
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
    fn walk_stmt_list(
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
    fn walk_for_init(
        &mut self,
        tokens: &[Tok],
        file: &str,
        function: &str,
        env: &mut Env,
        typedefs: &HashSet<String>,
    ) -> bool {
        self.try_declaration(tokens, file, function, env, typedefs)
    }

    fn snapshot(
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

    fn restore(&self, env: &mut Env, saved: Vec<(String, Option<bool>, Option<bool>)>) {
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
    fn seed_env(&self, params: &[Option<String>]) -> Env {
        let mut env = Env::default();
        for param in params.iter().flatten() {
            env.star.insert(param.clone(), true);
        }
        env
    }

    fn walk_function(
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

fn is_qualifier(text: &str) -> bool {
    // Storage classes and cv-qualifiers only. `unsigned`/`signed` are
    // NOT qualifiers here: they are type words (`unsigned stamp;` is a
    // declaration), and live in TYPE_KEYWORDS instead.
    matches!(
        text,
        "static"
            | "extern"
            | "const"
            | "volatile"
            | "register"
            | "auto"
            | "inline"
            | "__inline"
            | "__inline__"
            | "__always_inline"
    )
}

fn is_postfix_position(tokens: &[Tok], index: usize) -> bool {
    if index == 0 {
        return false;
    }
    let prev = &tokens[index - 1];
    prev.kind == TokKind::Ident
        || prev.kind == TokKind::Number
        || prev.is_punct(")")
        || prev.is_punct("]")
}

/// Strip grouping parens and C casts from the front of an expression.
fn strip_casts(mut tokens: &[Tok]) -> &[Tok] {
    loop {
        if tokens.is_empty() {
            return tokens;
        }
        // Whole range wrapped in one group: recurse inside.
        if tokens[0].is_punct("(")
            && let Some(close) = match_forward(tokens, 0, "(", ")")
            && close == tokens.len() - 1
        {
            tokens = &tokens[1..close];
            continue;
        }
        // Leading cast `(type-tokens)`.
        if tokens[0].is_punct("(")
            && let Some(close) = match_forward(tokens, 0, "(", ")")
        {
            let inner = &tokens[1..close];
            let typeish = !inner.is_empty()
                && inner.iter().all(|tok| {
                    tok.is_punct("*")
                        || tok.is_punct(",")
                        || (tok.kind == TokKind::Ident
                            && (is_qualifier(&tok.text)
                                || TYPE_KEYWORDS.contains(&tok.text.as_str())
                                || matches!(tok.text.as_str(), "struct" | "union" | "enum")))
                });
            if typeish {
                tokens = &tokens[close + 1..];
                continue;
            }
        }
        return tokens;
    }
}

/// First call in a range: (callee, open-paren, close-paren).
fn find_call(tokens: &[Tok]) -> Option<(String, usize, usize)> {
    let mut index = 0;
    while index < tokens.len() {
        if tokens[index].kind == TokKind::Ident
            && tokens.get(index + 1).is_some_and(|next| next.is_punct("("))
            && !(index > 0 && (tokens[index - 1].is_punct(".") || tokens[index - 1].is_punct("->")))
            && !SKIP_CALLS.contains(&tokens[index].text.as_str())
            && let Some(close) = match_forward(tokens, index + 1, "(", ")")
        {
            return Some((tokens[index].text.clone(), index + 1, close));
        }
        index += 1;
    }
    None
}

fn call_args(tokens: &[Tok], open: usize, close: usize) -> Vec<(usize, usize)> {
    split_top_commas(&tokens[open + 1..close])
        .into_iter()
        .map(|(start, finish)| (open + 1 + start, open + 1 + finish))
        .collect()
}

pub struct CScanOutput {
    pub scan: CScan,
    /// (file, macro, function-like, body) for every `#define`.
    pub macro_defs: Vec<(String, String, bool, String)>,
    pub extern_ptr_decls: BTreeSet<(String, String)>,
    pub lookup_like_callees: BTreeSet<(String, String)>,
    pub if0_lines: Vec<(String, usize)>,
    /// (file, line, preceding tokens) for every depth-0 brace the
    /// function splitter did not claim as a function body.
    pub unclaimed: Vec<(String, usize, Vec<String>)>,
    /// Helper-pointer bindings (name to BPF helper number).
    pub helpers: BTreeMap<String, u64>,
    /// (file, name) bindings with non-constant initializers.
    pub nonconst_helpers: Vec<(String, String)>,
}

/// Scan native sources. `files` is (short-name, text); stem headers are
/// harvested for macro definitions from `headers` (short-name, text).
pub fn scan_c_sources(
    files: &[(String, String)],
    headers: &[(String, String)],
    allow: &mut Allowlist,
) -> CScanOutput {
    struct Store {
        name: String,
        tokens: Vec<Tok>,
        typedefs: HashSet<String>,
    }
    let mut stores: Vec<Store> = Vec::new();
    let mut macro_names: HashSet<String> = HashSet::new();
    let mut macro_defs: Vec<(String, String, bool, String)> = Vec::new();
    let mut if0_lines = Vec::new();
    for (name, text) in files.iter().chain(headers.iter()) {
        let preproc = split_preproc(text);
        for line in &preproc.if0_lines {
            if0_lines.push((name.clone(), *line));
        }
        for def in &preproc.macros {
            macro_names.insert(def.name.clone());
            macro_defs.push((
                name.clone(),
                def.name.clone(),
                def.params.is_some(),
                def.body.clone(),
            ));
        }
    }
    for (name, text) in files {
        let preproc = split_preproc(text);
        let tokens = tokenize_lines(&preproc.code_lines);
        let mut typedefs = harvest_typedefs(&tokens);
        // Stem header typedefs are visible to the unit.
        let stem = name.strip_suffix(".c").unwrap_or(name);
        let header_name = format!("{stem}.h");
        if let Some((_, header_text)) = headers.iter().find(|(name, _)| *name == header_name) {
            let header_preproc = split_preproc(header_text);
            let header_tokens = tokenize_lines(&header_preproc.code_lines);
            typedefs.extend(harvest_typedefs(&header_tokens));
        }
        stores.push(Store {
            name: name.clone(),
            tokens,
            typedefs,
        });
    }
    let mut file_fns: Vec<FileFns> = Vec::new();
    let mut ptr_returners = BTreeSet::new();
    let mut static_fns = BTreeSet::new();
    let mut extern_ptr_decls = BTreeSet::new();
    let mut lookup_like_callees = BTreeSet::new();
    let mut unclaimed = Vec::new();
    for store in &stores {
        let top = split_functions(&store.tokens);
        for brace in &top.unclaimed_braces {
            unclaimed.push((store.name.clone(), brace.0, brace.1.clone()));
        }
        let mut index = HashMap::new();
        for (position, func) in top.functions.iter().enumerate() {
            if func.returns_pointer {
                ptr_returners.insert((store.name.clone(), func.name.clone()));
            }
            if func.is_static {
                static_fns.insert((store.name.clone(), func.name.clone()));
            }
            index.insert(func.name.clone(), position);
        }
        // Extern function declarations returning pointers.
        collect_extern_ptr_decls(&store.tokens, &store.name, &mut extern_ptr_decls);
        // Lookup-like callees anywhere in the token stream.
        collect_lookup_like(&store.tokens, &store.name, &mut lookup_like_callees);
        file_fns.push(FileFns {
            file: store.name.clone(),
            fns: top.functions,
            index,
            typedefs: store.typedefs.clone(),
        });
    }
    let typedef_map: HashMap<String, HashSet<String>> = stores
        .iter()
        .map(|store| (store.name.clone(), store.typedefs.clone()))
        .collect();
    let mut helpers: HashMap<String, u64> = HashMap::new();
    let mut nonconst_helpers = Vec::new();
    for store in &stores {
        for (name, number) in extract_helpers(&store.tokens) {
            match number {
                Some(number) => {
                    if let Some(prior) = helpers.insert(name.clone(), number) {
                        assert_eq!(
                            prior, number,
                            "conflicting helper binding for {name} in {}",
                            store.name
                        );
                    }
                }
                None => nonconst_helpers.push((store.name.clone(), name)),
            }
        }
    }
    for (name, text) in headers {
        let preproc = split_preproc(text);
        let tokens = tokenize_lines(&preproc.code_lines);
        for (binding, number) in extract_helpers(&tokens) {
            match number {
                Some(number) => {
                    if let Some(prior) = helpers.insert(binding.clone(), number) {
                        assert_eq!(prior, number, "conflicting helper binding for {binding}");
                    }
                }
                None => nonconst_helpers.push((name.clone(), binding)),
            }
        }
    }
    let mut ctx = Ctx {
        allow,
        files: file_fns,
        typedefs: typedef_map.clone(),
        helpers,
        macro_names,
        summaries: HashMap::new(),
        analyzing: HashSet::new(),
        record: false,
        sites: BTreeSet::new(),
        violations: Vec::new(),
    };
    let rounds: Vec<(String, String)> = ctx
        .files
        .iter()
        .flat_map(|entry| {
            entry
                .fns
                .iter()
                .map(|func| (entry.file.clone(), func.name.clone()))
        })
        .collect();
    // Summary fixpoint (dry), then one recording pass.
    for _ in 0..6 {
        let before = ctx.summaries.clone();
        for (file, name) in &rounds {
            let typedefs = typedef_map.get(file).unwrap();
            analyze_one(&mut ctx, file, name, typedefs);
        }
        if ctx.summaries == before {
            break;
        }
    }
    ctx.record = true;
    for (file, name) in &rounds {
        let typedefs = typedef_map.get(file).unwrap();
        analyze_one(&mut ctx, file, name, typedefs);
    }
    let mut violations = ctx.violations;
    violations.sort_by_key(|a| a.display());
    violations.dedup_by(|a, b| a.display() == b.display());
    CScanOutput {
        scan: CScan {
            sites: ctx.sites,
            violations,
            return_ptrs: ptr_returners,
            tainted_returners: ctx.summaries.keys().cloned().collect(),
            static_fns,
        },
        macro_defs,
        extern_ptr_decls,
        lookup_like_callees,
        if0_lines,
        unclaimed,
        helpers: ctx
            .helpers
            .iter()
            .map(|(name, number)| (name.clone(), *number))
            .collect(),
        nonconst_helpers,
    }
}

fn analyze_one(ctx: &mut Ctx, file: &str, name: &str, typedefs: &HashSet<String>) {
    let (params, body) = {
        let entry = ctx.files.iter().find(|entry| entry.file == file).unwrap();
        let info = entry.fns.iter().find(|func| func.name == name).unwrap();
        (info.params.clone(), info.body.to_vec())
    };
    let mut env = ctx.seed_env(&params);
    ctx.walk_function(&body, file, name, &mut env, typedefs);
}

/// Depth-0 `;`-terminated declarators of function type returning a
/// pointer: `T *name(...)` without a body.
fn collect_extern_ptr_decls(tokens: &[Tok], file: &str, out: &mut BTreeSet<(String, String)>) {
    let mut depth = 0;
    let mut start = 0;
    let mut index = 0;
    while index < tokens.len() {
        match tokens[index].text.as_str() {
            "{" => {
                depth += 1;
            }
            "}" => {
                depth -= 1;
                start = index + 1;
            }
            ";" if depth == 0 => {
                let stmt = &tokens[start..index];
                if let Some(name) = extern_ptr_decl_name(stmt) {
                    out.insert((file.to_string(), name));
                }
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
}

fn extern_ptr_decl_name(stmt: &[Tok]) -> Option<String> {
    // `... * name ( ... )` with no body.
    let mut open = None;
    for (index, token) in stmt.iter().enumerate() {
        if token.is_punct("(") {
            open = Some(index);
            break;
        }
    }
    let open = open?;
    if stmt[..open].iter().any(|tok| tok.is_punct("=")) {
        return None;
    }
    if open == 0 || stmt[open - 1].kind != TokKind::Ident {
        return None;
    }
    if stmt[..open - 1].iter().any(|tok| tok.is_punct("*")) {
        return Some(stmt[open - 1].text.clone());
    }
    None
}

fn collect_lookup_like(tokens: &[Tok], file: &str, out: &mut BTreeSet<(String, String)>) {
    for (index, token) in tokens.iter().enumerate() {
        if token.kind == TokKind::Ident
            && tokens.get(index + 1).is_some_and(|next| next.is_punct("("))
        {
            let name = &token.text;
            if name.contains("lookup")
                || name.contains("storage_get")
                || name.contains("map_delete")
                || name.contains("map_update")
                || name.contains("storage_delete")
                || name.contains("get_next_key")
            {
                out.insert((file.to_string(), name.clone()));
            }
        }
    }
}

/// Typedef names declared in a token stream (for declaration parsing).
fn harvest_typedefs(tokens: &[Tok]) -> HashSet<String> {
    let mut names = HashSet::new();
    let mut index = 0;
    while index < tokens.len() {
        if tokens[index].kind == TokKind::Ident && tokens[index].text == "typedef" {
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
            // Names: idents in the declarator part (after skipping struct
            // bodies and the `struct`/`union`/`enum` keywords).
            let mut cursor = index + 1;
            let mut depth = 0;
            let mut idents = Vec::new();
            while cursor < end.min(tokens.len()) {
                match tokens[cursor].text.as_str() {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth -= 1,
                    _ => {}
                }
                if depth == 0 && tokens[cursor].kind == TokKind::Ident {
                    let text = tokens[cursor].text.as_str();
                    if !is_qualifier(text)
                        && !TYPE_KEYWORDS.contains(&text)
                        && !matches!(text, "struct" | "union" | "enum")
                    {
                        idents.push(tokens[cursor].text.clone());
                    }
                }
                cursor += 1;
            }
            // The LAST ident runs are the declared names; struct tags come
            // first, so drop a leading tag when a body was present.
            for name in idents {
                names.insert(name);
            }
            index = end + 1;
            continue;
        }
        index += 1;
    }
    names
}

fn load_native_inputs() -> NativeInputs {
    let root = repo_root();
    let mut files = Vec::new();
    for (unit, _) in NATIVE_ROLES {
        files.push((
            unit.to_string(),
            read_source(&root, &format!("crates/ebpf/native/{unit}")),
        ));
    }
    let dir = root.join("crates/ebpf/native");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("read crates/ebpf/native: {err}"))
        .map(|entry| {
            entry
                .unwrap_or_else(|err| panic!("dir entry: {err}"))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(".h"))
        .collect();
    names.sort();
    let mut headers = Vec::new();
    for name in names {
        headers.push((
            name.clone(),
            read_source(&root, &format!("crates/ebpf/native/{name}")),
        ));
    }
    (files, headers)
}

#[test]
fn c_map_values_have_no_unclassified_mutation() {
    let (files, headers) = load_native_inputs();
    let mut allow = Allowlist::load_lang("c");
    let output = scan_c_sources(&files, &headers, &mut allow);
    assert_no_violations(&output.scan.violations, "c");
    assert_sites_and_allowlist(output.scan.sites.clone(), &allow, "c");
}

#[test]
fn c_splitter_claims_every_function() {
    let (files, headers) = load_native_inputs();
    let mut allow = Allowlist::empty();
    let output = scan_c_sources(&files, &headers, &mut allow);
    let mut unexplained = Vec::new();
    for (file, line, preceding) in &output.unclaimed {
        let explained = preceding.iter().any(|tok| tok == "=")
            || preceding
                .iter()
                .any(|tok| matches!(tok.as_str(), "struct" | "union" | "enum"));
        if !explained {
            unexplained.push(format!("{file}:{line}: [{}]", preceding.join(" ")));
        }
    }
    assert!(
        unexplained.is_empty(),
        "splitter gaps (depth-0 braces that are not functions, type bodies or initializers):\n  {}",
        unexplained.join("\n  ")
    );
}

/// Map-worded callees anywhere in native code, pinned. A new lookup-,
/// update-, delete- or next-key-worded callee forces a review: either it
/// is a raw source / known keyed op wired into the scanner, or tainted
/// arguments to it are violations.
const KNOWN_LOOKUP_LIKE: &[&str] = &[
    "admit_lookup_healthy",
    "baseline_lookup",
    "bpf_map_delete_elem",
    "bpf_map_get_next_key",
    "bpf_map_lookup_elem",
    "bpf_map_update_elem",
    "bpf_task_storage_get",
    "gate_lookup",
    "host_impl_lookup",
    "image_lookup",
    "image_storage_get",
    "inst_map_delete",
    "inst_map_lookup",
    "inst_map_update",
    "inst_storage_get",
    "loader_gate_map_lookup",
    "lookup",
    "ms_map_delete",
    "ms_map_lookup",
    "ms_map_update",
    "owner_map_delete",
    "owner_map_lookup",
    "owner_map_update",
    "owner_storage_delete",
    "owner_storage_get",
    "p11_journal_side_lookup",
    "p11_loader_gate_lookup",
    "p11_map_delete",
    "p11_map_lookup",
    "p11_map_update",
    "pw_map_delete",
    "pw_map_lookup",
    "pw_map_update",
    "root_map_lookup",
    "root_storage_delete",
    "root_storage_get",
    "selected_lookup",
    "selected_storage_get",
];

#[test]
fn c_lookup_like_callees_are_known() {
    let (files, headers) = load_native_inputs();
    let mut allow = Allowlist::empty();
    let output = scan_c_sources(&files, &headers, &mut allow);
    let known: BTreeSet<&str> = KNOWN_LOOKUP_LIKE.iter().copied().collect();
    let mut observed: BTreeSet<&str> = BTreeSet::new();
    for (_, callee) in &output.lookup_like_callees {
        observed.insert(callee.as_str());
    }
    let mut unexpected: Vec<&str> = observed.difference(&known).copied().collect();
    unexpected.sort();
    assert!(
        unexpected.is_empty(),
        "new map-worded callees (wire into the scanner or justify):\n  {}",
        unexpected.join("\n  ")
    );
}

/// Every `#if 0` region, pinned: dead code is still scanned (the
/// tokenizer sees it), so the pin only forces a review of newly
/// darkened regions.
const KNOWN_IF0: &[(&str, usize)] = &[];

#[test]
fn c_if0_regions_are_pinned() {
    let (files, headers) = load_native_inputs();
    let mut allow = Allowlist::empty();
    let output = scan_c_sources(&files, &headers, &mut allow);
    let mut observed: Vec<(String, usize)> = output.if0_lines.clone();
    observed.sort();
    let expected: Vec<(String, usize)> = KNOWN_IF0
        .iter()
        .map(|(file, line)| (file.to_string(), *line))
        .collect();
    assert_eq!(
        observed, expected,
        "if0 drift: review newly darkened regions"
    );
}

/// Pointer-returning functions reviewed as NEVER returning map-value
/// pointers. Everything else that returns a pointer must carry a taint
/// summary (its body returns lookup results) or fail: an unlisted
/// pointer source is a taint hole, because `p = foo()` would not taint.
/// Reasons: `ringbuf` (ring-buffer reservation, not a map value),
/// `seq` (bpf_iter seq pointer), `host` (test/harness host memory),
/// `pthread` (thread entry result).
const KNOWN_PLAIN_PTR: &[(&str, &str)] = &[
    ("image_bank.c", "bank_route_for"),
    ("image_bank_harness.c", "concurrent_worker"),
    ("loader_gate_harness.c", "ack_then_signal"),
    ("loader_gate_harness.c", "admit_then_signal"),
    ("loader_gate_harness.c", "bulk_ack"),
    ("loader_gate_harness.c", "bulk_admit"),
    ("loader_gate_harness.c", "bulk_retire"),
    ("loader_gate_harness.c", "gate_lookup"),
    ("loader_gate_harness.c", "hit_thread"),
    ("loader_gate_harness.c", "wait_then_ack"),
    ("loader_gate_harness.c", "wait_then_admit"),
    ("object_journal.c", "p11_journal_reserve"),
    ("object_journal.c", "txn_reserve"),
    ("vma_identity.c", "ident_seq"),
    ("vma_identity_harness.c", "host_anchor_find"),
    ("vma_identity_harness.c", "host_impl_lookup"),
];

#[test]
fn c_ptr_returners_are_taint_reviewed() {
    let (files, headers) = load_native_inputs();
    let mut allow = Allowlist::empty();
    let output = scan_c_sources(&files, &headers, &mut allow);
    let plain: BTreeSet<(String, String)> = KNOWN_PLAIN_PTR
        .iter()
        .map(|(file, func)| (file.to_string(), func.to_string()))
        .collect();
    let mut observed: BTreeSet<(String, String)> = output.scan.return_ptrs.clone();
    observed.extend(output.extern_ptr_decls.iter().cloned());
    let mut holes = Vec::new();
    for entry in &observed {
        if output.scan.tainted_returners.contains(entry) {
            continue;
        }
        if SOURCE_LITERALS.contains(&entry.1.as_str())
            || output
                .helpers
                .get(&entry.1)
                .is_some_and(|number| SOURCE_HELPERS.contains(number))
        {
            continue;
        }
        // Extern declarations resolve to a non-static definition in
        // another unit (mirroring the analyzer's cross-file rule): the
        // definition's summary covers the declaration.
        if output.extern_ptr_decls.contains(entry)
            && output.scan.tainted_returners.iter().any(|(file, func)| {
                func == &entry.1
                    && !output
                        .scan
                        .static_fns
                        .contains(&(file.clone(), func.clone()))
            })
        {
            continue;
        }
        if plain.contains(entry) {
            continue;
        }
        holes.push(format!("{}:{}", entry.0, entry.1));
    }
    holes.sort();
    assert!(
        holes.is_empty(),
        "pointer sources without taint review (return map pointers or justify as plain):\n  {}",
        holes.join("\n  ")
    );
    let mut stale: Vec<String> = plain
        .difference(&observed)
        .map(|entry| format!("{}:{}", entry.0, entry.1))
        .collect();
    stale.sort();
    assert!(
        stale.is_empty(),
        "stale plain-pointer entries (match no function):\n  {}",
        stale.join("\n  ")
    );
}

/// Every function-like macro, classified: macro bodies are invisible to
/// the walker, so an unclassified macro invoked with tainted arguments
/// is a hole. Roles: `store` (writes through its destination argument,
/// wired into STORE_MACROS), `sink` (expands to the shared atomic path),
/// `read` (read-only over map cells), `benign` (never touches map
/// values: map definitions, section attributes, logging, constants).
const FN_MACRO_ROLES: &[(&str, &str)] = &[
    ("ARRAY", "benign"),
    ("CHECK", "benign"),
    ("EXEC_EXISTS", "benign"),
    ("EXEC_LSHIFT", "benign"),
    ("EXEC_READ", "store"),
    ("EXEC_RSHIFT", "benign"),
    ("EXEC_SIGNED", "benign"),
    ("EXEC_SIZE", "benign"),
    ("GATE_SAT_CAS", "sink"),
    ("HOST_CHECK", "benign"),
    ("IMAGE_SAT_CAS", "sink"),
    ("IMG_AFTER_INDEX_CAS", "benign"),
    ("IMG_AFTER_INDEX_MISS", "benign"),
    ("IMG_AFTER_INDEX_PUBLICATION", "benign"),
    ("IMG_AFTER_LOCK", "benign"),
    ("IMG_BARRIER", "benign"),
    ("IMG_BEFORE_INDEX_CAS", "benign"),
    ("IMG_READ", "read"),
    ("IMG_SEC", "benign"),
    ("IMG_STORE", "store"),
    ("IMG_TYPE", "benign"),
    ("IMG_UINT", "benign"),
    ("INST_MARKER_EXEC_ID", "read"),
    ("INST_PUT", "store"),
    ("INST_READ", "store"),
    ("INST_SEC", "benign"),
    ("INST_TYPE", "benign"),
    ("INST_UINT", "benign"),
    ("MS_READ", "store"),
    ("MS_SEC", "benign"),
    ("MS_TYPE", "benign"),
    ("MS_UINT", "benign"),
    ("P11_READ", "store"),
    ("PW_READ", "store"),
    ("PW_SEC", "benign"),
    ("PW_TYPE", "benign"),
    ("PW_UINT", "benign"),
    ("ROOT_OFFSET", "benign"),
    ("ROOT_SEC", "benign"),
    ("ROOT_TYPE", "benign"),
    ("ROOT_UINT", "benign"),
    ("SEC", "benign"),
    ("TOKEN", "benign"),
    ("TYPE", "benign"),
    ("UINT", "benign"),
    ("__type", "benign"),
    ("__uint", "benign"),
    ("p11_field_exists", "benign"),
];

#[test]
fn c_function_like_macros_are_classified() {
    let (files, headers) = load_native_inputs();
    let mut allow = Allowlist::empty();
    let output = scan_c_sources(&files, &headers, &mut allow);
    let mut observed: BTreeSet<&str> = BTreeSet::new();
    for (_, name, fn_like, _) in &output.macro_defs {
        if *fn_like {
            observed.insert(name.as_str());
        }
    }
    let roles: BTreeMap<&str, &str> = FN_MACRO_ROLES.iter().copied().collect();
    assert_eq!(
        roles.len(),
        FN_MACRO_ROLES.len(),
        "duplicate macro role entries"
    );
    // Role/table consistency: a `store` role must be wired into the
    // scanner tables, so the pin cannot drift from the analysis.
    for (name, role) in &roles {
        match *role {
            "store" => assert!(
                STORE_MACROS.iter().any(|(known, _, _)| known == name),
                "macro {name} claims role `store` but is not wired into STORE_MACROS"
            ),
            "sink" => assert!(
                SINK_MACROS.contains(name),
                "macro {name} claims role `sink` but is not wired into SINK_MACROS"
            ),
            "read" => assert!(
                READ_MACROS.contains(name),
                "macro {name} claims role `read` but is not wired into READ_MACROS"
            ),
            "benign" => {}
            other => panic!("macro {name} has unknown role {other}"),
        }
    }
    let mut unclassified: Vec<&str> = observed
        .iter()
        .filter(|name| !roles.contains_key(**name))
        .copied()
        .collect();
    unclassified.sort();
    assert!(
        unclassified.is_empty(),
        "unclassified function-like macros (wire a role or justify):\n  {}",
        unclassified.join("\n  ")
    );
    let mut stale: Vec<&str> = roles
        .keys()
        .filter(|name| !observed.contains(**name))
        .copied()
        .collect();
    stale.sort();
    assert!(
        stale.is_empty(),
        "stale macro roles (match no macro):\n  {}",
        stale.join("\n  ")
    );
}

/// Every helper-pointer binding (name to BPF helper number), pinned: a
/// new or renumbered binding changes taint seeding and forces a review.
const HELPER_BINDINGS: &[(&str, u64)] = &[
    ("bank_delete", 3),
    ("bank_ktime", 5),
    ("bank_seq_write", 127),
    ("bank_tail_call", 12),
    ("bank_update", 2),
    ("baseline_ktime", 5),
    ("baseline_lookup", 1),
    ("baseline_output", 127),
    ("bpf_get_current_task_btf", 158),
    ("bpf_map_lookup_elem", 1),
    ("bpf_task_storage_get", 156),
    ("exec_current_task", 158),
    ("exec_read_kernel", 113),
    ("find_loop", 181),
    ("image_ktime", 5),
    ("image_lookup", 1),
    ("image_pid_tgid", 14),
    ("image_seq_write", 127),
    ("image_storage_get", 156),
    ("image_update", 2),
    ("inst_current_task", 158),
    ("inst_get_func_ret", 184),
    ("inst_map_delete", 3),
    ("inst_map_lookup", 1),
    ("inst_map_update", 2),
    ("inst_pid_tgid", 14),
    ("inst_probe_read_kernel", 113),
    ("inst_storage_get", 156),
    ("journal_ring_discard", 133),
    ("journal_ring_reserve", 131),
    ("journal_ring_submit", 132),
    ("loader_gate_map_lookup", 1),
    ("lookup", 1),
    ("ms_ktime_ns", 5),
    ("ms_map_delete", 3),
    ("ms_map_lookup", 1),
    ("ms_map_update", 2),
    ("ms_pid_tgid", 14),
    ("ms_probe_read_kernel", 113),
    ("ms_send_signal", 109),
    ("ms_under_cgroup", 37),
    ("owner_current_task", 158),
    ("owner_loop", 181),
    ("owner_map_delete", 3),
    ("owner_map_lookup", 1),
    ("owner_map_update", 2),
    ("owner_pid_tgid", 14),
    ("owner_storage_delete", 157),
    ("owner_storage_get", 156),
    ("p11_map_delete", 3),
    ("p11_map_lookup", 1),
    ("p11_map_update", 2),
    ("p11_probe_read_kernel", 113),
    ("p11_seq_write", 127),
    ("pw_current_task", 158),
    ("pw_map_delete", 3),
    ("pw_map_lookup", 1),
    ("pw_map_update", 2),
    ("pw_pid_tgid", 14),
    ("pw_probe_read_kernel", 113),
    ("root_current_task", 158),
    ("root_map_lookup", 1),
    ("root_storage_delete", 157),
    ("root_storage_get", 156),
    ("selected_current_task", 158),
    ("selected_ktime", 5),
    ("selected_lookup", 1),
    ("selected_seq_write", 127),
    ("selected_storage_get", 156),
    ("stop_gate_map_lookup", 1),
    ("update", 2),
];

#[test]
fn c_helper_bindings_are_pinned() {
    let (files, headers) = load_native_inputs();
    let mut allow = Allowlist::empty();
    let output = scan_c_sources(&files, &headers, &mut allow);
    assert!(
        output.nonconst_helpers.is_empty(),
        "non-constant helper bindings (unmodeled indirection):\n  {}",
        output
            .nonconst_helpers
            .iter()
            .map(|(file, name)| format!("{file}:{name}"))
            .collect::<Vec<_>>()
            .join("\n  ")
    );
    let expected: BTreeMap<String, u64> = HELPER_BINDINGS
        .iter()
        .map(|(name, number)| (name.to_string(), *number))
        .collect();
    assert_eq!(
        expected.len(),
        HELPER_BINDINGS.len(),
        "duplicate helper pin entries"
    );
    assert_eq!(
        output.helpers, expected,
        "helper binding drift: review new or renumbered helpers"
    );
}
