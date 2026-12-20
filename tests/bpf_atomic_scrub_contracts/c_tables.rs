//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! C scanner tables: token predicates, taint sources/sinks, environments.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::allow::Allowlist;
use super::c_tokens::{CFunction, Tok, TokKind, match_forward, split_top_commas};
use super::{Site, Violation};
/// BPF helper numbers that yield map-value pointers: 1 is
/// `bpf_map_lookup_elem`, 156 is `bpf_task_storage_get`. Bound to names
/// mechanically (helper-pointer initializers); everything else flows
/// from these through visible bodies.
pub(crate) const SOURCE_HELPERS: &[u64] = &[1, 156];
/// BPF helper numbers for keyed map operations (no dereference write):
/// 2 is update, 3 is delete, 157 is storage delete.
pub(crate) const KEYED_HELPERS: &[u64] = &[2, 3, 157];
/// Direct-call spellings, in case a unit calls the helper without going
/// through a bound pointer.
pub(crate) const SOURCE_LITERALS: &[&str] = &["bpf_map_lookup_elem", "bpf_task_storage_get"];
pub(crate) const KEYED_LITERALS: &[&str] = &[
    "bpf_map_delete_elem",
    "bpf_map_update_elem",
    "bpf_map_get_next_key",
];
/// Exact `__sync_*` set used on map values. Anything else with the prefix
/// fails: a new builtin needs an explicit atomicity review.
pub(crate) const SYNC_SINKS: &[&str] = &[
    "__sync_fetch_and_add",
    "__sync_fetch_and_or",
    "__sync_fetch_and_sub",
    "__sync_lock_test_and_set",
    "__sync_val_compare_and_swap",
];

/// Unevaluated-operand constructs: never a hand-off.
pub(crate) const SKIP_CALLS: &[&str] = &["sizeof", "_Alignof", "alignof", "typeof", "__typeof__"];
/// Builtins that write through their first pointer argument.
pub(crate) const WRITE_BUILTINS: &[&str] =
    &["__builtin_memcpy", "__builtin_memset", "__builtin_memmove"];
/// Store-shaped macros: (name, 0-based index of the destination
/// argument, 0-based index of the stored-value argument). The probe-read
/// family writes its first argument and only reads the second: only a
/// tainted DESTINATION is a store.
pub(crate) const STORE_MACROS: &[(&str, usize, usize)] = &[
    ("IMG_STORE", 0, 1),
    ("INST_PUT", 0, 1),
    ("EXEC_READ", 0, 1),
    ("INST_READ", 0, 1),
    ("MS_READ", 0, 1),
    ("P11_READ", 0, 1),
    ("PW_READ", 0, 1),
];
/// Macros that expand to the shared atomic path.
pub(crate) const SINK_MACROS: &[&str] = &["IMAGE_SAT_CAS", "GATE_CAS"];
/// Read-only macros over map cells.
pub(crate) const READ_MACROS: &[&str] = &[
    "IMG_READ",
    "INST_MARKER_EXEC_ID",
    "GATE_LOAD",
    "GATE_COUNT_LOAD",
];
/// Type introducers for declaration recognition (plus `struct`/`union`/
/// `enum` tags and per-file typedef names harvested mechanically).
pub(crate) const TYPE_KEYWORDS: &[&str] = &[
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

pub(crate) struct FileFns<'a> {
    pub(crate) file: String,
    pub(crate) fns: Vec<CFunction<'a>>,
    pub(crate) index: HashMap<String, usize>,
    pub(crate) typedefs: HashSet<String>,
}

pub(crate) struct Ctx<'a> {
    pub(crate) allow: &'a mut Allowlist,
    pub(crate) files: Vec<FileFns<'a>>,
    pub(crate) typedefs: HashMap<String, HashSet<String>>,
    pub(crate) helpers: HashMap<String, u64>,
    pub(crate) macro_names: HashSet<String>,
    pub(crate) summaries: HashMap<(String, String), bool>,
    pub(crate) analyzing: HashSet<(String, String)>,
    pub(crate) record: bool,
    pub(crate) sites: BTreeSet<Site>,
    pub(crate) violations: Vec<Violation>,
}

#[derive(Clone, Default)]
pub(crate) struct Env {
    pub(crate) tainted: HashSet<String>,
    pub(crate) star: HashMap<String, bool>,
}

impl Env {
    pub(crate) fn is_tainted(&self, name: &str) -> bool {
        self.tainted.contains(name)
    }
}

pub(crate) fn is_assign_op(text: &str) -> bool {
    matches!(
        text,
        "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>="
    )
}

pub(crate) fn is_incr_op(text: &str) -> bool {
    text == "++" || text == "--"
}

/// First top-level binary operator word, if any.
pub(crate) fn top_binop(tokens: &[Tok]) -> Option<&str> {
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

pub(crate) fn is_binop_word(text: &str) -> bool {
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
pub(crate) fn base_root(tokens: &[Tok]) -> Option<String> {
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

pub(crate) fn is_qualifier(text: &str) -> bool {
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

pub(crate) fn is_postfix_position(tokens: &[Tok], index: usize) -> bool {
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
pub(crate) fn strip_casts(mut tokens: &[Tok]) -> &[Tok] {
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
pub(crate) fn find_call(tokens: &[Tok]) -> Option<(String, usize, usize)> {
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

pub(crate) fn call_args(tokens: &[Tok], open: usize, close: usize) -> Vec<(usize, usize)> {
    split_top_commas(&tokens[open + 1..close])
        .into_iter()
        .map(|(start, finish)| (open + 1 + start, open + 1 + finish))
        .collect()
}
