//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Start-map records: typed table loading and op extraction shell.

use std::collections::HashSet;

use super::{NATIVE_ROLES, NativeInputs, RUST_BPF_FILES, read_source, repo_root};
use syn::{Block, Expr, Item, Pat, Stmt};

use super::start_wiring::{extract_all_helpers, extract_c_ops, extract_rust_ops};

pub(crate) const TABLE_PATH: &str = "tests/bpf_start_maps.toml";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MapOp {
    pub(crate) map: String,
    pub(crate) kind: String,
    pub(crate) file: String,
    pub(crate) function: String,
    pub(crate) key: String,
}

/// One mutating map op with its result disposition: `checked` is
/// true when the op's value flows somewhere (a binding, condition,
/// return, argument), false when the statement discards it
/// (`let _ = ...` or a bare `;`). Rust only; the C walker and the
/// pinned TOML table carry no check claim.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OpCheck {
    pub(crate) file: String,
    pub(crate) function: String,
    pub(crate) kind: String,
    pub(crate) map: String,
    pub(crate) checked: bool,
}

#[derive(Debug)]
pub(crate) struct MapRecord {
    pub(crate) lang: String,
    pub(crate) key_type: String,
    pub(crate) disposition: String,
    pub(crate) note: String,
    pub(crate) extra_keys: Vec<String>,
    pub(crate) extra_keys_why: String,
    pub(crate) links: Vec<LinkRecord>,
}

#[derive(Debug)]
pub(crate) struct LinkRecord {
    pub(crate) kind: String,
    pub(crate) file: String,
    pub(crate) function: String,
    pub(crate) role: String,
    pub(crate) covers: Vec<String>,
}

pub(crate) fn get_string(table: &toml::Table, key: &str, owner: &str) -> String {
    table
        .get(key)
        .and_then(|value| value.as_str())
        .unwrap_or_else(|| panic!("{TABLE_PATH}: {owner} needs string {key:?}"))
        .to_string()
}

#[derive(Debug)]
pub(crate) struct ParamMap {
    pub(crate) file: String,
    pub(crate) function: String,
    pub(crate) param: String,
    pub(crate) maps: Vec<String>,
    pub(crate) reason: String,
    pub(crate) callers: Vec<String>,
    pub(crate) rust_callers: Vec<String>,
}

pub(crate) fn load_records() -> (Vec<(String, MapRecord)>, Vec<MapOp>, Vec<ParamMap>) {
    let text = read_source(&repo_root(), TABLE_PATH);
    let doc: toml::Table = toml::from_str(&text).expect("parse start-map records");
    let mut maps = Vec::new();
    let empty = Vec::new();
    let items = doc
        .get("map")
        .and_then(|value| value.as_array())
        .unwrap_or_else(|| panic!("{TABLE_PATH}: needs array map"));
    for (index, item) in items.iter().enumerate() {
        let table = item
            .as_table()
            .unwrap_or_else(|| panic!("{TABLE_PATH}: map[{index}] table"));
        let name = get_string(table, "name", &format!("map[{index}]"));
        let lang = get_string(table, "lang", &name);
        assert!(
            lang == "rust" || lang == "c",
            "{TABLE_PATH}: {name} bad lang"
        );
        let key_type = get_string(table, "key", &name);
        assert!(
            !key_type.is_empty(),
            "{TABLE_PATH}: {name} needs a key type"
        );
        let disposition = get_string(table, "disposition", &name);
        assert!(
            ["scrubbed", "lru", "static"].contains(&disposition.as_str()),
            "{TABLE_PATH}: {name} bad disposition"
        );
        let note = get_string(table, "note", &name);
        assert!(!note.is_empty(), "{TABLE_PATH}: {name} needs a note");
        let extra_keys: Vec<String> = table
            .get("extra_keys")
            .and_then(|value| value.as_array())
            .map(|array| {
                array
                    .iter()
                    .map(|value| {
                        value
                            .as_str()
                            .unwrap_or_else(|| {
                                panic!("{TABLE_PATH}: {name} extra_keys are strings")
                            })
                            .to_string()
                    })
                    .collect()
            })
            .unwrap_or_default();
        for extra in &extra_keys {
            assert!(
                !extra.chars().any(|c| c.is_whitespace()),
                "{TABLE_PATH}: {name} extra_keys use key-identity form (no whitespace)"
            );
        }
        let extra_keys_why = table
            .get("extra_keys_why")
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .to_string();
        assert!(
            extra_keys.is_empty() || !extra_keys_why.is_empty(),
            "{TABLE_PATH}: {name} extra_keys need an extra_keys_why"
        );
        assert!(
            extra_keys_why.is_empty() || !extra_keys.is_empty(),
            "{TABLE_PATH}: {name} extra_keys_why without extra_keys"
        );
        let link_items = table
            .get("link")
            .and_then(|value| value.as_array())
            .unwrap_or(&empty);
        let mut links = Vec::new();
        for (link_index, link) in link_items.iter().enumerate() {
            let link_table = link
                .as_table()
                .unwrap_or_else(|| panic!("{TABLE_PATH}: {name} link[{link_index}] table"));
            let role = get_string(link_table, "role", &format!("{name} link"));
            assert!(!role.is_empty(), "{TABLE_PATH}: {name} link needs a role");
            let covers_array = link_table
                .get("covers")
                .and_then(|value| value.as_array())
                .unwrap_or_else(|| panic!("{TABLE_PATH}: {name} link[{link_index}] needs covers"));
            let mut covers = Vec::new();
            for cover in covers_array {
                let cover = cover
                    .as_str()
                    .unwrap_or_else(|| panic!("{TABLE_PATH}: {name} covers are strings"))
                    .to_string();
                assert!(
                    ["return", "exit", "exec", "entry"].contains(&cover.as_str()),
                    "{TABLE_PATH}: {name} link[{link_index}] bad covers entry {cover:?}"
                );
                covers.push(cover);
            }
            assert!(
                !covers.is_empty(),
                "{TABLE_PATH}: {name} link[{link_index}] needs a nonempty covers"
            );
            links.push(LinkRecord {
                kind: get_string(link_table, "kind", &format!("{name} link")),
                file: get_string(link_table, "file", &format!("{name} link")),
                function: get_string(link_table, "function", &format!("{name} link")),
                role,
                covers,
            });
        }
        maps.push((
            name,
            MapRecord {
                lang,
                key_type,
                disposition,
                note,
                extra_keys,
                extra_keys_why,
                links,
            },
        ));
    }
    let mut ops = Vec::new();
    let op_items = doc
        .get("op")
        .and_then(|value| value.as_array())
        .unwrap_or(&empty);
    for (index, item) in op_items.iter().enumerate() {
        let table = item
            .as_table()
            .unwrap_or_else(|| panic!("{TABLE_PATH}: op[{index}] table"));
        ops.push(MapOp {
            map: get_string(table, "map", &format!("op[{index}]")),
            kind: get_string(table, "kind", &format!("op[{index}]")),
            file: get_string(table, "file", &format!("op[{index}]")),
            function: get_string(table, "function", &format!("op[{index}]")),
            key: get_string(table, "key", &format!("op[{index}]")),
        });
    }
    let mut parammaps = Vec::new();
    let param_items = doc
        .get("parammap")
        .and_then(|value| value.as_array())
        .unwrap_or(&empty);
    for (index, item) in param_items.iter().enumerate() {
        let table = item
            .as_table()
            .unwrap_or_else(|| panic!("{TABLE_PATH}: parammap[{index}] table"));
        let maps_array = table
            .get("maps")
            .and_then(|value| value.as_array())
            .unwrap_or_else(|| panic!("{TABLE_PATH}: parammap[{index}] needs maps"));
        let maps_list: Vec<String> = maps_array
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .unwrap_or_else(|| panic!("{TABLE_PATH}: parammap maps are strings"))
                    .to_string()
            })
            .collect();
        let reason = get_string(table, "reason", &format!("parammap[{index}]"));
        assert!(
            !reason.is_empty(),
            "{TABLE_PATH}: parammap[{index}] needs a reason"
        );
        let read_set = |key: &str| -> Vec<String> {
            table
                .get(key)
                .and_then(|value| value.as_array())
                .unwrap_or_else(|| panic!("{TABLE_PATH}: parammap[{index}] needs {key}"))
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .unwrap_or_else(|| panic!("{TABLE_PATH}: parammap {key} are strings"))
                        .to_string()
                })
                .collect()
        };
        parammaps.push(ParamMap {
            file: get_string(table, "file", &format!("parammap[{index}]")),
            function: get_string(table, "function", &format!("parammap[{index}]")),
            param: get_string(table, "param", &format!("parammap[{index}]")),
            maps: maps_list,
            reason,
            callers: read_set("callers"),
            rust_callers: read_set("rust_callers"),
        });
    }
    (maps, ops, parammaps)
}

/// Normalize a key expression to a comparable string: token text with
/// redundant whitespace collapsed. `&key` and `key` are DISTINCT: the
/// reference shape is part of the pin.
pub(crate) fn normalize_key(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Normalize a Rust key expression structurally. Anything beyond
/// references, paths, fields and literals pins as `other` and fails
/// the shape tripwire, forcing an explicit rule.
pub(crate) fn normalize_rust_key(expr: &Expr) -> String {
    match expr {
        Expr::Reference(reference) => format!("&{}", normalize_rust_key(&reference.expr)),
        Expr::Path(path) => path
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>()
            .join("::"),
        Expr::Field(field) => {
            let member = match &field.member {
                syn::Member::Named(name) => name.to_string(),
                syn::Member::Unnamed(index) => index.index.to_string(),
            };
            format!("{}.{}", normalize_rust_key(&field.base), member)
        }
        Expr::Lit(lit) => {
            if let syn::Lit::Int(int) = &lit.lit {
                format!("lit:{}", int.base10_digits())
            } else {
                "lit:other".to_string()
            }
        }
        Expr::Paren(paren) => normalize_rust_key(&paren.expr),
        Expr::Group(group) => normalize_rust_key(&group.expr),
        _ => "other".to_string(),
    }
}

pub(crate) struct RustOpWalk<'a> {
    pub(crate) maps: &'a HashSet<String>,
    pub(crate) file: &'a str,
    pub(crate) function: String,
    pub(crate) ops: Vec<MapOp>,
    pub(crate) checks: Vec<OpCheck>,
    /// Plain `name(...)` calls by callee name (last path segment).
    /// Method calls are excluded: FFI roots are never methods. Used
    /// for the parammap deadness pins and the scrub wiring pins.
    pub(crate) calls: Vec<String>,
}

impl<'a> RustOpWalk<'a> {
    /// Map ops hidden in macro bodies would be missed: fail loudly if
    /// one is even mentioned.
    pub(crate) fn check_macro_tokens(&self, tokens: &proc_macro2::TokenStream) {
        let text = tokens.to_string();
        if (text.contains("insert") || text.contains("remove"))
            && self.maps.iter().any(|map| text.contains(map))
        {
            panic!(
                "{}:{}: macro hides a map op: {text}",
                self.file, self.function
            );
        }
    }

    /// Every ident-like word of a macro body counts as a possible
    /// call: an over-approximation, so a macro-hidden FFI call can
    /// never fake a deadness pin. Only compared against pinned names.
    pub(crate) fn harvest_macro_calls(&mut self, tokens: &proc_macro2::TokenStream) {
        let mut word = String::new();
        let mut flush = |word: &mut String| {
            if word.len() > 1 || word.chars().next().is_some_and(|c| c.is_alphabetic()) {
                self.calls.push(std::mem::take(word));
            } else {
                word.clear();
            }
        };
        for ch in tokens.to_string().chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                word.push(ch);
            } else {
                flush(&mut word);
            }
        }
        flush(&mut word);
    }

    /// `used` is true when the block's trailing value (if any)
    /// flows to the block's parent: function bodies and value
    /// positions pass true, loop bodies pass false.
    pub(crate) fn walk_block(&mut self, block: &Block, used: bool) {
        let mut stmts = block.stmts.iter().peekable();
        while let Some(stmt) = stmts.next() {
            if stmts.peek().is_none()
                && let Stmt::Expr(expr, None) = stmt
            {
                // A trailing value flows where the block flows.
                self.walk_expr(expr, used);
            } else {
                self.walk_stmt(stmt);
            }
        }
    }

    pub(crate) fn walk_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    // `let _ = ...` discards; a named binding keeps.
                    let kept = !matches!(local.pat, Pat::Wild(_));
                    self.walk_expr(&init.expr, kept);
                    if let Some((_, diverge)) = &init.diverge {
                        // A let-else body diverges, so its value
                        // never flows out — but its calls and ops
                        // still execute and must stay visible.
                        self.walk_expr(diverge, false);
                    }
                }
            }
            Stmt::Expr(expr, semi) => self.walk_expr(expr, semi.is_none()),
            Stmt::Item(Item::Fn(func)) => {
                let nested = format!("{}::{}", self.function, func.sig.ident);
                let outer = std::mem::replace(&mut self.function, nested);
                self.walk_block(&func.block, true);
                self.function = outer;
            }
            _ => {}
        }
    }

    /// `used` is true when this expression's value is consumed by
    /// its parent (a binding, condition, return, argument, or an
    /// enclosing value position): a mutating map op walked with
    /// `used` reports `checked`. Nearly every child position
    /// consumes its value; only statement discard (`let _`, a bare
    /// `;`) and loop bodies pass false.
    pub(crate) fn walk_expr(&mut self, expr: &Expr, used: bool) {
        match expr {
            Expr::MethodCall(call) => {
                let method = call.method.to_string();
                if (method == "insert" || method == "remove")
                    && let Expr::Path(path) = strip_rust_parens(&call.receiver)
                    && path.path.segments.len() == 1
                {
                    let map = path.path.segments[0].ident.to_string();
                    if self.maps.contains(&map)
                        && let Some(key) = call.args.first()
                    {
                        let kind = if method == "insert" {
                            "insert".to_string()
                        } else {
                            "delete".to_string()
                        };
                        self.ops.push(MapOp {
                            map: map.clone(),
                            kind: kind.clone(),
                            file: self.file.to_string(),
                            function: self.function.clone(),
                            key: normalize_rust_key(key),
                        });
                        self.checks.push(OpCheck {
                            file: self.file.to_string(),
                            function: self.function.clone(),
                            kind,
                            map,
                            checked: used,
                        });
                    }
                }
                self.walk_expr(&call.receiver, true);
                for arg in &call.args {
                    self.walk_expr(arg, true);
                }
            }
            Expr::Call(call) => {
                if let Expr::Path(path) = strip_rust_parens(&call.func)
                    && let Some(segment) = path.path.segments.last()
                {
                    self.calls.push(segment.ident.to_string());
                }
                self.walk_expr(&call.func, true);
                for arg in &call.args {
                    self.walk_expr(arg, true);
                }
            }
            Expr::Block(block) => self.walk_block(&block.block, used),
            Expr::Unsafe(block) => self.walk_block(&block.block, used),
            Expr::If(if_expr) => {
                self.walk_expr(&if_expr.cond, true);
                self.walk_block(&if_expr.then_branch, used);
                if let Some((_, otherwise)) = &if_expr.else_branch {
                    self.walk_expr(otherwise, used);
                }
            }
            Expr::Match(match_expr) => {
                self.walk_expr(&match_expr.expr, true);
                for arm in &match_expr.arms {
                    self.walk_expr(&arm.body, used);
                    if let Some((_, guard)) = &arm.guard {
                        self.walk_expr(guard, true);
                    }
                }
            }
            Expr::Loop(loop_expr) => self.walk_block(&loop_expr.body, false),
            Expr::While(while_expr) => {
                self.walk_expr(&while_expr.cond, true);
                self.walk_block(&while_expr.body, false);
            }
            Expr::ForLoop(for_expr) => {
                self.walk_expr(&for_expr.expr, true);
                self.walk_block(&for_expr.body, false);
            }
            Expr::Closure(closure) => self.walk_expr(&closure.body, true),
            Expr::Paren(paren) => self.walk_expr(&paren.expr, used),
            Expr::Group(group) => self.walk_expr(&group.expr, used),
            Expr::Reference(reference) => self.walk_expr(&reference.expr, true),
            Expr::Try(inner) => self.walk_expr(&inner.expr, true),
            Expr::Return(ret) => {
                if let Some(value) = &ret.expr {
                    self.walk_expr(value, true);
                }
            }
            Expr::Let(let_expr) => self.walk_expr(&let_expr.expr, true),
            Expr::Assign(assign) => {
                self.walk_expr(&assign.left, true);
                self.walk_expr(&assign.right, true);
            }
            Expr::Binary(binary) => {
                self.walk_expr(&binary.left, true);
                self.walk_expr(&binary.right, true);
            }
            Expr::Array(array) => {
                for element in &array.elems {
                    self.walk_expr(element, true);
                }
            }
            Expr::Repeat(repeat) => {
                self.walk_expr(&repeat.expr, true);
                self.walk_expr(&repeat.len, true);
            }
            Expr::Tuple(tuple) => {
                for element in &tuple.elems {
                    self.walk_expr(element, true);
                }
            }
            Expr::Struct(structure) => {
                for field in &structure.fields {
                    self.walk_expr(&field.expr, true);
                }
                if let Some(rest) = &structure.rest {
                    self.walk_expr(rest, true);
                }
            }
            Expr::Field(field) => self.walk_expr(&field.base, true),
            Expr::Index(index) => {
                self.walk_expr(&index.expr, true);
                self.walk_expr(&index.index, true);
            }
            Expr::Cast(cast) => self.walk_expr(&cast.expr, true),
            Expr::Unary(unary) => self.walk_expr(&unary.expr, true),
            Expr::Await(awaited) => self.walk_expr(&awaited.base, true),
            Expr::Async(block) => self.walk_block(&block.block, true),
            Expr::Range(range) => {
                if let Some(start) = &range.start {
                    self.walk_expr(start, true);
                }
                if let Some(end) = &range.end {
                    self.walk_expr(end, true);
                }
            }
            Expr::RawAddr(addr) => self.walk_expr(&addr.expr, true),
            Expr::Break(broken) => {
                if let Some(value) = &broken.expr {
                    self.walk_expr(value, true);
                }
            }
            Expr::Macro(mac) => {
                self.check_macro_tokens(&mac.mac.tokens);
                self.harvest_macro_calls(&mac.mac.tokens);
            }
            Expr::Verbatim(tokens) => {
                self.check_macro_tokens(tokens);
                self.harvest_macro_calls(tokens);
            }
            _ => {}
        }
    }
}

pub(crate) fn strip_rust_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(paren) => expr = &paren.expr,
            Expr::Group(group) => expr = &group.expr,
            _ => return expr,
        }
    }
}

/// Rust statics of type `HashMap<KEY, _>`: (file, map).
pub(crate) fn rust_keyed_maps(files: &[(String, String)], key: &str) -> Vec<(String, String)> {
    let mut maps = Vec::new();
    for (file, text) in files {
        let parsed: syn::File =
            syn::parse_str(text).unwrap_or_else(|err| panic!("parse {file}: {err}"));
        for item in &parsed.items {
            if let Item::Static(statik) = item
                && let syn::Type::Path(path) = statik.ty.as_ref()
            {
                let Some(segment) = path.path.segments.last() else {
                    continue;
                };
                if segment.ident != "HashMap" {
                    continue;
                }
                if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                    let Some(syn::GenericArgument::Type(syn::Type::Path(first))) =
                        args.args.first()
                    else {
                        continue;
                    };
                    if first
                        .path
                        .segments
                        .last()
                        .is_some_and(|segment| segment.ident == key)
                    {
                        maps.push((file.clone(), statik.ident.to_string()));
                    }
                }
            }
        }
    }
    maps.sort();
    maps
}

pub(crate) fn load_rust_files() -> Vec<(String, String)> {
    let root = repo_root();
    RUST_BPF_FILES
        .iter()
        .map(|rel| {
            let short = rel.rsplit('/').next().unwrap_or(rel).to_string();
            (short, read_source(&root, rel))
        })
        .collect()
}

pub(crate) fn load_native_files() -> NativeInputs {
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

pub(crate) fn extract_all_ops() -> Vec<MapOp> {
    let (records, _, _) = load_records();
    let rust_maps: HashSet<String> = records
        .iter()
        .filter(|(_, record)| record.lang == "rust")
        .map(|(name, _)| name.clone())
        .collect();
    let rust_files = load_rust_files();
    let mut ops = extract_rust_ops(&rust_files, &rust_maps);
    let (native_files, headers) = load_native_files();
    let helpers = extract_all_helpers(&native_files, &headers);
    // Native op maps: every map ever named as an update/delete target is
    // collected, then filtered to recorded maps below (an unrecorded
    // target fails the disposition check instead of vanishing).
    let mut native_ops = extract_c_ops(&native_files, &headers, &helpers);
    ops.append(&mut native_ops);
    ops.sort();
    ops.dedup();
    ops
}
