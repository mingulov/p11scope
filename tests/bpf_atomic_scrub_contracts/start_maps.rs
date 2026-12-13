// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Start-map scrub contracts: every per-call start/stash map keyed by
//! thread is enumerated mechanically, and each carries a typed
//! disposition in `tests/bpf_start_maps.toml`. For scrubbed maps every
//! delete is a listed link (return consume, exit/exec scrub, orphan
//! sweep), and every delete key must equal an insert key of the same
//! map structurally — a wrong-key delete fails even when the map name
//! is right.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::c_tokens::{
    Tok, TokKind, match_forward, split_functions, split_preproc, tokenize_lines,
};
use super::{NATIVE_ROLES, NativeInputs, RUST_BPF_FILES, read_source, repo_root};
use syn::{Block, Expr, Item, Stmt};

const TABLE_PATH: &str = "tests/bpf_start_maps.toml";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MapOp {
    map: String,
    kind: String,
    file: String,
    function: String,
    key: String,
}

#[derive(Debug)]
struct MapRecord {
    lang: String,
    key_type: String,
    disposition: String,
    note: String,
    extra_keys: Vec<String>,
    extra_keys_why: String,
    links: Vec<LinkRecord>,
}

#[derive(Debug)]
struct LinkRecord {
    kind: String,
    file: String,
    function: String,
    role: String,
    covers: Vec<String>,
}

fn get_string(table: &toml::Table, key: &str, owner: &str) -> String {
    table
        .get(key)
        .and_then(|value| value.as_str())
        .unwrap_or_else(|| panic!("{TABLE_PATH}: {owner} needs string {key:?}"))
        .to_string()
}

#[derive(Debug)]
struct ParamMap {
    file: String,
    function: String,
    param: String,
    maps: Vec<String>,
    reason: String,
    callers: Vec<String>,
    rust_callers: Vec<String>,
}

fn load_records() -> (Vec<(String, MapRecord)>, Vec<MapOp>, Vec<ParamMap>) {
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
fn normalize_key(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Normalize a Rust key expression structurally. Anything beyond
/// references, paths, fields and literals pins as `other` and fails
/// the shape tripwire, forcing an explicit rule.
fn normalize_rust_key(expr: &Expr) -> String {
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

struct RustOpWalk<'a> {
    maps: &'a HashSet<String>,
    file: &'a str,
    function: String,
    ops: Vec<MapOp>,
    /// Plain `name(...)` calls by callee name (last path segment).
    /// Method calls are excluded: FFI roots are never methods. Used
    /// for the parammap deadness pins and the scrub wiring pins.
    calls: Vec<String>,
}

impl<'a> RustOpWalk<'a> {
    /// Map ops hidden in macro bodies would be missed: fail loudly if
    /// one is even mentioned.
    fn check_macro_tokens(&self, tokens: &proc_macro2::TokenStream) {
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
    fn harvest_macro_calls(&mut self, tokens: &proc_macro2::TokenStream) {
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
                }
            }
            Stmt::Expr(expr, _) => self.walk_expr(expr),
            Stmt::Item(Item::Fn(func)) => {
                let nested = format!("{}::{}", self.function, func.sig.ident);
                let outer = std::mem::replace(&mut self.function, nested);
                self.walk_block(&func.block);
                self.function = outer;
            }
            _ => {}
        }
    }

    fn walk_expr(&mut self, expr: &Expr) {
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
                        self.ops.push(MapOp {
                            map,
                            kind: if method == "insert" {
                                "insert".to_string()
                            } else {
                                "delete".to_string()
                            },
                            file: self.file.to_string(),
                            function: self.function.clone(),
                            key: normalize_rust_key(key),
                        });
                    }
                }
                self.walk_expr(&call.receiver);
                for arg in &call.args {
                    self.walk_expr(arg);
                }
            }
            Expr::Call(call) => {
                if let Expr::Path(path) = strip_rust_parens(&call.func)
                    && let Some(segment) = path.path.segments.last()
                {
                    self.calls.push(segment.ident.to_string());
                }
                self.walk_expr(&call.func);
                for arg in &call.args {
                    self.walk_expr(arg);
                }
            }
            Expr::Block(block) => self.walk_block(&block.block),
            Expr::Unsafe(block) => self.walk_block(&block.block),
            Expr::If(if_expr) => {
                self.walk_expr(&if_expr.cond);
                self.walk_block(&if_expr.then_branch);
                if let Some((_, otherwise)) = &if_expr.else_branch {
                    self.walk_expr(otherwise);
                }
            }
            Expr::Match(match_expr) => {
                self.walk_expr(&match_expr.expr);
                for arm in &match_expr.arms {
                    self.walk_expr(&arm.body);
                    if let Some((_, guard)) = &arm.guard {
                        self.walk_expr(guard);
                    }
                }
            }
            Expr::Loop(loop_expr) => self.walk_block(&loop_expr.body),
            Expr::While(while_expr) => {
                self.walk_expr(&while_expr.cond);
                self.walk_block(&while_expr.body);
            }
            Expr::ForLoop(for_expr) => {
                self.walk_expr(&for_expr.expr);
                self.walk_block(&for_expr.body);
            }
            Expr::Closure(closure) => self.walk_expr(&closure.body),
            Expr::Paren(paren) => self.walk_expr(&paren.expr),
            Expr::Group(group) => self.walk_expr(&group.expr),
            Expr::Reference(reference) => self.walk_expr(&reference.expr),
            Expr::Try(inner) => self.walk_expr(&inner.expr),
            Expr::Return(ret) => {
                if let Some(value) = &ret.expr {
                    self.walk_expr(value);
                }
            }
            Expr::Let(let_expr) => self.walk_expr(&let_expr.expr),
            Expr::Assign(assign) => {
                self.walk_expr(&assign.left);
                self.walk_expr(&assign.right);
            }
            Expr::Binary(binary) => {
                self.walk_expr(&binary.left);
                self.walk_expr(&binary.right);
            }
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
            Expr::Struct(structure) => {
                for field in &structure.fields {
                    self.walk_expr(&field.expr);
                }
                if let Some(rest) = &structure.rest {
                    self.walk_expr(rest);
                }
            }
            Expr::Field(field) => self.walk_expr(&field.base),
            Expr::Index(index) => {
                self.walk_expr(&index.expr);
                self.walk_expr(&index.index);
            }
            Expr::Cast(cast) => self.walk_expr(&cast.expr),
            Expr::Unary(unary) => self.walk_expr(&unary.expr),
            Expr::Await(awaited) => self.walk_expr(&awaited.base),
            Expr::Async(block) => self.walk_block(&block.block),
            Expr::Range(range) => {
                if let Some(start) = &range.start {
                    self.walk_expr(start);
                }
                if let Some(end) = &range.end {
                    self.walk_expr(end);
                }
            }
            Expr::RawAddr(addr) => self.walk_expr(&addr.expr),
            Expr::Break(broken) => {
                if let Some(value) = &broken.expr {
                    self.walk_expr(value);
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

fn strip_rust_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(paren) => expr = &paren.expr,
            Expr::Group(group) => expr = &group.expr,
            _ => return expr,
        }
    }
}

/// Rust statics of type `HashMap<KEY, _>`: (file, map).
fn rust_keyed_maps(files: &[(String, String)], key: &str) -> Vec<(String, String)> {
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

fn load_rust_files() -> Vec<(String, String)> {
    let root = repo_root();
    RUST_BPF_FILES
        .iter()
        .map(|rel| {
            let short = rel.rsplit('/').next().unwrap_or(rel).to_string();
            (short, read_source(&root, rel))
        })
        .collect()
}

fn load_native_files() -> NativeInputs {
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

fn extract_all_ops() -> Vec<MapOp> {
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

#[test]
fn start_keyed_maps_are_exactly_the_pinned_set() {
    let rust_files = load_rust_files();
    let mut rust: Vec<String> = rust_keyed_maps(&rust_files, "StartKey")
        .iter()
        .map(|(_, name)| name.clone())
        .collect();
    rust.sort();
    assert_eq!(
        rust,
        vec![
            "EVIDENCE_START",
            "INFO_LIVE",
            "INFO_START",
            "OBJECT_START",
            "START"
        ],
        "Rust StartKey-keyed maps changed; pin the new disposition below"
    );
    let (native_files, _) = load_native_files();
    let owner: Vec<String> = native_keyed_maps(&native_files, "owner_start_key")
        .iter()
        .map(|(_, name)| name.clone())
        .collect();
    assert_eq!(
        owner,
        vec!["JOURNAL_START"],
        "native owner_start_key maps changed; pin the new disposition below"
    );
    let instance: Vec<String> = native_keyed_maps(&native_files, "instance_start_key")
        .iter()
        .map(|(_, name)| name.clone())
        .collect();
    assert_eq!(
        instance,
        vec!["INSTANCE_START"],
        "native instance_start_key maps changed; pin the new disposition below"
    );
    // Bidirectional: every enumerated map has a record, every record
    // resolves to an enumerated map.
    let (records, _, _) = load_records();
    let mut recorded: Vec<String> = records.iter().map(|(name, _)| name.clone()).collect();
    recorded.sort();
    let mut enumerated = rust.clone();
    enumerated.extend(owner);
    enumerated.extend(instance);
    enumerated.sort();
    assert_eq!(
        recorded, enumerated,
        "map records drift from mechanical enumeration"
    );
    // Each record's key type matches its enumeration class.
    for (name, record) in &records {
        let expected = if rust.contains(name) {
            "StartKey"
        } else if name == "JOURNAL_START" {
            "owner_start_key"
        } else {
            "instance_start_key"
        };
        assert_eq!(
            record.key_type, expected,
            "{name}: record key type drift from enumeration"
        );
    }
}

#[test]
fn start_map_ops_match_records() {
    let (_, expected, _) = load_records();
    let observed = extract_all_ops();
    // Shape tripwires: unparseable keys fail instead of pinning noise.
    for op in &observed {
        assert_ne!(op.key, "other", "unhandled Rust key shape: {op:?}");
        assert_ne!(op.key, "?", "unhandled C key shape: {op:?}");
        assert_ne!(op.map, "?", "unhandled C map target: {op:?}");
    }
    let mut expected_set: BTreeSet<MapOp> = expected.into_iter().collect();
    let mut observed_set: BTreeSet<MapOp> = observed.into_iter().collect();
    // Records only cover recorded maps; native extraction also sees
    // non-start maps (evidence, control): filter to recorded names plus
    // explicitly acknowledged param targets.
    let (records, _, _) = load_records();
    let names: HashSet<String> = records.iter().map(|(name, _)| name.clone()).collect();
    let keep = |op: &MapOp| names.contains(&op.map) || op.map.starts_with("param:");
    observed_set.retain(&keep);
    expected_set.retain(&keep);
    let mut missing: Vec<String> = expected_set
        .difference(&observed_set)
        .map(|op| format!("{op:?}"))
        .collect();
    missing.sort();
    let mut extra: Vec<String> = observed_set
        .difference(&expected_set)
        .map(|op| format!("{op:?}"))
        .collect();
    extra.sort();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "start-map op drift:\nmissing (table lists, code lacks):\n  {}\nextra (code has, table lacks):\n  {}",
        missing.join("\n  "),
        extra.join("\n  ")
    );
}

/// Strip one leading reference for key comparison: `&key` (Rust) and
/// `key` (C, already a pointer) are the same logical key. Member and
/// index structure is preserved.
fn key_identity(key: &str) -> String {
    let trimmed = key.trim();
    let stripped = trimmed.strip_prefix('&').unwrap_or(trimmed).trim();
    stripped.split_whitespace().collect::<Vec<_>>().join("")
}

/// The structural key pin: every delete key must equal an insert key
/// of the same map (modulo reference shape). A wrong-key delete fails
/// even when the map name is right.
fn check_delete_keys_match_inserts(
    ops: &[MapOp],
    extra: &HashMap<String, Vec<String>>,
) -> Vec<String> {
    let mut inserts: HashMap<&str, HashSet<String>> = HashMap::new();
    for op in ops {
        if op.kind == "insert" {
            inserts
                .entry(op.map.as_str())
                .or_default()
                .insert(key_identity(&op.key));
        }
    }
    let mut wrong = Vec::new();
    for op in ops {
        if op.kind == "delete" {
            let identity = key_identity(&op.key);
            let known = inserts.get(op.map.as_str());
            let allowed_extra = extra.get(&op.map);
            let matched = known.is_some_and(|keys| keys.contains(&identity))
                || allowed_extra.is_some_and(|keys| keys.contains(&identity));
            if !matched {
                wrong.push(format!(
                    "{}:{}:{} deletes with {:?} but no insert uses that key",
                    op.file, op.function, op.map, op.key
                ));
            }
        }
    }
    wrong.sort();
    wrong
}

#[test]
fn start_map_delete_keys_match_inserts() {
    let observed = extract_all_ops();
    let (records, _, _) = load_records();
    let names: HashSet<String> = records.iter().map(|(name, _)| name.clone()).collect();
    let mut extra = HashMap::new();
    for (name, record) in &records {
        if !record.extra_keys.is_empty() {
            extra.insert(name.clone(), record.extra_keys.clone());
        }
    }
    let filtered: Vec<MapOp> = observed
        .into_iter()
        .filter(|op| names.contains(&op.map))
        .collect();
    let wrong = check_delete_keys_match_inserts(&filtered, &extra);
    let mut whys: Vec<String> = records
        .iter()
        .filter(|(_, record)| !record.extra_keys.is_empty())
        .map(|(name, record)| format!("{name}: {}", record.extra_keys_why))
        .collect();
    whys.sort();
    assert!(
        wrong.is_empty(),
        "wrong-key deletes (delete key matches no insert key):\n  {}\nacknowledged exceptions:\n  {}",
        wrong.join("\n  "),
        whys.join("\n  ")
    );
}

#[test]
fn start_map_param_targets_are_acknowledged() {
    let (_, _, parammaps) = load_records();
    let observed = extract_all_ops();
    let mut params = BTreeSet::new();
    for op in &observed {
        if let Some(param) = op.map.strip_prefix("param:") {
            params.insert((op.file.clone(), op.function.clone(), param.to_string()));
        }
    }
    let mut acked = BTreeSet::new();
    for entry in &parammaps {
        assert!(!entry.maps.is_empty(), "parammap needs candidate maps");
        assert!(!entry.reason.is_empty(), "parammap needs a reason");
        acked.insert((
            entry.file.clone(),
            entry.function.clone(),
            entry.param.clone(),
        ));
    }
    let mut missing: Vec<String> = params
        .difference(&acked)
        .map(|entry| format!("{entry:?}"))
        .collect();
    missing.sort();
    let mut stale: Vec<String> = acked
        .difference(&params)
        .map(|entry| format!("{entry:?}"))
        .collect();
    stale.sort();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "param-target drift (a BPF caller resolves these; review then):\nunacked:\n  {}\nstale:\n  {}",
        missing.join("\n  "),
        stale.join("\n  ")
    );
    // Deadness pins: the recorded C and Rust caller sets are exact. A
    // new production caller passing a different map fails here instead
    // of silently re-targeting the op.
    let (native_files, _) = load_native_files();
    let calls = collect_c_calls(&native_files);
    let rust_files = load_rust_files();
    let rust_calls = extract_rust_calls(&rust_files);
    for entry in &parammaps {
        let mut actual: BTreeSet<String> = BTreeSet::new();
        for (file, function, callee, _) in &calls {
            if callee == &entry.function {
                actual.insert(format!("{file}:{function}"));
            }
        }
        let recorded: BTreeSet<String> = entry.callers.iter().cloned().collect();
        assert_eq!(
            actual, recorded,
            "{}:{}: BPF caller drift (a new caller re-targets this op)",
            entry.file, entry.function
        );
        let mut actual_rust: BTreeSet<String> = BTreeSet::new();
        for (file, caller, callee) in &rust_calls {
            if callee == &entry.function {
                actual_rust.insert(format!("{file}:{caller}"));
            }
        }
        let recorded_rust: BTreeSet<String> = entry.rust_callers.iter().cloned().collect();
        assert_eq!(
            actual_rust, recorded_rust,
            "{}:{}: Rust caller drift (a new FFI caller re-targets this op)",
            entry.file, entry.function
        );
    }
}

#[test]
fn start_map_delete_links_are_complete() {
    let (records, _, _) = load_records();
    let observed = extract_all_ops();
    let names: HashSet<String> = records.iter().map(|(name, _)| name.clone()).collect();
    let deletes: BTreeSet<(String, String, String)> = observed
        .into_iter()
        .filter(|op| names.contains(&op.map) && op.kind == "delete")
        .map(|op| (op.map, op.file, op.function))
        .collect();
    let mut linked = BTreeSet::new();
    for (name, record) in &records {
        assert!(
            ["scrubbed", "lru", "static"].contains(&record.disposition.as_str()),
            "{name}: bad disposition"
        );
        assert!(!record.note.is_empty(), "{name}: needs a disposition note");
        for link in &record.links {
            assert!(!link.role.is_empty(), "{name}: link needs a role");
            assert_eq!(
                link.kind, "delete",
                "{name}: only delete links are listed (inserts live in ops)"
            );
            linked.insert((name.clone(), link.file.clone(), link.function.clone()));
        }
    }
    let mut unlisted: Vec<String> = deletes
        .difference(&linked)
        .map(|entry| format!("{entry:?}"))
        .collect();
    unlisted.sort();
    let mut stale: Vec<String> = linked
        .difference(&deletes)
        .map(|entry| format!("{entry:?}"))
        .collect();
    stale.sort();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "delete-link drift:\nunlisted deletes:\n  {}\nstale links:\n  {}",
        unlisted.join("\n  "),
        stale.join("\n  ")
    );
}

#[test]
fn start_map_scrubbed_covers_exit_and_exec() {
    let (records, _, _) = load_records();
    for (name, record) in &records {
        if record.disposition != "scrubbed" {
            continue;
        }
        let mut covers = BTreeSet::new();
        for link in &record.links {
            covers.extend(link.covers.iter().cloned());
        }
        assert!(
            covers.contains("exit") && covers.contains("exec"),
            "{name}: scrubbed map needs an exit and an exec delete leg"
        );
    }
}

/// All ident tokens in one C function body.
fn c_function_idents(files: &[(String, String)], file: &str, function: &str) -> HashSet<String> {
    let text = files
        .iter()
        .find(|(name, _)| name == file)
        .unwrap_or_else(|| panic!("{file} present"))
        .1
        .clone();
    let preproc = split_preproc(&text);
    let tokens = tokenize_lines(&preproc.code_lines);
    let top = split_functions(&tokens);
    let func = top
        .functions
        .iter()
        .find(|func| func.name == function)
        .unwrap_or_else(|| panic!("{file}:{function} present"));
    func.body
        .iter()
        .filter(|token| token.kind == TokKind::Ident)
        .map(|token| token.text.clone())
        .collect()
}

#[test]
fn start_map_exit_exec_wiring_is_pinned() {
    // Native leg: the exit/exec cleanup sweeps every slot through
    // remove_start (START, EVIDENCE_START, OBJECT_START side, journal
    // settle) and then sweeps OBJECT_START orphans directly.
    let (native_files, _) = load_native_files();
    let cleanup = c_function_idents(&native_files, "task_owner.c", "p11_owner_cleanup");
    for callback in [
        "owner_cleanup_start_callback",
        "owner_cleanup_orphan_callback",
    ] {
        assert!(
            cleanup.contains(callback),
            "p11_owner_cleanup no longer sweeps {callback}"
        );
    }
    let calls = collect_c_calls(&native_files);
    let edge = |caller: &str, callee: &str| {
        calls
            .iter()
            .any(|(_, function, target, _)| function == caller && target == callee)
    };
    assert!(
        edge("p11_owner_cleanup", "owner_loop"),
        "p11_owner_cleanup no longer loops the slot sweep"
    );
    assert!(
        edge("owner_cleanup_start_callback", "remove_start"),
        "exit/exec slot sweep no longer retires through remove_start"
    );
    assert!(
        edge("remove_start", "p11_journal_settle_prepare"),
        "remove_start no longer settles the journal leg"
    );
    assert!(
        edge("object_side_for_remove", "object_side_delete"),
        "remove_start no longer retires the OBJECT_START side row"
    );
    // Rust leg: both lifecycle roots scrub the info stash (a Rust map
    // the native cleanup cannot see) and run owner cleanup.
    let rust_files = load_rust_files();
    let rust_calls = extract_rust_calls(&rust_files);
    let rust_edge = |caller: &str, callee: &str| {
        rust_calls
            .iter()
            .any(|(_, function, target)| function == caller && target == callee)
    };
    for root in ["sched_process_exec_impl", "sched_process_exit_impl"] {
        assert!(
            rust_edge(root, "scrub_info_exit"),
            "{root} no longer scrubs the info stash"
        );
        assert!(
            rust_edge(root, "p11_owner_cleanup"),
            "{root} no longer runs owner cleanup"
        );
    }
    for (root, over) in [
        ("sched_process_exec", "sched_process_exec_impl"),
        ("sched_process_exit", "sched_process_exit_impl"),
    ] {
        assert!(rust_edge(root, over), "{root} no longer calls {over}");
    }
}

#[test]
fn start_map_wrong_key_red_control() {
    // The key pin must catch a wrong-key delete: a synthetic delete
    // whose key no insert uses fails, while the matching set passes.
    let ops = vec![
        MapOp {
            map: "RED_MAP".to_string(),
            kind: "insert".to_string(),
            file: "red.c".to_string(),
            function: "red_insert".to_string(),
            key: "key".to_string(),
        },
        MapOp {
            map: "RED_MAP".to_string(),
            kind: "delete".to_string(),
            file: "red.c".to_string(),
            function: "red_wrong_key".to_string(),
            key: "other".to_string(),
        },
    ];
    let wrong = check_delete_keys_match_inserts(&ops, &HashMap::new());
    assert_eq!(wrong.len(), 1, "wrong-key delete must fail the pin");
    assert!(
        wrong[0].contains("red_wrong_key"),
        "pin names the offender: {wrong:?}"
    );
    let ops = vec![
        MapOp {
            map: "RED_MAP".to_string(),
            kind: "insert".to_string(),
            file: "red.c".to_string(),
            function: "red_insert".to_string(),
            key: "&key".to_string(),
        },
        MapOp {
            map: "RED_MAP".to_string(),
            kind: "delete".to_string(),
            file: "red.rs".to_string(),
            function: "red_match".to_string(),
            key: "key".to_string(),
        },
    ];
    let wrong = check_delete_keys_match_inserts(&ops, &HashMap::new());
    assert!(
        wrong.is_empty(),
        "reference shape must not matter: {wrong:?}"
    );
}

/// Native maps whose key type is `struct NAME` (or bare `NAME`): (file, map).
fn native_keyed_maps(files: &[(String, String)], key_type: &str) -> Vec<(String, String)> {
    let mut maps = Vec::new();
    for (file, text) in files {
        let preproc = split_preproc(text);
        let tokens = tokenize_lines(&preproc.code_lines);
        let mut index = 0;
        while index < tokens.len() {
            // `*TYPE(key, struct NAME)` or `*TYPE(key, NAME)`, any case.
            if tokens[index].kind == TokKind::Ident
                && tokens[index].text.to_uppercase().ends_with("TYPE")
                && tokens.get(index + 1).is_some_and(|next| next.is_punct("("))
                && let Some(close) = match_forward(&tokens, index + 1, "(", ")")
            {
                let args = split_c_args(&tokens[index + 2..close]);
                if args.len() == 2
                    && args[0].len() == 1
                    && args[0][0].kind == TokKind::Ident
                    && args[0][0].text == "key"
                {
                    let struck = args[1]
                        .iter()
                        .any(|token| token.kind == TokKind::Ident && token.text == key_type);
                    if struck {
                        // The map name: `} NAME *SEC(` forward of here.
                        let mut found = None;
                        let mut scan = close + 1;
                        while scan + 2 < tokens.len() && scan < close + 60 {
                            if tokens[scan].is_punct("}")
                                && tokens[scan + 1].kind == TokKind::Ident
                                && tokens[scan + 2].kind == TokKind::Ident
                                && tokens[scan + 2].text.to_uppercase().ends_with("SEC")
                            {
                                found = Some(tokens[scan + 1].text.clone());
                                break;
                            }
                            scan += 1;
                        }
                        maps.push((
                            file.clone(),
                            found.unwrap_or_else(|| panic!("{file}: keyed map without a name")),
                        ));
                    }
                }
                index = close + 1;
                continue;
            }
            index += 1;
        }
    }
    maps.sort();
    maps
}

/// Split top-level comma-separated arguments of a `(...)` group.
fn split_c_args(tokens: &[Tok]) -> Vec<&[Tok]> {
    let mut args = Vec::new();
    let mut depth_paren = 0;
    let mut depth_brack = 0;
    let mut depth_brace = 0;
    let mut start = 0;
    for (index, token) in tokens.iter().enumerate() {
        match token.text.as_str() {
            "(" => depth_paren += 1,
            ")" => depth_paren -= 1,
            "[" => depth_brack += 1,
            "]" => depth_brack -= 1,
            "{" => depth_brace += 1,
            "}" => depth_brace -= 1,
            "," if depth_paren == 0 && depth_brack == 0 && depth_brace == 0 => {
                args.push(&tokens[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    args.push(&tokens[start..]);
    args
}

fn tokens_text(tokens: &[Tok]) -> String {
    normalize_key(
        &tokens
            .iter()
            .map(|token| token.text.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

struct COpWalk<'a> {
    helpers: &'a HashMap<String, u64>,
    file: &'a str,
    function: String,
    ops: Vec<MapOp>,
}

impl<'a> COpWalk<'a> {
    fn walk_tokens(&mut self, tokens: &[Tok]) {
        let mut index = 0;
        while index < tokens.len() {
            let token = &tokens[index];
            if token.kind == TokKind::Ident
                && tokens.get(index + 1).is_some_and(|next| next.is_punct("("))
                && (index == 0
                    || (!tokens[index - 1].is_punct(".") && !tokens[index - 1].is_punct("->")))
            {
                let name = token.text.clone();
                if let Some(close) = match_forward(tokens, index + 1, "(", ")") {
                    let args = split_c_args(&tokens[index + 2..close]);
                    if let Some(number) = self.helpers.get(&name) {
                        let kind = if *number == 2 {
                            Some("insert")
                        } else if *number == 3 || *number == 157 {
                            Some("delete")
                        } else {
                            None
                        };
                        if let Some(kind) = kind {
                            let map = args.first().map_or("?".to_string(), |arg| {
                                if arg.len() == 2
                                    && arg[0].is_punct("&")
                                    && arg[1].kind == TokKind::Ident
                                {
                                    arg[1].text.clone()
                                } else {
                                    "?".to_string()
                                }
                            });
                            let key = args.get(1).map_or("?".to_string(), |arg| tokens_text(arg));
                            self.ops.push(MapOp {
                                map,
                                kind: kind.to_string(),
                                file: self.file.to_string(),
                                function: self.function.clone(),
                                key,
                            });
                        }
                    }
                    // Recurse into the arguments (nested calls).
                    for arg in &args {
                        self.walk_tokens(arg);
                    }
                    index = close + 1;
                    continue;
                }
            }
            if token.is_punct("{") || token.is_punct("[") {
                let (open, shut) = if token.is_punct("{") {
                    ("{", "}")
                } else {
                    ("[", "]")
                };
                if let Some(close) = match_forward(tokens, index, open, shut) {
                    self.walk_tokens(&tokens[index + 1..close]);
                    index = close + 1;
                    continue;
                }
            }
            index += 1;
        }
    }
}

/// A call site: (file, function, callee, args-as-text).
/// Native files whose callers execute in BPF: LINKED and
/// STANDALONE_PROD units. Harness callers (HOST, STANDALONE_TEST)
/// never run in BPF, so they resolve nothing and prove no liveness.
fn bpf_role_files() -> HashSet<String> {
    NATIVE_ROLES
        .iter()
        .filter(|(_, role)| *role == "LINKED" || *role == "STANDALONE_PROD")
        .map(|(unit, _)| unit.to_string())
        .collect()
}

fn collect_c_calls(files: &[(String, String)]) -> Vec<(String, String, String, Vec<String>)> {
    let mut calls = Vec::new();
    let bpf = bpf_role_files();
    for (file, text) in files {
        if !bpf.contains(file) {
            continue;
        }
        let preproc = split_preproc(text);
        let tokens = tokenize_lines(&preproc.code_lines);
        let top = split_functions(&tokens);
        for func in &top.functions {
            let mut index = 0;
            while index < func.body.len() {
                let token = &func.body[index];
                // Control keywords are not calls: treating `if (...)` as
                // one would skip its condition and swallow nested calls.
                if token.kind == TokKind::Ident
                    && matches!(
                        token.text.as_str(),
                        "if" | "while" | "for" | "switch" | "return" | "sizeof" | "typeof"
                    )
                {
                    index += 1;
                    continue;
                }
                if token.kind == TokKind::Ident
                    && func
                        .body
                        .get(index + 1)
                        .is_some_and(|next| next.is_punct("("))
                    && (index == 0
                        || (!func.body[index - 1].is_punct(".")
                            && !func.body[index - 1].is_punct("->")))
                    && let Some(close) = match_forward(func.body, index + 1, "(", ")")
                {
                    let args = split_c_args(&func.body[index + 2..close])
                        .iter()
                        .map(|arg| tokens_text(arg))
                        .collect();
                    calls.push((file.clone(), func.name.clone(), token.text.clone(), args));
                    index = close + 1;
                    continue;
                }
                index += 1;
            }
        }
    }
    calls
}

/// Function signatures: (file, function) to param names.
fn collect_c_params(files: &[(String, String)]) -> HashMap<(String, String), Vec<Option<String>>> {
    let mut params = HashMap::new();
    for (file, text) in files {
        let preproc = split_preproc(text);
        let tokens = tokenize_lines(&preproc.code_lines);
        let top = split_functions(&tokens);
        for func in &top.functions {
            params.insert((file.clone(), func.name.clone()), func.params.clone());
        }
    }
    params
}

/// Resolve a `?`-map op whose target is a bare param ident through the
/// function's BPF callers, transitively: a caller may itself forward
/// its own `map` param, so the search follows caller chains (BFS with
/// a visited set, so recursion terminates) and collects the union of
/// reachable `&MAP` constants. The union is the fail-closed direction:
/// every map the op may touch is recorded. Returns an empty set when
/// no BPF caller resolves it (dead in BPF: pinned explicitly).
fn resolve_param_map_inner(
    op_file: &str,
    op_function: &str,
    param: &str,
    calls: &[(String, String, String, Vec<String>)],
    params: &HashMap<(String, String), Vec<Option<String>>>,
) -> BTreeSet<String> {
    fn concrete_map(expr: &str) -> Option<&str> {
        // `& MAP` with an all-caps constant only: a lowercase `&local`
        // is a row pointer, never a map.
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() == 2 && parts[0] == "&" {
            let name = parts[1];
            if !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            {
                return Some(name);
            }
        }
        None
    }
    fn bare_ident(expr: &str) -> Option<&str> {
        let trimmed = expr.trim();
        if !trimmed.is_empty()
            && trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !trimmed.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            return Some(trimmed);
        }
        None
    }
    let mut resolved = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut queue = vec![(
        op_file.to_string(),
        op_function.to_string(),
        param.to_string(),
    )];
    while let Some((file, function, expr)) = queue.pop() {
        if !visited.insert((file.clone(), function.clone(), expr.clone())) {
            continue;
        }
        if let Some(name) = concrete_map(&expr) {
            resolved.insert(name.to_string());
            continue;
        }
        let Some(ident) = bare_ident(&expr) else {
            // Member access and other computed forms stay unresolved
            // (reviewed case by case).
            continue;
        };
        let position = params
            .get(&(file.clone(), function.clone()))
            .and_then(|names| names.iter().position(|name| name.as_deref() == Some(ident)));
        let Some(position) = position else {
            continue;
        };
        for (caller_file, caller_function, callee, args) in calls {
            // Callee match is by name across files (BPF helpers are
            // shared); the union over callers stays fail-closed.
            if callee != &function {
                continue;
            }
            if let Some(actual) = args.get(position) {
                queue.push((caller_file.clone(), caller_function.clone(), actual.clone()));
            }
        }
    }
    resolved
}

/// Extract map ops from C sources via helper numbers (2 = update, 3/157
/// = delete). File names are short (`task_owner.c`). Map targets that
/// are bare params resolve through BPF callers; unresolvable ones pin
/// as `param:<name>` for explicit acknowledgment.
fn extract_c_ops(
    files: &[(String, String)],
    headers: &[(String, String)],
    helpers: &HashMap<String, u64>,
) -> Vec<MapOp> {
    let mut ops = Vec::new();
    for (file, text) in files {
        let preproc = split_preproc(text);
        let tokens = tokenize_lines(&preproc.code_lines);
        let top = split_functions(&tokens);
        for func in &top.functions {
            let mut walk = COpWalk {
                helpers,
                file,
                function: func.name.clone(),
                ops: Vec::new(),
            };
            walk.walk_tokens(func.body);
            // Stash the raw map-arg text for param resolution: re-derive
            // it here would duplicate the walk, so resolution keys on
            // the recorded op plus a targeted re-scan below.
            ops.extend(walk.ops);
        }
    }
    let _ = headers;
    // Param-map resolution pass: for `?`-map ops, find the actual map
    // argument text at the op site and resolve bare params via callers.
    let calls = collect_c_calls(files);
    let params = collect_c_params(files);
    let mut resolved_ops = Vec::new();
    for op in &ops {
        if op.map != "?" {
            resolved_ops.push(op.clone());
            continue;
        }
        let arg = c_op_map_arg(files, &op.file, &op.function, &op.key);
        let param = arg.strip_prefix("& ").unwrap_or(&arg).trim();
        let maps = resolve_param_map_inner(&op.file, &op.function, param, &calls, &params);
        if maps.is_empty() {
            resolved_ops.push(MapOp {
                map: format!("param:{param}"),
                ..op.clone()
            });
        } else {
            for map in maps {
                resolved_ops.push(MapOp { map, ..op.clone() });
            }
        }
    }
    resolved_ops.sort();
    resolved_ops.dedup();
    resolved_ops
}

/// Re-scan one function for the map argument of the update/delete call
/// carrying `key`: returns the raw first-argument text.
fn c_op_map_arg(files: &[(String, String)], file: &str, function: &str, key: &str) -> String {
    let text = files
        .iter()
        .find(|(name, _)| name == file)
        .unwrap_or_else(|| panic!("{file} present"))
        .1
        .clone();
    let preproc = split_preproc(&text);
    let tokens = tokenize_lines(&preproc.code_lines);
    let top = split_functions(&tokens);
    let func = top
        .functions
        .iter()
        .find(|func| func.name == function)
        .unwrap_or_else(|| panic!("{file}:{function} present"));
    let mut index = 0;
    while index < func.body.len() {
        if func.body[index].kind == TokKind::Ident
            && func
                .body
                .get(index + 1)
                .is_some_and(|next| next.is_punct("("))
            && let Some(close) = match_forward(func.body, index + 1, "(", ")")
        {
            let args = split_c_args(&func.body[index + 2..close]);
            if args.get(1).is_some_and(|arg| tokens_text(arg) == key) {
                return args.first().map_or("?".to_string(), |arg| tokens_text(arg));
            }
            index = close + 1;
            continue;
        }
        index += 1;
    }
    panic!("{file}:{function}: map arg for key {key:?} present");
}

/// Body text of a Rust function by line span (span-locations).
fn rust_function_body(text: &str, name: &str) -> String {
    let parsed: syn::File = syn::parse_str(text).expect("parse rust source");
    for item in &parsed.items {
        if let Item::Fn(func) = item
            && func.sig.ident == name
        {
            let start = func.block.brace_token.span.join().start().line;
            let end = func.block.brace_token.span.join().end().line;
            let lines: Vec<&str> = text.split('\n').collect();
            return lines[start.saturating_sub(1)..end.min(lines.len())].join("\n");
        }
    }
    panic!("rust function {name} exists");
}

/// Body tokens of a native function.
fn c_function_body(text: &str, name: &str) -> Vec<Tok> {
    let preproc = split_preproc(text);
    let tokens = tokenize_lines(&preproc.code_lines);
    let top = split_functions(&tokens);
    top.functions
        .iter()
        .find(|func| func.name == name)
        .unwrap_or_else(|| panic!("C function {name} exists"))
        .body
        .to_vec()
}

fn tokens_contain_call(body: &[Tok], callee: &str) -> bool {
    let mut index = 0;
    while index < body.len() {
        if body[index].kind == TokKind::Ident
            && body[index].text == callee
            && body.get(index + 1).is_some_and(|next| next.is_punct("("))
        {
            return true;
        }
        index += 1;
    }
    false
}

#[test]
fn exit_and_exec_roots_both_run_owner_cleanup() {
    let root = repo_root();
    let main = read_source(&root, "crates/ebpf/src/main.rs");
    // Each root has two cfg legs (default and inventory-only); both must
    // run the mandatory cleanup, so each leg is pinned by its statement
    // shape. A refactor that unifies the legs re-pins here explicitly.
    let legs = [
        (
            "sched_process_exit_impl",
            "let cleanup = unsafe { p11_owner_cleanup() };",
            "let _ = unsafe { p11_owner_cleanup() };",
        ),
        (
            "sched_process_exec_impl",
            "if unsafe { p11_owner_cleanup() } == 1 {",
            "let _ = unsafe { p11_owner_cleanup() };",
        ),
    ];
    for (name, default_leg, inventory_leg) in legs {
        let body = rust_function_body(&main, name);
        assert!(
            body.contains(default_leg),
            "{name} must run the mandatory owner cleanup on its default leg"
        );
        assert!(
            body.contains(inventory_leg),
            "{name} must run the mandatory owner cleanup on its inventory leg"
        );
    }
}

#[test]
fn info_start_scrubbed_at_exit_and_exec() {
    // INFO_START was the one thread-keyed per-call map with no exit/exec
    // scrub; it now scrubs in both roots, next to owner cleanup, by
    // replaying the thread's tracked live set (a runtime-bound sweep
    // over the endpoint capacity costs the verifier ~400k states).
    let root = repo_root();
    let main = read_source(&root, "crates/ebpf/src/main.rs");
    for name in ["sched_process_exit_impl", "sched_process_exec_impl"] {
        let body = rust_function_body(&main, name);
        assert!(
            body.contains("inventory_info::scrub_info_exit"),
            "{name} must scrub INFO_START rows at thread exit"
        );
    }
    let info = read_source(&root, "crates/ebpf/src/inventory_info.rs");
    let scrub = rust_function_body(&info, "scrub_info_exit");
    assert!(
        scrub.contains("INFO_LIVE.get_ptr(&key)"),
        "scrub_info_exit must read the thread's live set"
    );
    assert!(
        scrub.contains("INFO_START.remove(&slot_key)"),
        "scrub_info_exit must replay the live slots"
    );
    assert!(
        scrub.contains("INFO_LIVE.remove(&key)"),
        "scrub_info_exit must retire the live set row"
    );
    assert!(
        !scrub.contains("endpoint_capacity"),
        "scrub_info_exit must stay const-bounded, not sweep the runtime capacity"
    );
    let entry = rust_function_body(&info, "stash_info_entry");
    assert!(
        entry.contains("live_push("),
        "stash_info_entry must track the stashed slot"
    );
    let ret = rust_function_body(&info, "p11_info_return");
    assert!(
        ret.contains("live_pop("),
        "p11_info_return must release the deleted row's slot"
    );
}

#[test]
fn instance_start_lru_self_reclaim_stays_pinned() {
    // INSTANCE_START is LRU_HASH by design: rows orphaned by calls that
    // never return are reclaimed by the kernel, and an evicted live entry
    // reads as absent at return, which never joins. If the map ever stops
    // being LRU, it joins the scrub class above.
    let root = repo_root();
    let text = read_source(&root, "crates/ebpf/native/instance_epoch.c");
    let preproc = split_preproc(&text);
    let tokens = tokenize_lines(&preproc.code_lines);
    let position = tokens
        .iter()
        .position(|token| token.kind == TokKind::Ident && token.text == "INSTANCE_START")
        .expect("the INSTANCE_START map exists");
    assert!(tokens[position].line > 0, "line tracking works");
    // `type, 9` (LRU_HASH) within the map definition above the name.
    let window = &tokens[position.saturating_sub(80)..position];
    let mut lru = false;
    for (index, token) in window.iter().enumerate() {
        if token.kind == TokKind::Ident
            && token.text == "type"
            && window.get(index + 1).is_some_and(|next| next.is_punct(","))
            && window
                .get(index + 2)
                .is_some_and(|next| next.kind == TokKind::Number && next.text == "9")
        {
            lru = true;
        }
    }
    assert!(
        lru,
        "INSTANCE_START must stay LRU_HASH (type 9); a plain hash joins the scrub class"
    );
    let body = c_function_body(&text, "p11_instance_return");
    assert!(
        tokens_contain_call(&body, "inst_map_delete"),
        "the return half must consume its INSTANCE_START entry"
    );
    // Absent-safe: `if (!entry)` guards the evicted case.
    let mut absent_safe = false;
    let mut index = 0;
    while index + 3 < body.len() {
        if body[index].kind == TokKind::Ident
            && body[index].text == "if"
            && body[index + 1].is_punct("(")
            && body[index + 2].is_punct("!")
        {
            absent_safe = true;
        }
        index += 1;
    }
    assert!(
        absent_safe,
        "the return half must stay absent-safe (evicted rows never join)"
    );
}

#[test]
fn wrong_key_delete_is_red() {
    // Rust: delete with a key no insert uses fails the pin.
    let maps: HashSet<String> = ["M".to_string()].into_iter().collect();
    let bad = vec![(
        "red.rs".to_string(),
        "fn f() {\n    M.insert(&k1, &row, 0);\n    M.remove(&k2);\n}\n".to_string(),
    )];
    let ops = extract_rust_ops(&bad, &maps);
    assert_eq!(ops.len(), 2, "both ops extracted: {ops:?}");
    let wrong = check_delete_keys_match_inserts(&ops, &HashMap::new());
    assert_eq!(wrong.len(), 1, "wrong-key delete must fail: {wrong:?}");
    let good = vec![(
        "red.rs".to_string(),
        "fn f() {\n    M.insert(&k1, &row, 0);\n    M.remove(&k1);\n}\n".to_string(),
    )];
    let ops = extract_rust_ops(&good, &maps);
    assert!(
        check_delete_keys_match_inserts(&ops, &HashMap::new()).is_empty(),
        "matching keys must pass"
    );
    // C: same shape through helper numbers.
    let helpers: HashMap<String, u64> =
        [("my_update".to_string(), 2), ("my_delete".to_string(), 3)]
            .into_iter()
            .collect();
    let bad_c = vec![(
        "red.c".to_string(),
        "int f(void) {\n    my_update(&M, &k1, &row, 0);\n    my_delete(&M, &k2);\n    return 0;\n}\n".to_string(),
    )];
    let ops = extract_c_ops(&bad_c, &[], &helpers);
    assert_eq!(ops.len(), 2, "both ops extracted: {ops:?}");
    let wrong = check_delete_keys_match_inserts(&ops, &HashMap::new());
    assert_eq!(wrong.len(), 1, "wrong-key delete must fail: {wrong:?}");
    let good_c = vec![(
        "red.c".to_string(),
        "int f(void) {\n    my_update(&M, &k1, &row, 0);\n    my_delete(&M, &k1);\n    return 0;\n}\n".to_string(),
    )];
    let ops = extract_c_ops(&good_c, &[], &helpers);
    assert!(
        check_delete_keys_match_inserts(&ops, &HashMap::new()).is_empty(),
        "matching keys must pass"
    );
}

/// Extract helper bindings (name to number) from files and headers.
fn extract_all_helpers(
    files: &[(String, String)],
    headers: &[(String, String)],
) -> HashMap<String, u64> {
    let mut helpers = HashMap::new();
    for (name, text) in files.iter().chain(headers.iter()) {
        let preproc = split_preproc(text);
        let tokens = tokenize_lines(&preproc.code_lines);
        for (binding, number) in super::c_tokens::extract_helpers(&tokens) {
            match number {
                Some(number) => {
                    if let Some(prior) = helpers.insert(binding.clone(), number) {
                        assert_eq!(prior, number, "conflicting helper {binding} in {name}");
                    }
                }
                None => panic!("{name}: non-constant helper binding {binding}"),
            }
        }
    }
    helpers
}

/// Extract map ops from Rust sources. File names are short (`main.rs`).
/// Recurses into inline modules (`mod::fn` names) and trait defaults so
/// no function body hides from extraction.
fn extract_rust_ops(files: &[(String, String)], maps: &HashSet<String>) -> Vec<MapOp> {
    let mut ops = Vec::new();
    for (file, text) in files {
        let parsed: syn::File =
            syn::parse_str(text).unwrap_or_else(|err| panic!("parse {file}: {err}"));
        extract_rust_ops_items(&parsed.items, String::new(), file, maps, &mut ops);
    }
    ops.sort();
    ops.dedup();
    ops
}

fn extract_rust_ops_items(
    items: &[Item],
    prefix: String,
    file: &str,
    maps: &HashSet<String>,
    ops: &mut Vec<MapOp>,
) {
    for item in items {
        match item {
            Item::Fn(func) => {
                let mut walk = RustOpWalk {
                    maps,
                    file,
                    function: format!("{prefix}{}", func.sig.ident),
                    ops: Vec::new(),
                    calls: Vec::new(),
                };
                walk.walk_block(&func.block);
                ops.extend(walk.ops);
            }
            Item::Mod(module) => {
                if let Some((_, content)) = &module.content {
                    extract_rust_ops_items(
                        content,
                        format!("{prefix}{}::", module.ident),
                        file,
                        maps,
                        ops,
                    );
                }
            }
            Item::Impl(block) => {
                for inner in &block.items {
                    if let syn::ImplItem::Fn(method) = inner {
                        let mut walk = RustOpWalk {
                            maps,
                            file,
                            function: format!("{prefix}{}", method.sig.ident),
                            ops: Vec::new(),
                            calls: Vec::new(),
                        };
                        walk.walk_block(&method.block);
                        ops.extend(walk.ops);
                    }
                }
            }
            Item::Trait(tr) => {
                for inner in &tr.items {
                    if let syn::TraitItem::Fn(method) = inner
                        && let Some(default) = &method.default
                    {
                        let mut walk = RustOpWalk {
                            maps,
                            file,
                            function: format!("{prefix}{}::{}", tr.ident, method.sig.ident),
                            ops: Vec::new(),
                            calls: Vec::new(),
                        };
                        walk.walk_block(default);
                        ops.extend(walk.ops);
                    }
                }
            }
            _ => {}
        }
    }
}

/// (file, caller path, callee name) for every plain call in BPF Rust
/// sources. Shares the op walker's traversal (and its macro
/// over-approximation), so the two views can never disagree on which
/// functions exist.
fn extract_rust_calls(files: &[(String, String)]) -> Vec<(String, String, String)> {
    let maps = HashSet::new();
    let mut calls = Vec::new();
    for (file, text) in files {
        let parsed: syn::File =
            syn::parse_str(text).unwrap_or_else(|err| panic!("parse {file}: {err}"));
        extract_rust_calls_items(&parsed.items, String::new(), file, &maps, &mut calls);
    }
    calls.sort();
    calls.dedup();
    calls
}

fn extract_rust_calls_items(
    items: &[Item],
    prefix: String,
    file: &str,
    maps: &HashSet<String>,
    calls: &mut Vec<(String, String, String)>,
) {
    for item in items {
        match item {
            Item::Fn(func) => {
                let mut walk = RustOpWalk {
                    maps,
                    file,
                    function: format!("{prefix}{}", func.sig.ident),
                    ops: Vec::new(),
                    calls: Vec::new(),
                };
                walk.walk_block(&func.block);
                for callee in walk.calls {
                    calls.push((file.to_string(), walk.function.clone(), callee));
                }
            }
            Item::Mod(module) => {
                if let Some((_, content)) = &module.content {
                    extract_rust_calls_items(
                        content,
                        format!("{prefix}{}::", module.ident),
                        file,
                        maps,
                        calls,
                    );
                }
            }
            Item::Impl(block) => {
                for inner in &block.items {
                    if let syn::ImplItem::Fn(method) = inner {
                        let mut walk = RustOpWalk {
                            maps,
                            file,
                            function: format!("{prefix}{}", method.sig.ident),
                            ops: Vec::new(),
                            calls: Vec::new(),
                        };
                        walk.walk_block(&method.block);
                        for callee in walk.calls {
                            calls.push((file.to_string(), walk.function.clone(), callee));
                        }
                    }
                }
            }
            Item::Trait(tr) => {
                for inner in &tr.items {
                    if let syn::TraitItem::Fn(method) = inner
                        && let Some(default) = &method.default
                    {
                        let mut walk = RustOpWalk {
                            maps,
                            file,
                            function: format!("{prefix}{}::{}", tr.ident, method.sig.ident),
                            ops: Vec::new(),
                            calls: Vec::new(),
                        };
                        walk.walk_block(default);
                        for callee in walk.calls {
                            calls.push((file.to_string(), walk.function.clone(), callee));
                        }
                    }
                }
            }
            _ => {}
        }
    }
}
