//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Start-map wiring: C extraction, exit/exec pins, call tables.

use std::collections::{HashMap, HashSet};

use super::c_tokens::{
    Tok, TokKind, match_forward, split_functions, split_preproc, tokenize_lines,
};
use super::{read_source, repo_root};
use syn::Item;
use syn::visit::Visit;

use super::start_checks::{
    COpWalk, check_delete_keys_match_inserts, collect_c_calls, collect_c_params,
    resolve_param_map_inner, split_c_args, tokens_text,
};
use super::start_records::{MapOp, OpCheck, RustOpWalk};

/// Extract map ops from C sources via helper numbers (2 = update, 3/157
/// = delete). File names are short (`task_owner.c`). Map targets that
/// are bare params resolve through BPF callers; unresolvable ones pin
/// as `param:<name>` for explicit acknowledgment.
pub(crate) fn extract_c_ops(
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
pub(crate) fn c_op_map_arg(
    files: &[(String, String)],
    file: &str,
    function: &str,
    key: &str,
) -> String {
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
pub(crate) fn rust_function_body(text: &str, name: &str) -> String {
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

struct MethodProbe<'a> {
    method: &'a str,
    found: bool,
}

impl<'ast> syn::visit::Visit<'ast> for MethodProbe<'_> {
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if node.method == self.method {
            self.found = true;
        }
        syn::visit::visit_expr_method_call(self, node);
    }
}

/// True when the named Rust function body contains a `.method(...)` call,
/// detected on parsed syntax (not text) so a rename or re-form fails the pin.
pub(crate) fn rust_body_uses_method(text: &str, name: &str, method: &str) -> bool {
    let parsed: syn::File = syn::parse_str(text).expect("parse rust source");
    for item in &parsed.items {
        if let Item::Fn(func) = item
            && func.sig.ident == name
        {
            let mut probe = MethodProbe {
                method,
                found: false,
            };
            probe.visit_block(&func.block);
            return probe.found;
        }
    }
    panic!("rust function {name} exists");
}

/// Body tokens of a native function.
pub(crate) fn c_function_body(text: &str, name: &str) -> Vec<Tok> {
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

pub(crate) fn tokens_contain_call(body: &[Tok], callee: &str) -> bool {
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
pub(crate) fn exit_and_exec_roots_both_run_owner_cleanup() {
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
pub(crate) fn info_start_scrubbed_at_exit_and_exec() {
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
        scrub.contains("exit_retire_counted(pid_tgid, *slot)"),
        "scrub_info_exit must replay the live slots through the counted retire"
    );
    assert!(
        scrub.contains("INFO_LIVE.remove(&key)"),
        "scrub_info_exit must retire the live set row"
    );
    assert!(
        !scrub.contains("endpoint_capacity"),
        "scrub_info_exit must stay const-bounded, not sweep the runtime capacity"
    );
    let retire = rust_function_body(&info, "exit_retire_counted");
    assert!(
        retire.contains("INFO_START.remove(&slot_key)"),
        "exit_retire_counted must delete the replayed slot row"
    );
    let entry = rust_function_body(&info, "stash_info_entry");
    assert!(
        entry.contains("stash_info_counted(key, row)"),
        "stash_info_entry must track the stashed slot through the counted stash"
    );
    let ret = rust_function_body(&info, "p11_info_return");
    assert!(
        ret.contains("live_pop("),
        "p11_info_return must release the deleted row's slot"
    );
}

#[test]
pub(crate) fn instance_start_lru_self_reclaim_stays_pinned() {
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
pub(crate) fn wrong_key_delete_is_red() {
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
pub(crate) fn extract_all_helpers(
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
pub(crate) fn extract_rust_ops(files: &[(String, String)], maps: &HashSet<String>) -> Vec<MapOp> {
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

pub(crate) fn extract_rust_ops_items(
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
                    checks: Vec::new(),
                    calls: Vec::new(),
                };
                walk.walk_block(&func.block, true);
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
                            checks: Vec::new(),
                            calls: Vec::new(),
                        };
                        walk.walk_block(&method.block, true);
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
                            checks: Vec::new(),
                            calls: Vec::new(),
                        };
                        walk.walk_block(default, true);
                        ops.extend(walk.ops);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Every mutating map op with its result disposition (checked vs
/// discarded). Shares the op walker's traversal, so the check view
/// can never disagree with the op table on which ops exist.
pub(crate) fn extract_rust_op_checks(
    files: &[(String, String)],
    maps: &HashSet<String>,
) -> Vec<OpCheck> {
    let mut checks = Vec::new();
    for (file, text) in files {
        let parsed: syn::File =
            syn::parse_str(text).unwrap_or_else(|err| panic!("parse {file}: {err}"));
        extract_rust_op_checks_items(&parsed.items, String::new(), file, maps, &mut checks);
    }
    checks.sort();
    checks.dedup();
    checks
}

pub(crate) fn extract_rust_op_checks_items(
    items: &[Item],
    prefix: String,
    file: &str,
    maps: &HashSet<String>,
    checks: &mut Vec<OpCheck>,
) {
    for item in items {
        match item {
            Item::Fn(func) => {
                let mut walk = RustOpWalk {
                    maps,
                    file,
                    function: format!("{prefix}{}", func.sig.ident),
                    ops: Vec::new(),
                    checks: Vec::new(),
                    calls: Vec::new(),
                };
                walk.walk_block(&func.block, true);
                checks.extend(walk.checks);
            }
            Item::Mod(module) => {
                if let Some((_, content)) = &module.content {
                    extract_rust_op_checks_items(
                        content,
                        format!("{prefix}{}::", module.ident),
                        file,
                        maps,
                        checks,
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
                            checks: Vec::new(),
                            calls: Vec::new(),
                        };
                        walk.walk_block(&method.block, true);
                        checks.extend(walk.checks);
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
                            checks: Vec::new(),
                            calls: Vec::new(),
                        };
                        walk.walk_block(default, true);
                        checks.extend(walk.checks);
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
pub(crate) fn extract_rust_calls(files: &[(String, String)]) -> Vec<(String, String, String)> {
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

pub(crate) fn extract_rust_calls_items(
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
                    checks: Vec::new(),
                    calls: Vec::new(),
                };
                walk.walk_block(&func.block, true);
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
                            checks: Vec::new(),
                            calls: Vec::new(),
                        };
                        walk.walk_block(&method.block, true);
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
                            checks: Vec::new(),
                            calls: Vec::new(),
                        };
                        walk.walk_block(default, true);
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
