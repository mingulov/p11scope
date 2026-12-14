//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Start-map checks: key pins, links, scrub coverage tests.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::NATIVE_ROLES;
use super::c_tokens::{
    Tok, TokKind, match_forward, split_functions, split_preproc, tokenize_lines,
};

use super::start_records::{
    MapOp, extract_all_ops, load_native_files, load_records, load_rust_files, normalize_key,
    rust_keyed_maps,
};
use super::start_wiring::extract_rust_calls;

#[test]
pub(crate) fn start_keyed_maps_are_exactly_the_pinned_set() {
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
pub(crate) fn start_map_ops_match_records() {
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
pub(crate) fn key_identity(key: &str) -> String {
    let trimmed = key.trim();
    let stripped = trimmed.strip_prefix('&').unwrap_or(trimmed).trim();
    stripped.split_whitespace().collect::<Vec<_>>().join("")
}

/// The structural key pin: every delete key must equal an insert key
/// of the same map (modulo reference shape). A wrong-key delete fails
/// even when the map name is right.
pub(crate) fn check_delete_keys_match_inserts(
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
pub(crate) fn start_map_delete_keys_match_inserts() {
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
pub(crate) fn start_map_param_targets_are_acknowledged() {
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
pub(crate) fn start_map_delete_links_are_complete() {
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
pub(crate) fn start_map_scrubbed_covers_exit_and_exec() {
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
pub(crate) fn c_function_idents(
    files: &[(String, String)],
    file: &str,
    function: &str,
) -> HashSet<String> {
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
pub(crate) fn start_map_exit_exec_wiring_is_pinned() {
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
pub(crate) fn start_map_wrong_key_red_control() {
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
pub(crate) fn native_keyed_maps(
    files: &[(String, String)],
    key_type: &str,
) -> Vec<(String, String)> {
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
pub(crate) fn split_c_args(tokens: &[Tok]) -> Vec<&[Tok]> {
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

pub(crate) fn tokens_text(tokens: &[Tok]) -> String {
    normalize_key(
        &tokens
            .iter()
            .map(|token| token.text.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

pub(crate) struct COpWalk<'a> {
    pub(crate) helpers: &'a HashMap<String, u64>,
    pub(crate) file: &'a str,
    pub(crate) function: String,
    pub(crate) ops: Vec<MapOp>,
}

impl<'a> COpWalk<'a> {
    pub(crate) fn walk_tokens(&mut self, tokens: &[Tok]) {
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
pub(crate) fn bpf_role_files() -> HashSet<String> {
    NATIVE_ROLES
        .iter()
        .filter(|(_, role)| *role == "LINKED" || *role == "STANDALONE_PROD")
        .map(|(unit, _)| unit.to_string())
        .collect()
}

pub(crate) fn collect_c_calls(
    files: &[(String, String)],
) -> Vec<(String, String, String, Vec<String>)> {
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
pub(crate) fn collect_c_params(
    files: &[(String, String)],
) -> HashMap<(String, String), Vec<Option<String>>> {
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
pub(crate) fn resolve_param_map_inner(
    op_file: &str,
    op_function: &str,
    param: &str,
    calls: &[(String, String, String, Vec<String>)],
    params: &HashMap<(String, String), Vec<Option<String>>>,
) -> BTreeSet<String> {
    pub(crate) fn concrete_map(expr: &str) -> Option<&str> {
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
    pub(crate) fn bare_ident(expr: &str) -> Option<&str> {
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

/// BPF call-site form pin: `live_pop` must remove the live slot with the
/// top-only `pop_top_if` form. An any-match `pop_slot` mutant releases a
/// slot the top-only form keeps after a missed inner return — an
/// observable divergence (killed here); the drain-model module note
/// records when the two forms coincide and diverge.
/// Mutating-op census with result dispositions for the info
/// lifecycle: every insert/remove in `inventory_info.rs`, pinned with
/// whether its result flows somewhere (checked) or is discarded.
/// A new op, or a check added or removed, fails here until the table
/// dispositions it. Checked rows count their failure in an evidence
/// cell; unchecked rows are safe only for the reason given, argued
/// at the site too:
///
/// - stash_info_counted/INFO_LIVE/insert (checked): a failed
///   set-row insert counts `INSERT_FAILURES` and skips the stash —
///   a row the drain could not find is never stashed.
/// - stash_info_counted/INFO_START/insert (checked): failure undoes
///   the push and counts `INSERT_FAILURES` — no push without a row.
/// - live_pop/INFO_LIVE/remove+insert (unchecked): the row was just
///   read, so the delete names an existing key and the insert
///   updates it; the owner thread is the sole writer of its rows on
///   a preallocated map, so neither can fail.
/// - exit_retire_counted/INFO_START/remove (checked): a present row
///   is an abandoned in-flight call and counts
///   `ABANDONED_CALLS`; absent is normal (an out-of-order return
///   deleted the row while the slot stayed live).
/// - scrub_info_exit/INFO_LIVE/remove (unchecked): the row was just
///   read; same single-writer argument.
/// - stash_info_entry/INFO_START/remove (unchecked): deletes any
///   stale row on the unavailable path; absent is normal.
/// - p11_info_return/INFO_START/remove (unchecked): every return
///   deletes its row; absent is normal (out-of-scope, revoked, or
///   already drained), and a present row's delete cannot fail.
#[test]
pub(crate) fn info_lifecycle_mutating_ops_are_exactly_the_pinned_set() {
    let (records, _, _) = load_records();
    let rust_maps: HashSet<String> = records
        .iter()
        .filter(|(_, record)| record.lang == "rust")
        .map(|(name, _)| name.clone())
        .collect();
    let rust_files = load_rust_files();
    let mut actual: Vec<(String, String, String, bool)> =
        super::start_wiring::extract_rust_op_checks(&rust_files, &rust_maps)
            .into_iter()
            .filter(|check| check.file == "inventory_info.rs")
            .map(|check| (check.function, check.kind, check.map, check.checked))
            .collect();
    actual.sort();
    actual.dedup();
    let expected: Vec<(String, String, String, bool)> = [
        ("exit_retire_counted", "delete", "INFO_START", true),
        ("live_pop", "delete", "INFO_LIVE", false),
        ("live_pop", "insert", "INFO_LIVE", false),
        ("p11_info_return", "delete", "INFO_START", false),
        ("scrub_info_exit", "delete", "INFO_LIVE", false),
        ("stash_info_counted", "insert", "INFO_LIVE", true),
        ("stash_info_counted", "insert", "INFO_START", true),
        ("stash_info_entry", "delete", "INFO_START", false),
    ]
    .into_iter()
    .map(|(function, kind, map, checked)| {
        (
            function.to_string(),
            kind.to_string(),
            map.to_string(),
            checked,
        )
    })
    .collect();
    assert_eq!(
        actual, expected,
        "info mutating-op drift: disposition the new op or restored check above"
    );
}

/// Reserve failures are counted, never silent: `reserve_discovery`
/// bumps the ring-loss counter on its failure arm, so every
/// `let Some ... else return` above it rides an already-counted
/// loss. A mutant that drops the bump fails here.
#[test]
pub(crate) fn reserve_discovery_counts_its_ring_loss() {
    let rust_files = load_rust_files();
    let calls = extract_rust_calls(&rust_files);
    assert!(
        calls.iter().any(|(file, caller, callee)| {
            file == "main.rs" && caller == "reserve_discovery" && callee == "bump_discovery_counter"
        }),
        "reserve_discovery must bump the ring-loss counter on failure"
    );
}

#[test]
pub(crate) fn live_pop_uses_top_only_pop_form() {
    let rust_files = load_rust_files();
    let text = rust_files
        .iter()
        .find(|(short, _)| short == "inventory_info.rs")
        .map(|(_, text)| text)
        .expect("inventory_info.rs is a scanned file");
    assert!(
        super::start_wiring::rust_body_uses_method(text, "live_pop", "pop_top_if"),
        "live_pop must pop via pop_top_if (top-only); any-match pop changes drain order"
    );
}
