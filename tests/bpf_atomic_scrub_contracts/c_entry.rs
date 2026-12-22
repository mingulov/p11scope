//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! C scanner entry point, driver passes and contract tests.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::allow::Allowlist;
use super::c_tables::{
    CScan, Ctx, FileFns, READ_MACROS, SINK_MACROS, SOURCE_HELPERS, SOURCE_LITERALS, STORE_MACROS,
    TYPE_KEYWORDS, is_qualifier,
};
use super::c_tokens::{
    Tok, TokKind, extract_helpers, split_functions, split_preproc, tokenize_lines,
};
use super::{
    NATIVE_ROLES, NativeInputs, assert_no_violations, assert_sites_and_allowlist, read_source,
    repo_root,
};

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

pub(crate) fn analyze_one(ctx: &mut Ctx, file: &str, name: &str, typedefs: &HashSet<String>) {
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
pub(crate) fn collect_extern_ptr_decls(
    tokens: &[Tok],
    file: &str,
    out: &mut BTreeSet<(String, String)>,
) {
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

pub(crate) fn extern_ptr_decl_name(stmt: &[Tok]) -> Option<String> {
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

pub(crate) fn collect_lookup_like(
    tokens: &[Tok],
    file: &str,
    out: &mut BTreeSet<(String, String)>,
) {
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
pub(crate) fn harvest_typedefs(tokens: &[Tok]) -> HashSet<String> {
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

pub(crate) fn load_native_inputs() -> NativeInputs {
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
pub(crate) fn c_map_values_have_no_unclassified_mutation() {
    let (files, headers) = load_native_inputs();
    let mut allow = Allowlist::load_lang("c");
    let output = scan_c_sources(&files, &headers, &mut allow);
    assert_no_violations(&output.scan.violations, "c");
    assert_sites_and_allowlist(output.scan.sites.clone(), &allow, "c");
}

#[test]
pub(crate) fn c_splitter_claims_every_function() {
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
pub(crate) const KNOWN_LOOKUP_LIKE: &[&str] = &[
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
    "lookup_exact_word",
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
pub(crate) fn c_lookup_like_callees_are_known() {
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
pub(crate) const KNOWN_IF0: &[(&str, usize)] = &[];

#[test]
pub(crate) fn c_if0_regions_are_pinned() {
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
pub(crate) const KNOWN_PLAIN_PTR: &[(&str, &str)] = &[
    ("image_bank.c", "bank_route_for"),
    ("image_bank_harness.c", "concurrent_worker"),
    ("loader_gate_harness_scenarios.c", "ack_then_signal"),
    ("loader_gate_harness_scenarios.c", "admit_then_signal"),
    ("loader_gate_harness_scenarios.c", "bulk_ack"),
    ("loader_gate_harness_scenarios.c", "bulk_admit"),
    ("loader_gate_harness_scenarios.c", "bulk_retire"),
    ("loader_gate_harness.c", "gate_lookup"),
    ("loader_gate_harness_schedule.c", "gate_explore_worker_main"),
    ("loader_gate_harness_held.c", "gate_op_worker"),
    ("loader_gate_harness_stress.c", "gate_stress_hitter_main"),
    ("loader_gate_harness_stress.c", "gate_stress_producer_main"),
    ("loader_gate_harness_scenarios.c", "hit_thread"),
    ("loader_gate_harness_scenarios.c", "wait_then_ack"),
    ("loader_gate_harness_scenarios.c", "wait_then_admit"),
    ("object_journal.c", "p11_journal_reserve"),
    ("object_journal.c", "txn_reserve"),
    ("vma_identity.c", "ident_seq"),
    ("vma_identity_harness.c", "host_anchor_find"),
    ("vma_identity_harness.c", "host_impl_lookup"),
];

#[test]
pub(crate) fn c_ptr_returners_are_taint_reviewed() {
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
pub(crate) const FN_MACRO_ROLES: &[(&str, &str)] = &[
    ("ARRAY", "benign"),
    ("CHECK", "benign"),
    ("EXEC_EXISTS", "benign"),
    ("EXEC_LSHIFT", "benign"),
    ("EXEC_READ", "store"),
    ("EXEC_RSHIFT", "benign"),
    ("EXEC_SIGNED", "benign"),
    ("EXEC_SIZE", "benign"),
    ("GATE_CAS", "sink"),
    ("GATE_COUNT_LOAD", "read"),
    ("GATE_LOAD", "read"),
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
    ("INST_FIELD_EXISTS", "benign"),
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
    ("WORD", "benign"),
    ("TYPE", "benign"),
    ("UINT", "benign"),
    ("__type", "benign"),
    ("__uint", "benign"),
    ("p11_field_exists", "benign"),
];

#[test]
pub(crate) fn c_function_like_macros_are_classified() {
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
pub(crate) const HELPER_BINDINGS: &[(&str, u64)] = &[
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
pub(crate) fn c_helper_bindings_are_pinned() {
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
