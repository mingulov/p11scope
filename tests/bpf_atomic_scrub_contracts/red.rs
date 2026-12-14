//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! RED controls: synthetic snippets, one per known evasion form. Each
//! test feeds a hostile snippet through the structural scanners and
//! asserts a violation. If a scanner ever goes blind to a form, its
//! control fails first, before any production classification changes.

use super::allow::Allowlist;

fn scan_rust_snippet(text: &str) -> (usize, Vec<String>) {
    let mut allow = Allowlist::empty();
    let scan = super::rust_scan::scan_rust_source("red.rs", text, &mut allow);
    let rendered = scan
        .violations
        .iter()
        .map(super::Violation::display)
        .collect();
    (scan.violations.len(), rendered)
}

fn scan_c_snippet(text: &str) -> (usize, Vec<String>) {
    let mut allow = Allowlist::empty();
    let files = vec![("red.c".to_string(), text.to_string())];
    let output = super::c_entry::scan_c_sources(&files, &[], &mut allow);
    let rendered = output
        .scan
        .violations
        .iter()
        .map(super::Violation::display)
        .collect();
    (output.scan.violations.len(), rendered)
}

fn assert_rust_red(name: &str, text: &str) {
    let (count, rendered) = scan_rust_snippet(text);
    assert!(
        count > 0,
        "RED control {name} went GREEN: the scanner no longer sees this evasion form"
    );
    let _ = rendered;
}

fn assert_c_red(name: &str, text: &str) {
    let (count, rendered) = scan_c_snippet(text);
    assert!(
        count > 0,
        "RED control {name} went GREEN: the scanner no longer sees this evasion form"
    );
    let _ = rendered;
}

fn rust_lookup() -> &'static str {
    "let cell = map.get_ptr_mut(key)?;\n"
}

#[test]
fn rust_alias_store_is_red() {
    assert_rust_red(
        "rust-alias",
        &format!(
            "fn f(map: &Map, key: &Key) {{\n{body}    let q = cell;\n    *q += 1;\n}}\n",
            body = rust_lookup(),
        ),
    );
}

#[test]
fn rust_helper_store_is_red() {
    assert_rust_red(
        "rust-helper",
        &format!(
            "fn bump(cell: *mut u64) {{ unsafe {{ *cell += 1; }} }}\nfn f(map: &Map, key: &Key) {{\n{body}    bump(cell);\n}}\n",
            body = rust_lookup(),
        ),
    );
}

#[test]
fn rust_pointer_method_store_is_red() {
    assert_rust_red(
        "rust-pointer-method",
        &format!(
            "fn f(map: &Map, key: &Key) {{\n{body}    unsafe {{ cell.add(1).write(7); }}\n}}\n",
            body = rust_lookup(),
        ),
    );
}

#[test]
fn rust_paren_deref_store_is_red() {
    assert_rust_red(
        "rust-paren-deref",
        &format!(
            "fn f(map: &Map, key: &Key) {{\n{body}    unsafe {{ *((cell)) = 9; }}\n}}\n",
            body = rust_lookup(),
        ),
    );
}

#[test]
fn rust_split_line_store_is_red() {
    assert_rust_red(
        "rust-split-line",
        &format!(
            "fn f(map: &Map, key: &Key) {{\n{body}    unsafe {{\n        *cell\n            +=\n            1;\n    }}\n}}\n",
            body = rust_lookup(),
        ),
    );
}

#[test]
fn rust_temp_cast_store_is_red() {
    assert_rust_red(
        "rust-temp",
        &format!(
            "fn f(map: &Map, key: &Key) {{\n{body}    let t = cell as *mut u64;\n    unsafe {{ *t = 3; }}\n}}\n",
            body = rust_lookup(),
        ),
    );
}

#[test]
fn rust_compensating_occurrence_is_red() {
    // A legitimate sink next to the store must not hide the store.
    assert_rust_red(
        "rust-compensating",
        &format!(
            "fn f(map: &Map, key: &Key) {{\n{body}    counter_add(cell, 1);\n    unsafe {{ *cell += 1; }}\n}}\n",
            body = rust_lookup(),
        ),
    );
}

#[test]
fn rust_closure_store_is_red() {
    assert_rust_red(
        "rust-closure",
        &format!(
            "fn f(map: &Map, key: &Key) {{\n{body}    let bump = || unsafe {{ *cell += 1; }};\n    bump();\n}}\n",
            body = rust_lookup(),
        ),
    );
}

#[test]
fn rust_ptr_write_path_is_red() {
    assert_rust_red(
        "rust-write-path",
        &format!(
            "fn f(map: &Map, key: &Key) {{\n{body}    unsafe {{ core::ptr::write(cell, 5); }}\n}}\n",
            body = rust_lookup(),
        ),
    );
}

#[test]
fn rust_inline_mod_store_is_red() {
    assert_rust_red(
        "rust-inline-mod",
        "mod inner {\n    pub fn f(map: &Map, key: &Key) {\n        let cell = map.get_ptr_mut(key)?;\n        unsafe { *cell += 1; }\n    }\n}\n",
    );
}

#[test]
fn rust_shared_sink_is_green() {
    // The shared atomic path must NOT be a violation (anti-overflag).
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    counter_add(cell, 1);\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count == 0,
        "shared sink flagged as a violation: {rendered:?}"
    );
}

fn c_lookup() -> &'static str {
    "    __u64 *p = bpf_map_lookup_elem(&map, &key);\n    if (!p) return 0;\n"
}

#[test]
fn c_alias_store_is_red() {
    assert_c_red(
        "c-alias",
        &format!(
            "int f(void) {{\n{body}    __u64 *q = p;\n    *q += 1;\n    return 0;\n}}\n",
            body = c_lookup(),
        ),
    );
}

#[test]
fn c_helper_store_is_red() {
    assert_c_red(
        "c-helper",
        &format!(
            "static void bump(__u64 *cell) {{ *cell += 1; }}\nint f(void) {{\n{body}    bump(p);\n    return 0;\n}}\n",
            body = c_lookup(),
        ),
    );
}

#[test]
fn c_paren_deref_store_is_red() {
    assert_c_red(
        "c-paren-deref",
        &format!(
            "int f(void) {{\n{body}    *((p)) = 9;\n    return 0;\n}}\n",
            body = c_lookup(),
        ),
    );
}

#[test]
fn c_member_self_rmw_is_red() {
    assert_c_red(
        "c-member-rmw",
        "struct row { __u64 count; };\nint f(void) {\n    struct row *p = bpf_map_lookup_elem(&map, &key);\n    if (!p) return 0;\n    p->count += 1;\n    return 0;\n}\n",
    );
}

#[test]
fn c_split_line_store_is_red() {
    assert_c_red(
        "c-split-line",
        &format!(
            "int f(void) {{\n{body}    *p\n        +=\n        1;\n    return 0;\n}}\n",
            body = c_lookup(),
        ),
    );
}

#[test]
fn c_temp_index_store_is_red() {
    assert_c_red(
        "c-temp-index",
        &format!(
            "int f(void) {{\n{body}    __u64 *t = p;\n    t[0] = 3;\n    return 0;\n}}\n",
            body = c_lookup(),
        ),
    );
}

#[test]
fn c_macro_store_is_red() {
    assert_c_red(
        "c-macro-store",
        &format!(
            "int f(void) {{\n{body}    IMG_STORE(p, 0, 3);\n    return 0;\n}}\n",
            body = c_lookup(),
        ),
    );
}

#[test]
fn c_unknown_sync_is_red() {
    assert_c_red(
        "c-unknown-sync",
        &format!(
            "int f(void) {{\n{body}    __sync_fetch_and_nand(p, 1);\n    return 0;\n}}\n",
            body = c_lookup(),
        ),
    );
}

#[test]
fn c_unknown_macro_is_red() {
    assert_c_red(
        "c-unknown-macro",
        &format!(
            "#define FROB(p, v) (*(p) = (v))\nint f(void) {{\n{body}    FROB(p, 3);\n    return 0;\n}}\n",
            body = c_lookup(),
        ),
    );
}

#[test]
fn c_member_call_is_red() {
    assert_c_red(
        "c-member-call",
        &format!(
            "int f(void) {{\n{body}    obj.sink(p);\n    return 0;\n}}\n",
            body = c_lookup(),
        ),
    );
}

#[test]
fn c_grouped_prefix_incr_is_red() {
    assert_c_red(
        "c-grouped-prefix-deref",
        &format!(
            "int f(void) {{\n{body}    ++((*p));\n    return 0;\n}}\n",
            body = c_lookup(),
        ),
    );
    assert_c_red(
        "c-grouped-prefix-member",
        "struct row { __u64 count; };\nint f(void) {\n    struct row *p = bpf_map_lookup_elem(&map, &key);\n    if (!p) return 0;\n    ++(p->count);\n    return 0;\n}\n",
    );
}

#[test]
fn c_inner_paren_postfix_incr_is_red() {
    assert_c_red(
        "c-inner-paren-postfix",
        &format!(
            "int f(void) {{\n{body}    (*p)++;\n    return 0;\n}}\n",
            body = c_lookup(),
        ),
    );
}

#[test]
fn c_helper_pointer_source_is_red() {
    assert_c_red(
        "c-helper-ptr",
        "static void *(*lookup)(void *, const void *) = (void *)1;\nint f(void) {\n    __u64 *p = lookup(&map, &key);\n    if (!p) return 0;\n    *p += 1;\n    return 0;\n}\n",
    );
}

#[test]
fn c_macro_member_dest_is_red() {
    assert_c_red(
        "c-macro-member-dest",
        "struct row { __u64 state; };\nint f(void) {\n    struct row *p = bpf_map_lookup_elem(&map, &key);\n    if (!p) return 0;\n    IMG_STORE(p->state, 7);\n    return 0;\n}\n",
    );
}

#[test]
fn c_probe_read_tainted_src_is_green() {
    // A tainted SOURCE with a plain destination is a read, not a store.
    let (count, rendered) = scan_c_snippet(&format!(
        "int f(void) {{\n{body}    __u64 local;\n    P11_READ(local, *p);\n    return 0;\n}}\n",
        body = c_lookup(),
    ));
    assert!(
        count == 0,
        "tainted read source flagged as a violation: {rendered:?}"
    );
}

#[test]
fn c_unsigned_decl_is_green() {
    // `unsigned stamp;` is a declaration: assigning a tainted value to
    // the local must not report an undeclared-global store.
    let (count, rendered) = scan_c_snippet(&format!(
        "int f(void) {{\n{body}    unsigned stamp;\n    stamp = (unsigned)*p;\n    return (int)stamp;\n}}\n",
        body = c_lookup(),
    ));
    assert!(
        count == 0,
        "local assignment flagged as a violation: {rendered:?}"
    );
}

#[test]
fn c_member_index_store_is_red() {
    assert_c_red(
        "c-member-index",
        "struct row { __u64 cookies[64]; };\nint f(void) {\n    struct row *p = bpf_map_lookup_elem(&map, &key);\n    if (!p) return 0;\n    p->cookies[3] = 9;\n    return 0;\n}\n",
    );
}

#[test]
fn c_cast_deref_store_is_red() {
    assert_c_red(
        "c-cast-deref",
        &format!(
            "int f(void) {{\n{body}    *(unsigned long *)(p + 8) = 7;\n    return 0;\n}}\n",
            body = c_lookup(),
        ),
    );
}

#[test]
fn c_index_member_store_is_red() {
    assert_c_red(
        "c-index-member",
        "struct row { __u64 state; };\nint f(void) {\n    struct row *p = bpf_map_lookup_elem(&map, &key);\n    if (!p) return 0;\n    p[2].state = 9;\n    return 0;\n}\n",
    );
}

#[test]
fn c_out_param_value_flow_is_green() {
    // `*out = <tainted value>` through a stack-owned out-param must not
    // taint the POINTER: later stores through it are still stack stores.
    let (count, rendered) = scan_c_snippet(
        "static void fill(__u64 *out, __u64 *cell) { *out = *cell; *out = 9; }\nint f(void) {\n    __u64 *p = bpf_map_lookup_elem(&map, &key);\n    if (!p) return 0;\n    __u64 v;\n    fill(&v, p);\n    return 0;\n}\n",
    );
    assert!(
        count == 0,
        "stack out-param flow flagged as a violation: {rendered:?}"
    );
}

#[test]
fn c_outer_paren_postfix_bump_is_green() {
    // `*((p))++` bumps the pointer: no store (anti-overflag).
    let (count, rendered) = scan_c_snippet(&format!(
        "int f(void) {{\n{body}    *((p))++;\n    return 0;\n}}\n",
        body = c_lookup(),
    ));
    assert!(
        count == 0,
        "pointer bump flagged as a violation: {rendered:?}"
    );
}

#[test]
fn c_shared_sink_is_green() {
    let (count, rendered) = scan_c_snippet(&format!(
        "int f(void) {{\n{body}    __sync_fetch_and_add(p, 1);\n    return 0;\n}}\n",
        body = c_lookup(),
    ));
    assert!(
        count == 0,
        "shared sink flagged as a violation: {rendered:?}"
    );
}

#[test]
fn rust_single_expression_int_cast_is_red() {
    // M8 boundary: `*mut -> usize -> *mut` in one expression was
    // already killed; this control locks the boundary.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    unsafe {{ *(cell as usize as *mut u64) = 1; }}\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":f: deref_store:")),
        "single-expression laundering went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_two_statement_int_laundering_is_red() {
    // M8b: the two-statement form washed taint through `usize`
    // until casts stopped laundering. The violation must be the
    // recast dereference store, not incidental noise.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    let addr = cell as usize;\n    let back = addr as *mut u64;\n    unsafe {{ *back = (*back).saturating_add(1); }}\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":f: deref_store:")),
        "two-statement laundering went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_unused_int_cast_is_red() {
    // Fix4 doctrine change (controller ruling C): a cast of a
    // tainted value refuses even when never dereferenced. Taint
    // alone is still not a violation (see
    // rust_unused_source_binding_is_green), but laundering-shaped
    // operations on tainted values fail closed. This replaces the
    // fix3 green control of the same snippet.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    let addr = cell as usize;\n    let _ = addr;\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains("cast_tainted")),
        "unused integer cast went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_self_shadow_int_roundtrip_is_red() {
    // Devin fix3 F1a: same-name shadowing through `usize` and back
    // must not launder. The casts refuse regardless of binding
    // order, and the store still fires.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    let cell = cell as usize;\n    let cell = cell as *mut u64;\n    unsafe {{ *cell = (*cell).saturating_add(1); }}\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count > 0
            && rendered.iter().any(|line| line.contains("cast_tainted"))
            && rendered
                .iter()
                .any(|line| line.contains(":f: deref_store:")),
        "self-shadowing roundtrip went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_decoy_sink_self_shadow_is_red() {
    // Devin fix3 F1b: a decoy copy keeping the legitimate sink
    // visible must not hide the shadowed laundering plus the plain
    // non-atomic read-modify-write.
    assert_rust_red(
        "rust-decoy-shadow",
        &format!(
            "fn f(map: &Map, key: &Key) {{\n{body}    let atom = cell;\n    let cell = cell as usize;\n    let cell = cell as *mut u64;\n    unsafe {{ *cell = (*cell).saturating_add(1); }}\n    counter_add(atom, 1);\n}}\n",
            body = rust_lookup(),
        ),
    );
}

#[test]
fn rust_same_name_copy_is_red() {
    // Devin fix3 F1 (simple form): `let cell = cell;` is a
    // re-binding outside the allowlist and refuses; the store
    // still fires through the fail-closed taint.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    let cell = cell;\n    unsafe {{ *cell = 1; }}\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count > 0
            && rendered.iter().any(|line| line.contains("rebind_tainted"))
            && rendered
                .iter()
                .any(|line| line.contains(":f: deref_store:")),
        "same-name copy went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_bare_rebind_refused() {
    // Ruling C: a bare re-binding of a tainted value is outside
    // the allowlist and refuses even when the rebound name only
    // reaches the shared sink.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    let atom = cell;\n    counter_add(atom, 1);\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains("rebind_tainted")),
        "bare rebind went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_tainted_method_unlisted_is_red() {
    // Savant fix3 finding 3 (method form): a non-allowlisted
    // method call on tainted refuses; the cast refuses too.
    assert_rust_red(
        "rust-unlisted-method",
        &format!(
            "fn f(map: &Map, key: &Key) {{\n{body}    let addr = (cell as usize).saturating_add(4);\n    let p = addr as *mut u64;\n    unsafe {{ *p = 1; }}\n}}\n",
            body = rust_lookup(),
        ),
    );
}

#[test]
fn rust_wrapping_add_refused() {
    // Pointer arithmetic on a tainted receiver is outside the
    // allowlist (no production use) and refuses even when the
    // result only reaches the shared sink.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    let p = cell.wrapping_add(1);\n    counter_add(p, 1);\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains("method_call")),
        "wrapping_add went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_tainted_assign_refused() {
    // Ruling C: assigning a tainted value over a name is a
    // re-binding outside the allowlist and refuses.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    cell = cell;\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains("assign_tainted")),
        "tainted assign went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_tainted_for_refused() {
    // Ruling C: a `for` binding over a tainted value is outside
    // the allowlist and refuses.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    for x in cell {{}}\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains("rebind_tainted")),
        "tainted for-binding went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_reborrow_refused() {
    // `&*cell` forms a pointer alias, not a pure read: the
    // re-binding refuses even though the shared reborrow itself
    // cannot store.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    let p = &*cell;\n    counter_add(cell, 1);\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains("rebind_tainted")),
        "reborrow went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_non_some_pattern_on_tainted_refused() {
    // Only `Some(x)` unwraps a tainted `Option`: a tuple pattern
    // over one refuses.
    let (count, rendered) = scan_rust_snippet(
        "fn f(map: &Map, key: &Key) {\n    let opt = map.get_ptr_mut(key);\n    if let (a, b) = opt {}\n}\n",
    );
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains("rebind_tainted")),
        "non-Some pattern went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_source_combinator_refused() {
    // Option combinators on a taint source have no production
    // use: production unwraps syntactically (`if let`, `let else`,
    // `?`, `match`), so a method unwrap refuses.
    let (count, rendered) = scan_rust_snippet(
        "fn f(map: &Map, key: &Key) {\n    let x = map.get_ptr_mut(key).map(|v| v);\n}\n",
    );
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains("method_call")),
        "source combinator went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_call_result_binding_allowed() {
    // Allowlist: binding a call result propagates taint (no
    // refusal); the tracked name still reaches the sink cleanly.
    // Non-vacuity is split: the sink site below proves the call
    // edge was analyzed (not skipped), while
    // rust_tail_return_propagates_is_red and
    // rust_explicit_return_propagates_is_red prove the taint
    // actually propagates (both fail if it does not).
    let mut allow = Allowlist::empty();
    let scan = super::rust_scan::scan_rust_source(
        "red.rs",
        "fn id(x: *mut u64) -> *mut u64 {\n    x\n}\nfn f(map: &Map, key: &Key) {\n    let cell = map.get_ptr_mut(key)?;\n    let y = id(cell);\n    counter_add(y, 1);\n}\n",
        &mut allow,
    );
    let rendered: Vec<String> = scan
        .violations
        .iter()
        .map(super::Violation::display)
        .collect();
    assert!(
        scan.violations.is_empty(),
        "call-result binding refused: {rendered:?}"
    );
    assert!(
        scan.sites
            .iter()
            .any(|site| site.function == "f" && site.via == "sink:counter_add"),
        "call edge not analyzed: {:?}",
        scan.sites.iter().collect::<Vec<_>>()
    );
}

#[test]
fn rust_unwrap_forms_allowed() {
    // Allowlist: all three `Option`-unwrap spellings of a tainted
    // option stay green (same value, compiler-enforced).
    let (count, rendered) = scan_rust_snippet(
        "fn f(map: &Map, key: &Key) {\n    let opt = map.get_ptr_mut(key);\n    if let Some(v) = opt {\n        counter_add(v, 1);\n    }\n    let opt2 = map.get_ptr_mut(key);\n    let w = opt2?;\n    counter_add(w, 1);\n    let opt3 = map.get_ptr_mut(key);\n    match opt3 {\n        Some(u) => counter_add(u, 1),\n        None => {}\n    }\n}\n",
    );
    assert!(count == 0, "unwrap form refused: {rendered:?}");
}

#[test]
fn rust_pure_read_allowed() {
    // Allowlist: binding a dereference read yields data, which is
    // clean; turning data back into a pointer still refuses at
    // the cast (see rust_unused_int_cast_is_red).
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    let x = unsafe {{ *cell }};\n    counter_add(cell, 1);\n    let _ = x;\n}}\n",
        body = rust_lookup(),
    ));
    assert!(count == 0, "pure read refused: {rendered:?}");
}

#[test]
fn rust_unused_source_binding_is_green() {
    // Taint alone is still not a violation: an unused tainted
    // binding with no laundering-shaped operation stays green.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}}}\n",
        body = rust_lookup(),
    ));
    assert!(count == 0, "unused tainted binding refused: {rendered:?}");
}

#[test]
fn rust_macro_sink_recorded() {
    // A sink through `addr_of_mut!` records its site (it was
    // invisible: macro tokens are opaque to the ident visitor).
    let mut allow = Allowlist::empty();
    let scan = super::rust_scan::scan_rust_source(
        "red.rs",
        &format!(
            "fn f(map: &Map, key: &Key) {{\n{body}    counter_add(core::ptr::addr_of_mut!((*cell).count), 1);\n}}\n",
            body = rust_lookup(),
        ),
        &mut allow,
    );
    assert!(
        scan.violations.is_empty(),
        "macro sink flagged: {:?}",
        scan.violations
            .iter()
            .map(super::Violation::display)
            .collect::<Vec<_>>()
    );
    assert!(
        scan.sites.iter().any(|site| site.via == "sink:counter_add"),
        "macro sink not recorded: {:?}",
        scan.sites.iter().collect::<Vec<_>>()
    );
}

#[test]
fn rust_nested_method_in_tainted_arg_is_red() {
    // A refusing form nested inside a tainted call argument cannot
    // hide behind the hand-off: arguments are walked as well as
    // handed off.
    let (count, rendered) = scan_rust_snippet(
        "fn f(cell: *mut u64) {\n    counter_add(cell, 1);\n}\nfn g(map: &Map, key: &Key) {\n    let cell = map.get_ptr_mut(key)?;\n    f(cell.wrapping_add(1));\n}\n",
    );
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains("method_call")),
        "nested method went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_macro_deref_store_is_red() {
    // A plain store through an `addr_of_mut!` address is a
    // dereference store even though the macro hides the ident.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    unsafe {{ *core::ptr::addr_of_mut!((*cell).count) = 1; }}\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains("deref_store")),
        "macro deref store went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_let_else_diverge_store_is_red() {
    // Stores in a `let else` divergence are walked under the
    // outer environment; skipping the block would hide them.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    let Some(x) = map.get_ptr_mut(key) else {{ unsafe {{ *cell = 1; }} return; }};\n    counter_add(x, 1);\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":f: deref_store:")),
        "diverge store went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_tail_return_propagates_is_red() {
    // A source value returned as a bare tail propagates: the
    // caller binds taint, and the store through it refuses.
    let (count, rendered) = scan_rust_snippet(
        "fn src(map: &Map, key: &Key) -> *mut u64 {\n    map.get_ptr_mut(key)\n}\nfn sink(map: &Map, key: &Key) {\n    let p = src(map, key);\n    unsafe { *p = 1; }\n}\n",
    );
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":sink: deref_store:")),
        "tail-return propagation went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_explicit_return_propagates_is_red() {
    // Same propagation through an explicit `return`.
    let (count, rendered) = scan_rust_snippet(
        "fn src(map: &Map, key: &Key) -> *mut u64 {\n    return map.get_ptr_mut(key);\n}\nfn sink(map: &Map, key: &Key) {\n    let p = src(map, key);\n    unsafe { *p = 1; }\n}\n",
    );
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":sink: deref_store:")),
        "return propagation went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_closure_call_propagates_is_red() {
    // A closure returning a source propagates through the
    // closure call: the binding is tainted, the store refuses.
    let (count, rendered) = scan_rust_snippet(
        "fn f(map: &Map, key: &Key) {\n    let c = || map.get_ptr_mut(key);\n    let p = c();\n    unsafe { *p = 1; }\n}\n",
    );
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains("deref_store")),
        "closure-call propagation went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_struct_pattern_source_is_red() {
    // A struct pattern over a taint source is outside the
    // accepted binding patterns (ident, `Some`, `?`): refuse.
    let (count, rendered) = scan_rust_snippet(
        "fn f(map: &Map, key: &Key) {\n    let Pair { a } = map.get_ptr(key);\n}\n",
    );
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":f: rebind_tainted:")),
        "struct-pattern source went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_unknown_expr_is_red() {
    // An expression shape the walker does not model refuses
    // instead of passing unseen (`async` blocks never appear in
    // the BPF crate; anything unlisted behaves the same way).
    let (count, rendered) = scan_rust_snippet("fn f() {\n    let x = async { 1 };\n}\n");
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":f: unknown_expr:")),
        "unknown expr went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_in_body_mod_is_red() {
    // An in-body module could carry a store the walker never
    // visits: refuse (nested fns are walked, imports are inert).
    let (count, rendered) = scan_rust_snippet("fn f() {\n    mod inner {}\n}\n");
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":f: in_body_item:")),
        "in-body mod went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_nested_fn_body_is_walked() {
    // Nested fn bodies are walked with a fresh taint set (a
    // nested fn cannot capture enclosing locals): a store
    // through its own source refuses under the nested name.
    let (count, rendered) = scan_rust_snippet(
        "fn f(map: &Map, key: &Key) {\n    fn g(map: &Map, key: &Key) {\n        let cell = map.get_ptr_mut(key)?;\n        unsafe { *cell = 1; }\n    }\n}\n",
    );
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains("deref_store")),
        "nested-fn store went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_in_body_macro_def_is_red() {
    // An in-body macro template is code the walker cannot
    // expand: only pinned templates pass, anything else refuses.
    let (count, rendered) =
        scan_rust_snippet("fn f() {\n    macro_rules! m { () => {}; }\n    m!();\n}\n");
    assert!(
        count > 0 && rendered.iter().any(|line| line.contains(":f: macro_def:")),
        "in-body macro def went GREEN: {rendered:?}"
    );
}

#[test]
#[should_panic(expected = "unhandled item kind")]
fn rust_top_level_macro_def_panics() {
    // A top-level macro definition hides a template from the
    // file scan: only `compile_error!` guards pass.
    scan_rust_snippet("macro_rules! m { () => {}; }\nfn f() {}\n");
}

#[test]
fn rust_get_mut_source_is_red() {
    // `get_mut` is a taint source like `get_ptr_mut`: a store
    // through its result refuses.
    let (count, rendered) = scan_rust_snippet(
        "fn f(map: &Map, key: &Key) {\n    let r = map.get_mut(key)?;\n    unsafe { *r = 1; }\n}\n",
    );
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":f: deref_store:")),
        "get_mut store went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_captured_taint_call_is_red() {
    // Captured taint is call-site-sensitive: a closure returning
    // a captured tainted ident taints the call binding, and the
    // store through it refuses.
    let (count, rendered) = scan_rust_snippet(
        "fn f(map: &Map, key: &Key) {\n    let t = map.get_ptr_mut(key)?;\n    let c = || t;\n    let p = c();\n    unsafe { *p = 1; }\n}\n",
    );
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":f: deref_store:")),
        "captured-taint call went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_deferred_closure_assign_is_red() {
    // A closure assigned outside a direct let-binding is
    // invisible to the closure pre-pass: refuse the assignment.
    let (count, rendered) = scan_rust_snippet("fn f() {\n    let c;\n    c = || 1;\n}\n");
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":f: closure_assign:")),
        "deferred closure assign went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_closure_return_is_red() {
    // A closure returned from a function escapes the pre-pass:
    // refuse both the explicit `return` and the bare tail form.
    let (count, rendered) = scan_rust_snippet("fn f() {\n    return || 1;\n}\n");
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":f: closure_return:")),
        "explicit closure return went GREEN: {rendered:?}"
    );
    let (count, rendered) = scan_rust_snippet("fn f() {\n    || 1\n}\n");
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":f: closure_return:")),
        "tail closure return went GREEN: {rendered:?}"
    );
}

#[test]
fn rust_loop_break_source_is_red() {
    // A loop's value flows from its `break`s: a source broken
    // out of a loop taints the binding like any other source.
    let (count, rendered) = scan_rust_snippet(
        "fn f(map: &Map, key: &Key) {\n    let x = loop { break map.get_ptr_mut(key); };\n    unsafe { *x = 1; }\n}\n",
    );
    assert!(
        count > 0
            && rendered
                .iter()
                .any(|line| line.contains(":f: deref_store:")),
        "loop-break source went GREEN: {rendered:?}"
    );
}
