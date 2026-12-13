//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! RED controls: synthetic snippets, one per known evasion form. Each
//! test feeds a hostile snippet through the structural scanners and
//! asserts a violation. If a scanner ever goes blind to a form, its
//! control fails first, before any production classification changes.

use super::allow::Allowlist;

fn scan_rust_snippet(text: &str) -> (usize, Vec<String>) {
    let mut allow = Allowlist::empty();
    let scan = super::rust_walk::scan_rust_source("red.rs", text, &mut allow);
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
    "let cell = map.get_ptr_mut(key).unwrap();\n"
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
        "mod inner {\n    pub fn f(map: &Map, key: &Key) {\n        let cell = map.get_ptr_mut(key).unwrap();\n        unsafe { *cell += 1; }\n    }\n}\n",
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
fn rust_never_dereferenced_int_cast_is_green() {
    // Taint alone is not a violation: an integer re-binding that
    // is never dereferenced and never handed off stays green.
    let (count, rendered) = scan_rust_snippet(&format!(
        "fn f(map: &Map, key: &Key) {{\n{body}    let addr = cell as usize;\n    let _ = addr;\n}}\n",
        body = rust_lookup(),
    ));
    assert!(
        count == 0,
        "unused integer re-binding flagged as a violation: {rendered:?}"
    );
}
