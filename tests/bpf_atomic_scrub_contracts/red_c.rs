//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! RED controls for the native-C scanner: synthetic snippets,
//! one per known evasion form. Split from `red.rs` (which keeps
//! the Rust controls) at the size ratchet; the two files share
//! no helpers.

use super::allow::Allowlist;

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

fn assert_c_red(name: &str, text: &str) {
    let (count, rendered) = scan_c_snippet(text);
    assert!(
        count > 0,
        "RED control {name} went GREEN: the scanner no longer sees this evasion form"
    );
    let _ = rendered;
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
