// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Resolution and fact-extraction unit tests over snippets.

use p11scope_call_extract::extract::{Config, extract_source};
use std::collections::HashSet;

fn config() -> Config {
    Config {
        path_names: [
            "read",
            "read_to_string",
            "read_link",
            "open",
            "read_proc_file",
            "metered_task",
            "text_at",
        ]
        .into_iter()
        .map(str::to_string)
        .collect::<HashSet<_>>(),
        method_names: ["open", "read_retained"]
            .into_iter()
            .map(str::to_string)
            .collect(),
    }
}

fn segs(parts: &[&str]) -> Vec<String> {
    parts.iter().map(ToString::to_string).collect()
}

fn calls_of(src: &str) -> p11scope_call_extract::FileDoc {
    let doc = extract_source("t.rs", src, &config());
    assert!(doc.error.is_none(), "{:?}", doc.error);
    doc
}

#[test]
fn fq_std_call_resolves() {
    let doc = calls_of("fn f(p: &str) { std::fs::read_to_string(p); }");
    assert_eq!(doc.calls.len(), 1);
    let call = &doc.calls[0];
    assert_eq!(call.form, "path");
    assert_eq!(call.resolved, Some(segs(&["std", "fs", "read_to_string"])));
    assert_eq!(call.resolution, "resolved");
    assert_eq!(call.enclosing.as_deref(), Some("f"));
    assert_eq!(call.args.len(), 1);
    assert_eq!(call.args[0].idents, vec!["p".to_string()]);
}

#[test]
fn aliased_module_resolves() {
    let doc = calls_of("use std::fs as f;\nfn g(p: &str) { f::read(p); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].resolved, Some(segs(&["std", "fs", "read"])));
}

#[test]
fn imported_free_fn_resolves() {
    let doc = calls_of("use std::fs::read_to_string;\nfn g(p: &str) { read_to_string(p); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(
        doc.calls[0].resolved,
        Some(segs(&["std", "fs", "read_to_string"]))
    );
}

#[test]
fn block_level_import_resolves_regardless_of_order() {
    let doc = calls_of("fn g(p: &str) { read_to_string(p); use std::fs::read_to_string; }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(
        doc.calls[0].resolved,
        Some(segs(&["std", "fs", "read_to_string"]))
    );
}

#[test]
fn ufcs_openoptions_resolves() {
    let doc = calls_of(
        "use std::fs::OpenOptions;\nfn g(o: &OpenOptions, p: &str) { OpenOptions::open(o, p); }",
    );
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(
        doc.calls[0].resolved,
        Some(segs(&["std", "fs", "OpenOptions", "open"]))
    );
    assert_eq!(doc.calls[0].args.len(), 2);
}

#[test]
fn shadowed_bare_call_is_not_an_api() {
    let doc = calls_of("fn g() { let read = 1; read(2); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].resolution, "shadowed");
}

#[test]
fn shadow_plus_import_is_ambiguous() {
    let doc = calls_of("use std::fs::read;\nfn g(read: fn(i32) -> i32) { read(1); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].resolution, "ambiguous");
}

#[test]
fn same_file_item_resolves_locally() {
    let doc = calls_of("fn read(x: i32) -> i32 { x }\nfn g() { read(1); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].resolved, Some(segs(&["read"])));
}

#[test]
fn bare_call_without_scope_is_unresolved() {
    let doc = calls_of("fn g(p: &str) { read_to_string(p); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].resolution, "unresolved");
}

#[test]
fn glob_import_is_ambiguous() {
    let doc = calls_of("use foo::*;\nfn g(p: &str) { read(p); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].resolution, "ambiguous");
}

#[test]
fn libc_path_resolves() {
    let doc = calls_of("fn g(p: *const i8, f: i32) { libc::open(p, f); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].resolved, Some(segs(&["libc", "open"])));
}

#[test]
fn unknown_module_root_is_unresolved() {
    let doc = calls_of("fn g(p: &str) { foo::read(p); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].resolution, "unresolved");
}

#[test]
fn method_call_reports_receiver() {
    let doc = calls_of("fn g(o: Opt, p: &str) { o.open(p); }");
    assert_eq!(doc.calls.len(), 1);
    let call = &doc.calls[0];
    assert_eq!(call.form, "method");
    assert_eq!(call.segments, segs(&["open"]));
    assert_eq!(call.receiver_text.as_deref(), Some("o"));
}

#[test]
fn wrapper_final_segment_matches_any_path_form() {
    let doc = calls_of("fn g(p: &str) { a::b::read_proc_file(p); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].segments.last().unwrap(), "read_proc_file");
}

#[test]
fn uninteresting_final_segment_is_skipped() {
    let doc = calls_of("struct S; impl S { fn g(f: &F) { Self::open_pinned(f); } }");
    assert!(doc.calls.is_empty());
}

#[test]
fn self_assoc_resolves_locally() {
    let doc = calls_of("struct S; impl S { fn g(f: &F) { Self::open(f); } }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].resolved, Some(segs(&["Self", "open"])));
    assert_eq!(doc.calls[0].resolution, "resolved");
}

#[test]
fn macro_single_expr_is_walked() {
    let doc = calls_of("fn g(p: &str, a: A) { proven!(metered_task(p, a)); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].segments.last().unwrap(), "metered_task");
    assert_eq!(doc.calls[0].enclosing.as_deref(), Some("g"));
}

#[test]
fn macro_expr_list_is_walked() {
    let doc = calls_of("fn g(p: &str) { format!(\"{}\", read_link(p)); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].segments.last().unwrap(), "read_link");
}

#[test]
fn unparsable_macro_is_opaque_with_idents() {
    let doc = calls_of("fn g() { my_dsl!{ read foo, bar => baz } }");
    assert!(doc.calls.is_empty());
    assert_eq!(doc.macros.len(), 1);
    assert_eq!(doc.macros[0].path, "my_dsl");
    assert!(doc.macros[0].idents.contains(&"read".to_string()));
}

#[test]
fn lets_and_params_are_reported() {
    let doc = calls_of("fn g(path: &str) { let q = path; read(q); }");
    assert_eq!(doc.fns.len(), 1);
    assert_eq!(doc.fns[0].params, segs(&["path"]));
    assert_eq!(doc.fns[0].lets.len(), 1);
    assert_eq!(doc.fns[0].lets[0].name, "q");
    assert_eq!(doc.fns[0].lets[0].rhs_idents, segs(&["path"]));
}

#[test]
fn bare_literal_arg_is_structural() {
    let doc = calls_of("fn g() { read(\"/proc/x\"); }");
    assert_eq!(doc.calls.len(), 1);
    assert!(doc.calls[0].args[0].is_bare_str);
    assert!(doc.calls[0].args[0].idents.is_empty());
}

#[test]
fn member_slots_are_not_idents() {
    let doc = calls_of("fn g(m: M) { read(m.path); }");
    assert_eq!(doc.calls[0].args[0].idents, segs(&["m"]));
}

#[test]
fn defs_carry_paths_and_params() {
    let doc = calls_of("mod m { pub fn f(a: u8, b: u8) {} } fn g() { open(); }");
    assert!(doc.defs.iter().any(|d| d.path == segs(&["m", "f"])));
    let def = doc.defs.iter().find(|d| d.name == "f").unwrap();
    assert_eq!(def.params, segs(&["a", "b"]));
    assert_eq!(def.keyword_line, 1);
}

#[test]
fn parse_error_is_typed() {
    let doc = extract_source("t.rs", "fn broken( {", &config());
    assert!(doc.error.is_some());
    assert_eq!(doc.error.unwrap().code, "parse-error");
}

#[test]
fn matches_scrutinee_and_guard_are_walked() {
    let doc = calls_of("fn g(x: i32, p: &str) { matches!(read(x), 1 if open(p)); }");
    assert_eq!(doc.calls.len(), 2);
    assert!(doc.macros.is_empty());
}

#[test]
fn stringify_contents_are_skipped() {
    let doc = calls_of("fn g() { stringify!(read_to_string); }");
    assert!(doc.calls.is_empty());
    assert!(doc.macros.is_empty());
}

#[test]
fn immediately_invoked_closure_body_is_walked() {
    let doc = calls_of("fn g(p: &str) { let r = (|| { read(p) })(); }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].segments.last().unwrap(), "read");
}

#[test]
fn let_else_diverge_block_is_walked() {
    let doc = calls_of("fn g(o: Option<&str>) { let Some(p) = o else { return read(\"x\"); }; }");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(doc.calls[0].segments.last().unwrap(), "read");
}
