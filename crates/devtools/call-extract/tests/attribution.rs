//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Test/product attribution unit tests over snippets: every call,
//! def and opaque macro carries whether any ancestor
//! item/module/impl/fn/statement/expression is test-gated
//! (`cfg(test)`-only predicates, `#[test]` on fns). Anything unclear
//! is product (fail-closed). Macro-invocation items reset the
//! context: calls inside are product unless the invocation itself
//! carries `cfg(test)`.

use p11scope_call_extract::FileDoc;
use p11scope_call_extract::extract::{Config, extract_source};
use std::collections::HashSet;

fn config() -> Config {
    Config {
        path_names: ["*"]
            .into_iter()
            .map(str::to_string)
            .collect::<HashSet<_>>(),
        method_names: ["*"].into_iter().map(str::to_string).collect(),
    }
}

fn doc_of(src: &str) -> FileDoc {
    let doc = extract_source("t.rs", src, &config());
    assert!(doc.error.is_none(), "{:?}", doc.error);
    doc
}

/// Test contexts of calls on one line.
fn line_ctx(doc: &FileDoc, line: usize) -> Vec<bool> {
    doc.calls
        .iter()
        .filter(|c| c.line == line)
        .map(|c| c.test_context)
        .collect()
}

fn def_ctx(doc: &FileDoc, name: &str) -> Vec<bool> {
    doc.defs
        .iter()
        .filter(|d| d.name == name)
        .map(|d| d.test_context)
        .collect()
}

fn macro_ctx(doc: &FileDoc, line: usize) -> Vec<bool> {
    doc.macros
        .iter()
        .filter(|m| m.line == line)
        .map(|m| m.test_context)
        .collect()
}

#[test]
fn cfg_test_fn_is_test() {
    let doc = doc_of("#[cfg(test)]\nfn f() {\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 3), vec![true]);
    assert_eq!(def_ctx(&doc, "f"), vec![true]);
}

#[test]
fn plain_fn_is_product() {
    let doc = doc_of("fn f() {\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 2), vec![false]);
    assert_eq!(def_ctx(&doc, "f"), vec![false]);
}

#[test]
fn cfg_test_unsafe_fn_is_test() {
    // Devin shape 1 (run.rs `die_with_test_parent`): the qualifier
    // sequence must not defeat item recognition.
    let doc = doc_of(
        "#[cfg(test)]\nunsafe fn die() {\nlibc::syscall(libc::SYS_prctl, 0);\n}\nfn g() {\nstd::fs::read(\"x\");\n}\n",
    );
    assert_eq!(line_ctx(&doc, 3), vec![true]);
    assert_eq!(line_ctx(&doc, 6), vec![false]);
}

#[test]
fn cfg_test_mod_marks_nested_fn_but_not_sibling() {
    let doc = doc_of(
        "#[cfg(test)]\nmod m {\nfn f() {\nstd::fs::read(\"x\");\n}\n}\nfn g() {\nstd::fs::read(\"y\");\n}\n",
    );
    assert_eq!(line_ctx(&doc, 4), vec![true]);
    assert_eq!(line_ctx(&doc, 8), vec![false]);
}

#[test]
fn cfg_test_macro_item_then_product_fn() {
    // Devin shape 2 (run.rs `thread_local!` + `register_stop_handler`):
    // the cfg gates the macro item only; the following fn is product.
    let doc = doc_of(
        "#[cfg(test)]\nthread_local! {\nstatic A: Vec<u8> = std::fs::read(\"y\").unwrap();\n}\nfn register() {\nstd::fs::read(\"x\");\n}\n",
    );
    assert_eq!(line_ctx(&doc, 3), vec![true, true]);
    assert_eq!(line_ctx(&doc, 6), vec![false]);
}

#[test]
fn cfg_test_macro_item_then_product_impl() {
    // Devin shape 3 (machine.rs macro + `impl AttestedSemanticLane`).
    let doc = doc_of(
        "#[cfg(test)]\nthread_local! {\nstatic A: u32 = 0;\n}\nstruct S;\nimpl S {\nfn m() {\nstd::fs::read(\"x\");\n}\n}\n",
    );
    assert_eq!(line_ctx(&doc, 8), vec![false]);
}

#[test]
fn test_attr_fn_is_test() {
    let doc = doc_of("#[test]\nfn f() {\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 3), vec![true]);
    assert_eq!(def_ctx(&doc, "f"), vec![true]);
}

#[test]
fn test_attr_on_non_fn_is_ignored() {
    // `#[test]` gates fns only; anywhere else it is meaningless, so
    // the conservative reading (product) wins.
    let doc = doc_of("#[test]\nconst X: u32 = 1;\nfn f() {\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 4), vec![false]);
}

#[test]
fn cfg_all_test_is_test() {
    let doc = doc_of("#[cfg(all(test, unix))]\nfn f() {\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 3), vec![true]);
}

#[test]
fn cfg_any_test_unix_is_product() {
    // True on unix without test: not test-only, so product.
    let doc = doc_of("#[cfg(any(test, unix))]\nfn f() {\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 3), vec![false]);
}

#[test]
fn cfg_not_test_is_product() {
    let doc = doc_of("#[cfg(not(test))]\nfn f() {\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 3), vec![false]);
}

#[test]
fn cfg_attr_test_is_product() {
    // `cfg_attr` adds attributes under test; the item itself still
    // compiles (and runs) in product builds.
    let doc = doc_of("#[cfg_attr(test, allow(dead_code))]\nfn f() {\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 3), vec![false]);
}

#[test]
fn cfg_unknown_predicate_is_product() {
    let doc = doc_of("#[cfg(foo_bar_zz)]\nfn f() {\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 3), vec![false]);
}

#[test]
fn stmt_level_cfg_test_gates_one_stmt() {
    let doc = doc_of("fn f() {\n#[cfg(test)]\nstd::fs::read(\"y\");\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 3), vec![true]);
    assert_eq!(line_ctx(&doc, 4), vec![false]);
}

#[test]
fn macro_body_without_own_cfg_is_product_under_outer_cfg() {
    // The macro rule is literal: only the invocation's own gating
    // counts, even under an outer `cfg(test)`. Fail-closed (an extra
    // row is safe; a hidden product site is not).
    let doc = doc_of(
        "#[cfg(test)]\nmod m {\nthread_local! {\nstatic A: Vec<u8> = std::fs::read(\"y\").unwrap();\n}\n}\n",
    );
    assert_eq!(line_ctx(&doc, 4), vec![false, false]);
}

#[test]
fn inner_cfg_inside_macro_body_is_ignored() {
    // Attributes inside a macro body cannot be trusted (expansion is
    // opaque), so only the invocation's own gating counts.
    let doc = doc_of(
        "thread_local! {\n#[cfg(test)]\nstatic A: Vec<u8> = std::fs::read(\"y\").unwrap();\n}\n",
    );
    assert_eq!(line_ctx(&doc, 3), vec![false, false]);
}

#[test]
fn file_inner_cfg_test_marks_all_calls() {
    let doc = doc_of("#![cfg(test)]\nfn f() {\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 3), vec![true]);
    assert!(
        doc.test_spans
            .iter()
            .any(|s| s.start_line == 1 && s.end_line >= 4)
    );
}

#[test]
fn nix_root_resolves() {
    let doc = doc_of("fn g(fd: i32) {\nnix::unistd::read(fd, &mut []);\n}\n");
    assert_eq!(doc.calls.len(), 1);
    assert_eq!(
        doc.calls[0].resolved,
        Some(vec![
            "nix".to_string(),
            "unistd".to_string(),
            "read".to_string()
        ])
    );
    assert_eq!(doc.calls[0].resolution, "resolved");
    assert_eq!(line_ctx(&doc, 2), vec![false]);
}

#[test]
fn opaque_macro_carries_context() {
    let doc = doc_of(
        "#[cfg(test)]\nfn f() {\nsweep_opaque_zz!{ read => 1 }\n}\nfn g() {\nsweep_opaque_zz!{ read => 1 }\n}\n",
    );
    assert_eq!(macro_ctx(&doc, 3), vec![true]);
    assert_eq!(macro_ctx(&doc, 6), vec![false]);
}

#[test]
fn product_call_after_cfg_block_stays_product() {
    let doc =
        doc_of("fn f() {\n#[cfg(test)]\n{\nstd::fs::read(\"y\");\n}\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 4), vec![true]);
    assert_eq!(line_ctx(&doc, 6), vec![false]);
}

#[test]
fn cfg_test_impl_marks_methods() {
    let doc = doc_of("struct S;\n#[cfg(test)]\nimpl S {\nfn m() {\nstd::fs::read(\"x\");\n}\n}\n");
    assert_eq!(line_ctx(&doc, 5), vec![true]);
    assert_eq!(def_ctx(&doc, "m"), vec![true]);
}

#[test]
fn nested_fn_in_test_fn_is_test() {
    let doc = doc_of("#[cfg(test)]\nfn outer() {\nfn inner() {\nstd::fs::read(\"x\");\n}\n}\n");
    assert_eq!(line_ctx(&doc, 4), vec![true]);
}

#[test]
fn test_spans_cover_cfg_item_lines() {
    let doc = doc_of(
        "#[cfg(test)]\nfn f() {\nstd::fs::read(\"x\");\n}\nfn g() {\nstd::fs::read(\"y\");\n}\n",
    );
    assert!(
        doc.test_spans
            .iter()
            .any(|s| s.start_line == 1 && s.end_line == 4)
    );
    assert!(
        !doc.test_spans
            .iter()
            .any(|s| s.start_line <= 6 && 6 <= s.end_line)
    );
}

#[test]
fn unsafe_fn_without_cfg_is_product() {
    let doc = doc_of("unsafe fn f() {\nstd::fs::read(\"x\");\n}\n");
    assert_eq!(line_ctx(&doc, 2), vec![false]);
}

#[test]
fn cfg_match_arm_gates_body_calls() {
    // rustc strips cfg-gated arms (probe: undefined symbol in the
    // arm compiles in product mode), so the arm's calls are test.
    let doc = doc_of(
        "fn f(x: u32) {\nmatch x {\n#[cfg(test)]\n_ => std::fs::read(\"y\"),\n_ => std::fs::read(\"x\"),\n}\n}\n",
    );
    assert_eq!(line_ctx(&doc, 4), vec![true]);
    assert_eq!(line_ctx(&doc, 5), vec![false]);
}

#[test]
fn cfg_struct_field_gates_value_calls() {
    // rustc strips cfg-gated struct-literal fields (probe: a gated
    // field missing from the type compiles in product mode).
    let doc = doc_of(
        "struct S { a: u32 }\nfn f() {\nlet _s = S {\na: 1,\n#[cfg(test)]\nb: std::fs::read(\"y\").len() as u32,\n};\nstd::fs::read(\"x\");\n}\n",
    );
    assert_eq!(line_ctx(&doc, 6), vec![true, true]);
    assert_eq!(line_ctx(&doc, 8), vec![false]);
}

#[test]
fn cfg_array_element_gates_calls() {
    // rustc strips cfg-gated array elements (probe: size 1 decays
    // to 0 in product mode, keeps under --test).
    let doc = doc_of(
        "fn f() {\nlet _a = [#[cfg(test)] std::fs::read(\"y\")];\nstd::fs::read(\"x\");\n}\n",
    );
    assert_eq!(line_ctx(&doc, 2), vec![true]);
    assert_eq!(line_ctx(&doc, 3), vec![false]);
}

#[test]
fn cfg_tuple_element_gates_calls() {
    let doc = doc_of(
        "fn f() {\nlet _t = (#[cfg(test)] std::fs::read(\"y\"), 2);\nstd::fs::read(\"x\");\n}\n",
    );
    assert_eq!(line_ctx(&doc, 2), vec![true]);
    assert_eq!(line_ctx(&doc, 3), vec![false]);
}

#[test]
fn cfg_def_field_emits_span() {
    // Definition fields hold no calls, but the exact layer needs
    // the span for text matches on the gated line.
    let doc = doc_of("struct S {\na: u32,\n#[cfg(test)]\nb: u32,\n}\n");
    assert!(
        doc.test_spans
            .iter()
            .any(|s| s.start_line == 3 && s.end_line == 4)
    );
}

#[test]
fn cfg_call_arg_gates_calls() {
    // rustc strips cfg-gated call arguments (probe: a gated extra
    // argument compiles against a shorter signature in product
    // mode), so calls inside a gated argument are test.
    let doc = doc_of(
        "fn take(a: u32, b: u32) {}\nfn f() {\ntake(\n#[cfg(test)]\nstd::fs::read(\"y\").len() as u32,\nstd::fs::read(\"x\").len() as u32,\n);\n}\n",
    );
    assert_eq!(line_ctx(&doc, 5), vec![true, true]);
    assert_eq!(line_ctx(&doc, 6), vec![false, false]);
}

#[test]
fn cfg_method_arg_gates_calls() {
    let doc = doc_of(
        "struct O;\nimpl O {\nfn m(&self, a: u32, b: u32) {}\n}\nfn f(o: O) {\no.m(\n#[cfg(test)]\nstd::fs::read(\"y\").len() as u32,\nstd::fs::read(\"x\").len() as u32,\n);\n}\n",
    );
    assert_eq!(line_ctx(&doc, 8), vec![true, true]);
    assert_eq!(line_ctx(&doc, 9), vec![false, false]);
}

#[test]
fn param_cfg_does_not_leak() {
    // A parameter-level `#[cfg(test)]` gates the parameter only:
    // the body and following items stay product.
    let doc = doc_of(
        "fn f(a: u32, #[cfg(test)] b: u32) {\nstd::fs::read(\"x\");\n}\nfn g() {\nstd::fs::read(\"y\");\n}\n",
    );
    assert_eq!(line_ctx(&doc, 2), vec![false]);
    assert_eq!(line_ctx(&doc, 5), vec![false]);
}

#[test]
fn gated_binary_stmt_marks_calls_test() {
    // syn hangs a statement's leading attributes on the leftmost
    // operand of `as`/binary expressions; the walk descends the
    // left spine to find them.
    let doc = doc_of(
        "fn f() {\n#[cfg(test)]\nstd::fs::read(\"y\").len() as u32 + std::fs::read(\"z\").len() as u32;\nstd::fs::read(\"x\");\n}\n",
    );
    assert_eq!(line_ctx(&doc, 3), vec![true, true, true, true]);
    assert_eq!(line_ctx(&doc, 4), vec![false]);
}
