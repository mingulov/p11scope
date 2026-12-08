//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/architecture_guards.rs
//! Include-allow guard: no new `include!` of a `src/` `.rs` file.

use super::rust_sources;

/// Every `include_str!`/`include_bytes!` of a `.rs` file under `src/`
/// resolves its target relative to the containing file; this lists the
/// remaining (unswapped) sites by containing file with the ceiling count
/// and reason. Listed counts may only fall as swaps land; a new site in
/// a new file fails. R16 manifest-relative forms never name `.rs` and
/// are ignored (a `.rs` one fails loudly instead).
const SPLIT_SOURCES_ALLOW: &[(&str, usize, &str)] = &[
    (
        "src/attach.rs",
        33,
        "reads src/main plus will-split files; the count falls as swaps land",
    ),
    (
        "src/attach/continuation_guard_tests.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/attach/counter_banks.rs",
        0,
        "fully swapped to the helper read",
    ),
    (
        "src/attach/host_btf.rs",
        1,
        "reads only files that never split",
    ),
    (
        "src/attach/identity_iter.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/attach/image_bank_proof.rs",
        22,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/attach/inventory/capture/tests.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/attach/prearm_witness.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/caller_registry.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/caller_registry/instance_input.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/engine_counter_tests.rs",
        3,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/engine_tests.rs",
        37,
        "reads small test files plus will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/inventory_coordinator/semantics/joint.rs",
        3,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/overlay_witness.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/pause.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/scan.rs",
        10,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/doctor.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/inspect.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/inventory/joint_stop_races_privileged_tests.rs",
        3,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/inventory/mod.rs",
        7,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/inventory/present_key_ops_tests.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/inventory/semantics.rs",
        0,
        "fully swapped to the helper read",
    ),
    (
        "src/inventory/semantics_tests.rs",
        0,
        "fully swapped to the helper read",
    ),
    (
        "src/inventory/semantics/joint_cells.rs",
        3,
        "reads will-split machine files; the Driver home is inline in inventory/mod.rs",
    ),
    ("src/keymeta.rs", 1, "reads only files that never split"),
    (
        "src/metrics.rs",
        3,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/metrics/selected_detail_driver.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/output.rs",
        13,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/pidns.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/render.rs",
        2,
        "reads run.rs plus a test-only runtime; the count falls as its swap lands",
    ),
    (
        "src/run.rs",
        57,
        "reads src/lib plus will-split files; the count falls as swaps land",
    ),
    (
        "src/run/capture_loop_tests.rs",
        9,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/semantic_capture/tests.rs",
        2,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/semantics_objects/credit.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/semantics_objects/journal/reservations.rs",
        5,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/semantics_objects/state.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/test_support/split_sources_twin.rs",
        1,
        "twin test comparing old vs new; deleted before tests-out",
    ),
    (
        "src/uretprobe_hazard.rs",
        4,
        "readers of will-split files; the count falls as swaps land",
    ),
];

/// Extract the string target of an `include_str!(...)` token list.
/// Returns `None` for non-literal arguments (fail closed at the call
/// site, which panics naming the file and line).
fn extract_include_target(tokens: &proc_macro2::TokenStream) -> Option<String> {
    syn::parse2::<syn::LitStr>(tokens.clone())
        .ok()
        .map(|lit| lit.value())
}

/// The `/...` path of exactly `concat!(env!(VAR), "/...")` for the
/// given `VAR`, or `None` for anything else. Canonical forms only (no
/// trailing comma, no other callee), so near-misses fail closed at
/// the call site.
fn env_concat_target(tokens: &proc_macro2::TokenStream, var: &str) -> Option<String> {
    use proc_macro2::{Delimiter, TokenTree};
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let [
        TokenTree::Ident(concat),
        TokenTree::Punct(bang),
        TokenTree::Group(args),
    ] = &trees[..]
    else {
        return None;
    };
    if concat != "concat" || bang.as_char() != '!' || args.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let inner: Vec<TokenTree> = args.stream().into_iter().collect();
    let [
        TokenTree::Ident(env),
        TokenTree::Punct(bang),
        TokenTree::Group(manifest),
        TokenTree::Punct(comma),
        TokenTree::Literal(path),
    ] = &inner[..]
    else {
        return None;
    };
    if env != "env"
        || bang.as_char() != '!'
        || manifest.delimiter() != Delimiter::Parenthesis
        || comma.as_char() != ','
    {
        return None;
    }
    let key: Vec<TokenTree> = manifest.stream().into_iter().collect();
    let [TokenTree::Literal(key)] = &key[..] else {
        return None;
    };
    let key: syn::LitStr = syn::parse_str(&key.to_string()).ok()?;
    if key.value() != var {
        return None;
    }
    let path: syn::LitStr = syn::parse_str(&path.to_string()).ok()?;
    Some(path.value())
}

/// The `/...` path of the canonical R16 form
/// `concat!(env!("CARGO_MANIFEST_DIR"), "/...")`.
fn r16_target(tokens: &proc_macro2::TokenStream) -> Option<String> {
    env_concat_target(tokens, "CARGO_MANIFEST_DIR")
}

/// What an include macro's argument list means: a literal target, the
/// canonical R16 manifest-relative form (never counted: R16 never
/// names `.rs`), or a build-output include (never counted: generated
/// artifacts are not split targets).
enum IncludeArg {
    Literal(String),
    ManifestRelative(String),
    BuildOutput,
}

fn include_arg(tokens: &proc_macro2::TokenStream) -> Option<IncludeArg> {
    if let Some(target) = extract_include_target(tokens) {
        return Some(IncludeArg::Literal(target));
    }
    if let Some(target) = r16_target(tokens) {
        return Some(IncludeArg::ManifestRelative(target));
    }
    if env_concat_target(tokens, "OUT_DIR").is_some() {
        return Some(IncludeArg::BuildOutput);
    }
    None
}

/// Record one include invocation's `.rs` literal target, if any. R16
/// manifest-relative forms are ignored unless they name `.rs` (which
/// panics: `.rs` readers swap to the helper instead); build-output
/// includes are always ignored. Anything else panics naming file and
/// line.
fn record_include_arg(
    path: &str,
    line: usize,
    macro_name: &str,
    tokens: &proc_macro2::TokenStream,
    out: &mut Vec<(usize, String)>,
) {
    match include_arg(tokens) {
        Some(IncludeArg::Literal(target)) if target.ends_with(".rs") => {
            out.push((line, target));
        }
        Some(IncludeArg::Literal(_)) | Some(IncludeArg::BuildOutput) => {}
        Some(IncludeArg::ManifestRelative(target)) => {
            if target.ends_with(".rs") {
                panic!("{path}:{line}: R16 manifest-relative include of .rs (swap it instead)");
            }
        }
        None => panic!("{path}:{line}: unparseable {macro_name}! invocation"),
    }
}

/// True when a macro path is exactly unqualified `include_str` or
/// `include_bytes`.
fn is_plain_include(path: &syn::Path) -> bool {
    path.leading_colon.is_none()
        && path.segments.len() == 1
        && (path.segments[0].ident == "include_str" || path.segments[0].ident == "include_bytes")
}

/// True when a macro path names an include macro in a qualified or
/// leading-colon spelling (fail-closed: reviewed explicitly, never
/// silently counted or ignored).
fn is_qualified_include(path: &syn::Path) -> bool {
    path.segments
        .last()
        .is_some_and(|segment| segment.ident == "include_str" || segment.ident == "include_bytes")
        && !is_plain_include(path)
}

/// Scan a token stream for `include_str!`/`include_bytes!` calls
/// (used inside opaque macro bodies, where the AST visitor cannot
/// recurse as code). Appends `(line, target)` for `.rs` literal
/// targets; panics naming file and line on qualified spellings,
/// non-literal arguments or R16 forms naming `.rs`.
fn scan_tokens_for_includes(
    path: &str,
    tokens: &proc_macro2::TokenStream,
    out: &mut Vec<(usize, String)>,
) {
    use proc_macro2::{Delimiter, TokenTree};
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < trees.len() {
        match &trees[index] {
            TokenTree::Ident(ident) if ident == "include_str" || ident == "include_bytes" => {
                let qualified = index >= 2
                    && matches!(trees[index - 2], TokenTree::Punct(_))
                    && matches!(trees[index - 1], TokenTree::Punct(_));
                let line = ident.span().start().line;
                let bang = trees.get(index + 1);
                let group = trees.get(index + 2);
                match (bang, group) {
                    (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(group)))
                        if bang.as_char() == '!' && group.delimiter() == Delimiter::Parenthesis =>
                    {
                        if qualified {
                            panic!("{path}:{line}: qualified {}! spelling (fail closed)", ident);
                        }
                        record_include_arg(path, line, &ident.to_string(), &group.stream(), out);
                        index += 3;
                        continue;
                    }
                    _ => {}
                }
            }
            TokenTree::Group(group) => {
                scan_tokens_for_includes(path, &group.stream(), out);
            }
            _ => {}
        }
        index += 1;
    }
}

pub(super) struct IncludeFind<'a> {
    pub(super) path: &'a str,
    pub(super) out: Vec<(usize, String)>,
}

/// Handle one macro node for `IncludeFind`: direct include check
/// plus a token scan for nested invocations (e.g.
/// `assert!(include_str!(...))`, which lives in statement tokens).
fn visit_include_mac(find: &mut IncludeFind<'_>, mac: &syn::Macro) {
    use syn::spanned::Spanned as _;
    if is_plain_include(&mac.path) {
        let line = mac.path.span().start().line;
        let name = mac
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_else(|| "include".to_string());
        record_include_arg(find.path, line, &name, &mac.tokens, &mut find.out);
    } else if is_qualified_include(&mac.path) {
        let line = mac.path.span().start().line;
        panic!(
            "{}:{line}: qualified include! spelling (fail closed)",
            find.path
        );
    }
    scan_tokens_for_includes(find.path, &mac.tokens, &mut find.out);
}

impl<'ast> syn::visit::Visit<'ast> for IncludeFind<'_> {
    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        visit_include_mac(self, &node.mac);
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        visit_include_mac(self, &node.mac);
        syn::visit::visit_item_macro(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        visit_include_mac(self, &node.mac);
        syn::visit::visit_stmt_macro(self, node);
    }
}

/// Every `(line, `.rs` target)` of `include_str!` and `include_bytes!`
/// in `text`, via `syn` macro paths (whitespace/multiline tolerant).
/// Qualified spellings, non-literal arguments and R16 forms naming
/// `.rs` panic naming file and line (fail closed).
fn include_rs_hits_in(path: &str, text: &str) -> Vec<(usize, String)> {
    if !text.contains("include_str") && !text.contains("include_bytes") {
        return Vec::new();
    }
    let ast =
        syn::parse_file(text).unwrap_or_else(|error| panic!("{path}: cannot parse Rust: {error}"));
    let mut find = IncludeFind {
        path,
        out: Vec::new(),
    };
    syn::visit::visit_file(&mut find, &ast);
    find.out
}

fn include_rs_targets_in(path: &str, text: &str) -> Vec<String> {
    include_rs_hits_in(path, text)
        .into_iter()
        .map(|(_, target)| target)
        .collect()
}

#[test]
fn include_find_finds_nested_in_assert() {
    let snippet = "fn f() { assert!(include_str!(\"a.rs\").contains(\"x\")); }";
    let ast: syn::File = syn::parse_str(snippet).expect("snippet parses");
    let mut find = IncludeFind {
        path: "<snippet>",
        out: Vec::new(),
    };
    syn::visit::visit_file(&mut find, &ast);
    assert_eq!(
        find.out.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
        vec!["a.rs"]
    );
}

#[test]
fn include_target_extraction_tolerates_whitespace() {
    for snippet in [
        "fn f() { let x = include_str!(\"a.rs\"); }",
        "fn f() { let x = include_str!(  \"a.rs\"  ); }",
        "fn f() { let x = include_str!(\n    \"a.rs\"\n); }",
        "fn f() { let x = include_bytes!(\"a.rs\"); }",
    ] {
        let ast: syn::File = syn::parse_str(snippet).expect("snippet parses");
        let mut find = IncludeFind {
            path: "<snippet>",
            out: Vec::new(),
        };
        syn::visit::visit_file(&mut find, &ast);
        assert_eq!(
            find.out.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
            vec!["a.rs"],
            "snippet: {snippet:?}"
        );
    }
    let concat: syn::Expr =
        syn::parse_str("include_str!(concat!(\"a\", \".rs\"))").expect("snippet parses");
    if let syn::Expr::Macro(mac) = concat {
        assert!(extract_include_target(&mac.mac.tokens).is_none());
    } else {
        panic!("expected a macro expression");
    }
}

#[test]
fn r16_form_parses_only_the_canonical_shape() {
    let canonical: syn::Expr = syn::parse_str(
        "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/tests/fixtures/x.json\"))",
    )
    .expect("snippet parses");
    if let syn::Expr::Macro(mac) = canonical {
        assert_eq!(
            r16_target(&mac.mac.tokens).as_deref(),
            Some("/tests/fixtures/x.json")
        );
    } else {
        panic!("expected a macro expression");
    }
    for snippet in [
        "include_str!(concat!(\"a\", \".rs\"))",
        "include_str!(concat!(env!(\"OUT_DIR\"), \"/x\"))",
        "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/x\",))",
        "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\")))",
        "include_str!(env!(\"CARGO_MANIFEST_DIR\"))",
    ] {
        let expr: syn::Expr = syn::parse_str(snippet).expect("snippet parses");
        if let syn::Expr::Macro(mac) = expr {
            assert!(
                r16_target(&mac.mac.tokens).is_none(),
                "snippet must not parse as R16: {snippet:?}"
            );
        } else {
            panic!("expected a macro expression");
        }
    }
}

#[test]
fn out_dir_concat_form_is_always_ignored() {
    let mut out = Vec::new();
    for suffix in ["/p11scope-ebpf-identity", "/generated.rs"] {
        let snippet: syn::Expr = syn::parse_str(&format!(
            "include_bytes!(concat!(env!(\"OUT_DIR\"), \"{suffix}\"))"
        ))
        .expect("snippet parses");
        if let syn::Expr::Macro(mac) = snippet {
            record_include_arg("<snippet>", 1, "include_bytes", &mac.mac.tokens, &mut out);
        } else {
            panic!("expected a macro expression");
        }
    }
    assert!(out.is_empty());
}

#[test]
fn r16_manifest_form_is_ignored_unless_it_names_rs() {
    let mut out = Vec::new();
    let snippet: syn::Expr = syn::parse_str(
        "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/tests/fixtures/x.json\"))",
    )
    .expect("snippet parses");
    if let syn::Expr::Macro(mac) = snippet {
        record_include_arg("<snippet>", 1, "include_str", &mac.mac.tokens, &mut out);
    } else {
        panic!("expected a macro expression");
    }
    assert!(out.is_empty());
}

#[test]
#[should_panic(expected = "R16 manifest-relative include of .rs")]
fn r16_form_naming_rs_panics() {
    let mut out = Vec::new();
    let snippet: syn::Expr =
        syn::parse_str("include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/a.rs\"))")
            .expect("snippet parses");
    if let syn::Expr::Macro(mac) = snippet {
        record_include_arg("<snippet>", 1, "include_str", &mac.mac.tokens, &mut out);
    } else {
        panic!("expected a macro expression");
    }
}

pub(super) fn resolve_include(containing: &str, target: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let joined = std::path::Path::new(containing)
        .parent()
        .unwrap_or_else(|| std::path::Path::new(""))
        .join(target);
    for component in joined.components() {
        use std::path::Component as C;
        match component {
            C::CurDir => {}
            C::ParentDir => {
                parts.pop();
            }
            C::Normal(part) => parts.push(part.to_str().unwrap_or("")),
            C::RootDir | C::Prefix(_) => {}
        }
    }
    parts.join("/")
}

/// Violations of the include allow table against observed per-file
/// counts: files outside the table fail; listed counts may only fall
/// (swaps remove sites, never add); every row needs its reason.
fn allow_violations(
    actual: &std::collections::HashMap<String, usize>,
    allow: &[(&str, usize, &str)],
) -> Vec<String> {
    let mut violations = Vec::new();
    for (path, count) in actual {
        if !allow.iter().any(|(allowed, _, _)| allowed == path) {
            violations.push(format!(
                "{path}: {count} include! of src/.rs not in allow table"
            ));
        }
    }
    for (allowed, expected, reason) in allow {
        assert!(!reason.is_empty(), "{allowed} allow row needs a reason");
        let seen = actual.get(*allowed).copied().unwrap_or(0);
        if seen > *expected {
            violations.push(format!(
                "{allowed}: allow table says {expected}, found {seen}"
            ));
        }
    }
    violations
}

#[test]
fn no_unlisted_include_of_src_rs() {
    use std::collections::HashMap;
    let mut actual: HashMap<String, usize> = HashMap::new();
    for root in ["src", "tests", "crates"] {
        for (path, text) in rust_sources(root) {
            let mut count = 0;
            for target in include_rs_targets_in(&path, &text) {
                if resolve_include(&path, &target).starts_with("src/") {
                    count += 1;
                }
            }
            if count > 0 {
                actual.insert(path, count);
            }
        }
    }
    let violations = allow_violations(&actual, SPLIT_SOURCES_ALLOW);
    assert!(
        violations.is_empty(),
        "unlisted include! of src/.rs:\n{}",
        violations.join("\n")
    );
}

#[test]
fn allow_table_only_shrinks() {
    use std::collections::HashMap;
    let allow = &[("src/a.rs", 3, "reason"), ("src/gone.rs", 2, "reason")];
    let over: HashMap<String, usize> = [("src/a.rs".to_string(), 4)].into_iter().collect();
    assert_eq!(
        allow_violations(&over, allow),
        vec!["src/a.rs: allow table says 3, found 4".to_string()]
    );
    let equal: HashMap<String, usize> = [("src/a.rs".to_string(), 3)].into_iter().collect();
    assert!(allow_violations(&equal, allow).is_empty());
    let under: HashMap<String, usize> = [("src/a.rs".to_string(), 1)].into_iter().collect();
    assert!(allow_violations(&under, allow).is_empty());
    let empty: HashMap<String, usize> = HashMap::new();
    assert!(allow_violations(&empty, allow).is_empty());
    let novel: HashMap<String, usize> = [("src/new.rs".to_string(), 1)].into_iter().collect();
    assert_eq!(
        allow_violations(&novel, allow),
        vec!["src/new.rs: 1 include! of src/.rs not in allow table".to_string()]
    );
}

#[test]
#[should_panic(expected = "allow row needs a reason")]
fn allow_row_without_reason_panics() {
    use std::collections::HashMap;
    let allow = &[("src/a.rs", 1, "")];
    let actual: HashMap<String, usize> = HashMap::new();
    let _ = allow_violations(&actual, allow);
}
