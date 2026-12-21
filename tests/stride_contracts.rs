//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

#[path = "../src/test_support/split_sources.rs"]
mod split_sources;

use syn::visit::Visit;
use syn::{Expr, Item, Lit, Type};

// Coordinator/graph step only; allowances and procfs-mirrored pairs stay owned at their sites.
const STEP: &[&str] = &["scopekit_credit", "STRIDE"];
const GRAPH: &[&str] = &["crate", "discovery", "engine", "GRAPH_STRIDE"];

/// (module, constant, type, value path): the module is read with its
/// split children.
const ALIASES: &[(&str, &str, &str, &[&str])] = &[
    ("src/discovery/engine.rs", "GRAPH_STRIDE", "usize", STEP),
    (
        "src/discovery/inventory_coordinator.rs",
        "FOLD_PLAN_STRIDE",
        "u64",
        STEP,
    ),
    ("src/semantic_capture.rs", "REFRESH_STRIDE", "usize", GRAPH),
];

fn owner_const(source: &str, name: &str) -> Option<syn::ItemConst> {
    let mut matched = syn::parse_file(source)
        .expect("valid Rust source")
        .items
        .into_iter()
        .filter_map(|item| match item {
            Item::Const(item) if item.ident == name => Some(item),
            _ => None,
        });
    let item = matched.next()?;
    matched.next().is_none().then_some(item)
}

fn path_is(path: &syn::Path, segments: &[&str]) -> bool {
    path.leading_colon.is_none()
        && path.segments.len() == segments.len()
        && path.segments.iter().zip(segments).all(|(got, name)| {
            got.ident == *name && matches!(got.arguments, syn::PathArguments::None)
        })
}

fn type_is(ty: &Type, name: &str) -> bool {
    matches!(ty, Type::Path(p) if p.qself.is_none() && path_is(&p.path, &[name]))
}

fn bare_path_is(expr: &Expr, segments: &[&str]) -> bool {
    matches!(expr, Expr::Path(p) if p.qself.is_none() && path_is(&p.path, segments))
}

fn alias_matches(source: &str, name: &str, ty: &str, path: &[&str]) -> bool {
    owner_const(source, name).is_some_and(|item| {
        type_is(&item.ty, ty)
            && if path == GRAPH {
                bare_path_is(&item.expr, path)
            } else {
                matches!(item.expr.as_ref(), Expr::Cast(c) if type_is(&c.ty, ty) && bare_path_is(&c.expr, path))
            }
    })
}

#[test]
fn coordinator_stride_units_have_one_owner() {
    let owner = owner_const(
        &module_text("crates/shared/scopekit-credit/src/stride.rs"),
        "STRIDE",
    )
    .expect("one canonical stride definition");
    assert!(type_is(&owner.ty, "u32"));
    assert!(
        matches!(owner.expr.as_ref(), Expr::Lit(e) if matches!(&e.lit, Lit::Int(n) if matches!(n.base10_parse::<u32>(), Ok(64))))
    );
    let drift: Vec<_> = ALIASES
        .iter()
        .filter_map(|&(module, name, ty, path)| {
            (!alias_matches(&module_text(module), name, ty, path)).then_some(name)
        })
        .collect();
    assert!(drift.is_empty(), "wrong stride owners or units: {drift:?}");
}

#[test]
fn refuses_literal_wrong_owner_and_duplicate() {
    assert!(alias_matches(
        "const GRAPH_STRIDE: usize = scopekit_credit::STRIDE as usize;",
        "GRAPH_STRIDE",
        "usize",
        STEP
    ));
    for rejected in [
        "const GRAPH_STRIDE: usize = 64;",
        "const GRAPH_STRIDE: usize = local::STRIDE as usize;",
        "const GRAPH_STRIDE: u64 = scopekit_credit::STRIDE as u64;",
        "const GRAPH_STRIDE: usize = scopekit_credit::STRIDE as usize; const GRAPH_STRIDE: usize = 64;",
    ] {
        assert!(!alias_matches(rejected, "GRAPH_STRIDE", "usize", STEP));
    }
}

#[test]
fn alias_table_lists_all_three_steps() {
    assert_eq!(ALIASES.len(), 3, "a dropped alias row must fail loudly");
}

// --- shared stride ownership: constructors, duplicates, hook twins ---
//
// The constant pins above cannot see the behaviour-bearing substitution:
// reintroducing a local cursor behind identical arithmetic would keep them
// green. These checks parse the real ownership sites instead: exactly one
// shared cursor per site, no duplicate shapes in production, and the three
// hook twins on the canonical hook. All matching is typed (syn items and
// paths); doc prose and string literals never count.

/// Shapes a local duplicate cursor would reintroduce. Exact identifiers.
const FORBIDDEN_IDENTS: &[&str] = &["FoldStride", "cert_unit", "test_visit_hook"];
const CANONICAL_CTOR: &[&str] = &["scopekit_credit", "Stride", "new"];
const SHORT_CTOR: &[&str] = &["Stride", "new"];
const CANONICAL_HOOK: &[&str] = &["scopekit_credit", "test_hook", "hold"];

/// (file, function) constructor sites, each holding exactly one cursor.
const CTOR_SITES: &[(&str, &str)] = &[
    ("src/discovery/inventory_coordinator.rs", "retire_inner"),
    (
        "src/discovery/inventory_coordinator.rs",
        "drain_close_queue",
    ),
    (
        "src/inventory/dashboard_run.rs",
        "retire_rendered_callers_with_stop",
    ),
];

/// (file, test) hook-twin sites, each holding exactly one canonical hook.
const TWIN_SITES: &[(&str, &str)] = &[
    (
        "src/discovery/inventory_coordinator.rs",
        "fold_plan_aborts_mid_stride_on_stop_and_resumes_exact",
    ),
    (
        "src/discovery/inventory_coordinator.rs",
        "fold_forwarding_match_aborts_on_stop_and_resumes_exact",
    ),
    (
        "src/discovery/inventory_coordinator.rs",
        "fold_forwarding_match_bare_names_over_fixture_module_count_and_abort",
    ),
    (
        "src/inventory/edge_stream_tests.rs",
        "fold_certification_aborts_and_resumes_at_every_stride_phase",
    ),
];

/// Every identifier in the visited nodes. Comments and string or char
/// literals never surface as idents, so prose cannot fool this sweep.
#[derive(Default)]
struct IdentSweep {
    idents: Vec<String>,
}

impl<'ast> Visit<'ast> for IdentSweep {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        self.idents.push(ident.to_string());
    }
}

/// Sorted unique forbidden identifiers used anywhere in `source`.
fn forbidden_idents_in(source: &str) -> Vec<String> {
    let file = syn::parse_file(source).expect("valid Rust source");
    let mut sweep = IdentSweep::default();
    sweep.visit_file(&file);
    let mut hits: Vec<String> = sweep
        .idents
        .into_iter()
        .filter(|ident| FORBIDDEN_IDENTS.contains(&ident.as_str()))
        .collect();
    hits.sort();
    hits.dedup();
    hits
}

/// Bodies of every free function or method named `name`, through modules.
fn fn_bodies<'a>(file: &'a syn::File, name: &'a str) -> Vec<&'a syn::Block> {
    struct Finder<'a> {
        name: &'a str,
        found: Vec<&'a syn::Block>,
    }
    impl<'ast: 'a, 'a> Visit<'ast> for Finder<'a> {
        fn visit_item_fn(&mut self, func: &'ast syn::ItemFn) {
            if func.sig.ident == self.name {
                self.found.push(&func.block);
            }
            syn::visit::visit_item_fn(self, func);
        }
        fn visit_impl_item_fn(&mut self, func: &'ast syn::ImplItemFn) {
            if func.sig.ident == self.name {
                self.found.push(&func.block);
            }
            syn::visit::visit_impl_item_fn(self, func);
        }
    }
    let mut finder = Finder {
        name,
        found: Vec::new(),
    };
    finder.visit_file(file);
    finder.found
}

struct CallCounter<'a> {
    segments: &'a [&'a str],
    count: usize,
}

impl<'ast, 'a> Visit<'ast> for CallCounter<'a> {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = call.func.as_ref()
            && path.qself.is_none()
            && path_is(&path.path, self.segments)
        {
            self.count += 1;
        }
        syn::visit::visit_expr_call(self, call);
    }
}

fn count_calls_in_block(block: &syn::Block, segments: &[&str]) -> usize {
    let mut counter = CallCounter { segments, count: 0 };
    counter.visit_block(block);
    counter.count
}

fn count_calls_in_file(file: &syn::File, segments: &[&str]) -> usize {
    let mut counter = CallCounter { segments, count: 0 };
    counter.visit_file(file);
    counter.count
}

/// One constructor site: the function exists once, builds exactly one
/// shared cursor through the canonical path, and never through a short
/// import alias.
fn cursor_site_ok(source: &str, func: &str) -> bool {
    let file = syn::parse_file(source).expect("valid Rust source");
    let bodies = fn_bodies(&file, func);
    bodies.len() == 1
        && count_calls_in_block(bodies[0], CANONICAL_CTOR) == 1
        && count_calls_in_block(bodies[0], SHORT_CTOR) == 0
}

/// One hook twin: the test exists once and installs exactly one hook
/// through the canonical path.
fn twin_site_ok(source: &str, func: &str) -> bool {
    let file = syn::parse_file(source).expect("valid Rust source");
    let bodies = fn_bodies(&file, func);
    bodies.len() == 1 && count_calls_in_block(bodies[0], CANONICAL_HOOK) == 1
}

/// (file, function, expected (method, count) pairs): the constructor
/// token alone cannot prove the cursor paces anything — a decoy
/// `Stride::new()` next to a renamed local counter would pass the
/// count above — so each site also pins the exact paced operations
/// performed on its cursor binding.
type UseSite<'a> = (&'a str, &'a str, &'a [(&'a str, usize)]);
const USE_SITES: &[UseSite<'_>] = &[
    (
        "src/discovery/inventory_coordinator.rs",
        "retire_inner",
        &[("unit", 9)],
    ),
    (
        "src/discovery/inventory_coordinator.rs",
        "drain_close_queue",
        &[("spend_within", 1)],
    ),
    (
        "src/inventory/dashboard_run.rs",
        "retire_rendered_callers_with_stop",
        &[("unit", 9), ("used", 11)],
    ),
];

/// Names bound to exactly one canonical construction.
struct BindingSweep {
    bindings: Vec<String>,
}

impl<'ast> Visit<'ast> for BindingSweep {
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(init) = &local.init
            && let Expr::Call(call) = init.expr.as_ref()
            && let Expr::Path(path) = call.func.as_ref()
            && path.qself.is_none()
            && path_is(&path.path, CANONICAL_CTOR)
            && let syn::Pat::Ident(named) = &local.pat
        {
            self.bindings.push(named.ident.to_string());
        }
        syn::visit::visit_local(self, local);
    }
}

/// Method calls whose receiver is the cursor binding: per-expected
/// counts plus any call to another method.
struct ReceiverSweep<'a> {
    binding: &'a str,
    expected: &'a [(&'a str, usize)],
    counts: Vec<usize>,
    other: usize,
}

impl<'ast, 'a> Visit<'ast> for ReceiverSweep<'a> {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if let Expr::Path(path) = call.receiver.as_ref()
            && path.qself.is_none()
            && path_is(&path.path, &[self.binding])
        {
            let name = call.method.to_string();
            match self.expected.iter().position(|&(want, _)| want == name) {
                Some(index) => self.counts[index] += 1,
                None => self.other += 1,
            }
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

/// One use site: the function exists once, binds exactly one cursor
/// through the canonical path, and performs exactly the expected
/// paced operations on that binding — no missing, extra, or
/// other-method calls. The binding name itself is free.
fn cursor_uses_ok(source: &str, func: &str, expected: &[(&str, usize)]) -> Result<(), String> {
    let file = syn::parse_file(source).expect("valid Rust source");
    let bodies = fn_bodies(&file, func);
    if bodies.len() != 1 {
        return Err(format!("want 1 fn {func}, found {}", bodies.len()));
    }
    let mut bindings = BindingSweep {
        bindings: Vec::new(),
    };
    bindings.visit_block(bodies[0]);
    if bindings.bindings.len() != 1 {
        return Err(format!(
            "want 1 canonical binding, found {}",
            bindings.bindings.len()
        ));
    }
    let mut sweep = ReceiverSweep {
        binding: &bindings.bindings[0],
        expected,
        counts: vec![0; expected.len()],
        other: 0,
    };
    sweep.visit_block(bodies[0]);
    let mut problems = Vec::new();
    for (&(name, want), &got) in expected.iter().zip(&sweep.counts) {
        if got != want {
            problems.push(format!("{name}: want {want}, got {got}"));
        }
    }
    if sweep.other != 0 {
        problems.push(format!("{} call(s) to other method(s)", sweep.other));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "binding {}: {}",
            sweep.binding,
            problems.join("; ")
        ))
    }
}

/// Production-wide construction count: exactly the three sites, no more.
fn global_ctor_count_ok(count: usize) -> bool {
    count == 3
}

/// Production-wide hook count: exactly the four twins, no more.
fn global_hook_count_ok(count: usize) -> bool {
    count == 4
}

/// One module as a single parseable file: the file, its generated parts
/// and its split children, without the inner docs and attributes only a
/// file head may carry.
fn module_text(relative: &str) -> String {
    let mut out = String::new();
    for chunk in split_sources::read_chunks(relative) {
        for line in chunk.text.lines() {
            if !line.starts_with("//!") && !line.starts_with("#![") {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    out
}

/// Every `.rs` file under `src/`, `crates/` and `tests/`, minus the frozen
/// oracle subtree (which legitimately names the historical items to import
/// them) and this guard itself (which names the forbidden shapes to forbid
/// them). Follows no symlinks and never descends into `target/`.
fn production_rs_files() -> Vec<std::path::PathBuf> {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let entries = std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("read_dir {}: {error}", dir.display()));
        for entry in entries {
            let entry = entry.expect("dir entry");
            let file_type = entry.file_type().expect("file type");
            let path = entry.path();
            if file_type.is_dir() {
                if path.file_name().is_some_and(|name| name == "target") {
                    continue;
                }
                walk(&path, out);
            } else if file_type.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for top in ["src", "crates", "tests"] {
        walk(&root.join(top), &mut files);
    }
    files.retain(|path| {
        let relative = path
            .strip_prefix(root)
            .expect("walk stays under the root")
            .to_string_lossy()
            .replace('\\', "/");
        !relative.starts_with("crates/shared/scopekit-credit/oracle/")
            && relative != "tests/stride_contracts.rs"
    });
    files.sort();
    assert!(!files.is_empty(), "the production scope must not be empty");
    files
}

fn parse_repo_file(path: &std::path::Path) -> syn::File {
    let source = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    syn::parse_file(&source).unwrap_or_else(|error| panic!("parse {}: {error}", path.display()))
}

#[test]
fn production_cursors_come_from_the_shared_owner() {
    assert_eq!(
        CTOR_SITES.len(),
        3,
        "a dropped constructor site must fail loudly"
    );
    let mut problems = Vec::new();
    for (file, func) in CTOR_SITES {
        if !cursor_site_ok(&module_text(file), func) {
            problems.push(format!("{file}::{func}"));
        }
    }
    let mut total = 0;
    for path in production_rs_files() {
        total += count_calls_in_file(&parse_repo_file(&path), CANONICAL_CTOR);
    }
    if !global_ctor_count_ok(total) {
        problems.push(format!(
            "{total} canonical constructions production-wide, want 3"
        ));
    }
    assert!(
        problems.is_empty(),
        "shared stride ownership drift:\n{}",
        problems.join("\n")
    );
}

#[test]
fn cursor_bindings_perform_the_paced_operations() {
    assert_eq!(USE_SITES.len(), 3, "a dropped use site must fail loudly");
    let mut problems = Vec::new();
    for (file, func, expected) in USE_SITES {
        if let Err(detail) = cursor_uses_ok(&module_text(file), func, expected) {
            problems.push(format!("{file}::{func}: {detail}"));
        }
    }
    assert!(
        problems.is_empty(),
        "cursor use drift:\n{}",
        problems.join("\n")
    );
}

#[test]
fn no_production_stride_duplicates() {
    assert_eq!(
        FORBIDDEN_IDENTS.len(),
        3,
        "a dropped forbidden shape must fail loudly"
    );
    let mut problems = Vec::new();
    for path in production_rs_files() {
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        let hits = forbidden_idents_in(&source);
        if !hits.is_empty() {
            let display = path.display();
            problems.push(format!("{display}: {hits:?}"));
        }
    }
    assert!(
        problems.is_empty(),
        "reintroduced stride duplicates:\n{}",
        problems.join("\n")
    );
}

#[test]
fn hook_twins_use_the_canonical_hook() {
    assert_eq!(TWIN_SITES.len(), 4, "a dropped twin site must fail loudly");
    let mut problems = Vec::new();
    for (file, func) in TWIN_SITES {
        if !twin_site_ok(&module_text(file), func) {
            problems.push(format!("{file}::{func}"));
        }
    }
    let mut total = 0;
    for path in production_rs_files() {
        total += count_calls_in_file(&parse_repo_file(&path), CANONICAL_HOOK);
    }
    if !global_hook_count_ok(total) {
        problems.push(format!(
            "{total} canonical hook installations production-wide, want 4"
        ));
    }
    assert!(
        problems.is_empty(),
        "hook twin drift:\n{}",
        problems.join("\n")
    );
}

#[test]
fn refuses_reintroduced_stride_duplicates() {
    // Positive controls: near-miss spellings and the canonical path pass.
    assert!(
        forbidden_idents_in("fn twin() { scopekit_credit::test_hook::hold(|units| {}); }")
            .is_empty()
    );
    assert!(
        forbidden_idents_in("fn d9_cert_unit() { cert_unit_t(&mut 0, &|| false); }").is_empty()
    );
    for (shape, source) in [
        ("struct", "struct FoldStride { used: u64 }"),
        (
            "fn",
            "fn cert_unit(units: &mut u64, stop: &dyn Fn() -> bool) -> bool { false }",
        ),
        ("module", "mod test_visit_hook { pub fn hold() {} }"),
        ("use-path", "fn twin() { test_visit_hook::fire(1); }"),
        (
            "old-hold",
            "fn twin() { crate::x::test_visit_hook::hold(|units| {}); }",
        ),
    ] {
        assert!(
            !forbidden_idents_in(source).is_empty(),
            "{shape} reintroduction must be refused"
        );
    }
}

#[test]
fn refuses_redirected_duplicate_and_missing_cursors() {
    let healthy = "impl C { fn retire_inner(&mut self) { let mut stride = scopekit_credit::Stride::new(); let _ = stride.unit(&|| false); } }";
    assert!(cursor_site_ok(healthy, "retire_inner"));
    let redirected = healthy.replace("scopekit_credit::Stride::new()", "FoldStride::new()");
    assert!(
        !cursor_site_ok(&redirected, "retire_inner"),
        "redirected constructor must be refused"
    );
    let short = healthy.replace("scopekit_credit::Stride::new()", "Stride::new()");
    assert!(
        !cursor_site_ok(&short, "retire_inner"),
        "short-path constructor must be refused"
    );
    let duplicate = healthy.replace(
        "let _ = stride.unit",
        "let _ = scopekit_credit::Stride::new(); let _ = stride.unit",
    );
    assert!(
        !cursor_site_ok(&duplicate, "retire_inner"),
        "duplicate cursor must be refused"
    );
    let missing = healthy.replace("let mut stride = scopekit_credit::Stride::new(); ", "");
    assert!(
        !cursor_site_ok(&missing, "retire_inner"),
        "missing constructor must be refused"
    );
    assert!(global_ctor_count_ok(3));
    assert!(!global_ctor_count_ok(2));
    assert!(!global_ctor_count_ok(4));
}

#[test]
fn refuses_decoy_and_recounted_cursor_uses() {
    let healthy = "impl C { fn retire_inner(&mut self) { let mut stride = scopekit_credit::Stride::new(); let _ = stride.unit(&|| false); let _ = stride.unit(&|| false); } }";
    assert!(cursor_uses_ok(healthy, "retire_inner", &[("unit", 2)]).is_ok());
    // A renamed binding that still paces through the cursor is fine:
    // use is what matters, not the name.
    let renamed = "impl C { fn retire_inner(&mut self) { let mut cursor = scopekit_credit::Stride::new(); let _ = cursor.unit(&|| false); let _ = cursor.unit(&|| false); } }";
    assert!(cursor_uses_ok(renamed, "retire_inner", &[("unit", 2)]).is_ok());
    // A decoy cursor next to a renamed local pacer: no paced
    // operation runs on the canonical binding.
    let decoy = "impl C { fn retire_inner(&mut self) { let mut stride = scopekit_credit::Stride::new(); let mut local: u64 = 0; let _ = local_unit(&mut local, &|| false); } }";
    assert!(
        cursor_uses_ok(decoy, "retire_inner", &[("unit", 2)]).is_err(),
        "decoy cursor must be refused"
    );
    let missing = healthy.replace(
        "let _ = stride.unit(&|| false); let _ = stride.unit(&|| false);",
        "let _ = stride.unit(&|| false);",
    );
    assert!(
        cursor_uses_ok(&missing, "retire_inner", &[("unit", 2)]).is_err(),
        "dropped use must be refused"
    );
    let extra = healthy.replace(
        "let _ = stride.unit(&|| false); }",
        "let _ = stride.unit(&|| false); let _ = stride.unit(&|| false); }",
    );
    assert!(
        cursor_uses_ok(&extra, "retire_inner", &[("unit", 2)]).is_err(),
        "extra use must be refused"
    );
    let other = healthy.replace(
        "let _ = stride.unit(&|| false); let _ = stride.unit(&|| false);",
        "let _ = stride.unit(&|| false); let _ = stride.used();",
    );
    assert!(
        cursor_uses_ok(&other, "retire_inner", &[("unit", 2)]).is_err(),
        "other-method use must be refused"
    );
}

#[test]
fn refuses_old_and_duplicate_twin_hooks() {
    let healthy = "fn twin() { let _guard = scopekit_credit::test_hook::hold(|units| {}); }";
    assert!(twin_site_ok(healthy, "twin"));
    let old = "fn twin() { let _guard = crate::x::test_visit_hook::hold(|units| {}); }";
    assert!(!twin_site_ok(old, "twin"), "old hook path must be refused");
    let duplicate = "fn twin() { let a = scopekit_credit::test_hook::hold(|u| {}); let b = scopekit_credit::test_hook::hold(|u| {}); }";
    assert!(
        !twin_site_ok(duplicate, "twin"),
        "duplicate hook must be refused"
    );
    let missing = "fn twin() { let _guard = 1; }";
    assert!(
        !twin_site_ok(missing, "twin"),
        "missing hook must be refused"
    );
    assert!(global_hook_count_ok(4));
    assert!(!global_hook_count_ok(3));
    assert!(!global_hook_count_ok(5));
}
