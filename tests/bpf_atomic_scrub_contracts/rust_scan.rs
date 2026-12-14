//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Rust scanner entry: collection, census, scan driver, test.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use syn::visit::Visit;
use syn::{Block, ExprMethodCall, File, FnArg, Item, ItemFn, Type};

use super::allow::Allowlist;
use super::{
    RUST_BPF_FILES, Site, Violation, assert_no_violations, assert_sites_and_allowlist, repo_root,
};

use super::rust_tables::{
    ACCESSOR_CENSUS, ATOMIC_INTRINSICS, Ctx, FnInfo, LOCAL_SINKS, RustScan, SINK_CALL_CENSUS,
    TAINT_SOURCES, last_segment, path_text, pattern_idents, strip_parens, strip_type_parens,
};

pub(crate) fn fn_params(sig: &syn::Signature) -> Vec<String> {
    let mut names = Vec::new();
    for input in &sig.inputs {
        match input {
            FnArg::Receiver(_) => {
                names.push("self".to_string());
            }
            FnArg::Typed(typed) => {
                for bound in pattern_idents(&typed.pat) {
                    names.push(bound);
                }
            }
        }
    }
    names
}

pub(crate) fn method_name(item: &ItemFn) -> String {
    item.sig.ident.to_string()
}

/// Collect functions from items, recursing into inline modules with
/// `mod::fn` names. File modules (`mod foo;`) carry no inline content:
/// their files are scanned separately.
pub(crate) fn collect_rust_fns<'a>(items: &'a [Item], prefix: String, ctx: &mut Ctx<'a>) {
    for item in items {
        match item {
            Item::Fn(func) => {
                let params = fn_params(&func.sig);
                let name = format!("{prefix}{}", method_name(func));
                ctx.fns.insert(
                    name.clone(),
                    FnInfo {
                        name,
                        params,
                        body: &func.block,
                    },
                );
            }
            Item::Impl(block) => {
                let ty = match strip_type_parens(&block.self_ty) {
                    Type::Path(path) => path_text(&path.path),
                    _ => "?".to_string(),
                };
                for inner in &block.items {
                    if let syn::ImplItem::Fn(method) = inner {
                        let params = fn_params(&method.sig);
                        let name = format!("{prefix}{ty}::{}", method.sig.ident);
                        ctx.fns.insert(
                            name.clone(),
                            FnInfo {
                                name,
                                params,
                                body: &method.block,
                            },
                        );
                    }
                }
            }
            Item::Mod(module) => {
                if let Some((_, content)) = &module.content {
                    let nested = format!("{prefix}{}::", module.ident);
                    collect_rust_fns(content, nested, &mut *ctx);
                }
            }
            Item::Trait(tr) => {
                for inner in &tr.items {
                    if let syn::TraitItem::Fn(method) = inner
                        && let Some(default) = &method.default
                    {
                        let params = fn_params(&method.sig);
                        let name = format!("{prefix}{}::{}", tr.ident, method.sig.ident);
                        ctx.fns.insert(
                            name.clone(),
                            FnInfo {
                                name,
                                params,
                                body: default,
                            },
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

/// Item kinds that can never carry executable bodies. Anything else
/// fails loudly instead of hiding a function.
pub(crate) fn assert_no_hidden_rust_items(items: &[Item], file: &str) {
    for item in items {
        match item {
            Item::Fn(_) | Item::Impl(_) | Item::Mod(_) => {}
            Item::Const(_)
            | Item::Static(_)
            | Item::Type(_)
            | Item::Struct(_)
            | Item::Enum(_)
            | Item::Union(_)
            | Item::Trait(_)
            | Item::TraitAlias(_)
            | Item::Use(_)
            | Item::ExternCrate(_)
            | Item::ForeignMod(_) => {}
            // A top-level macro invocation is only
            // certainly inert when it is a compile guard.
            Item::Macro(item) if last_segment(&item.mac.path) == "compile_error" => {}
            // A top-level macro definition is a template
            // the walker cannot expand, and verbatim is
            // unparsed: both refuse (none exist today).
            _ => panic!("{file}: unhandled item kind hides possible bodies"),
        }
    }
}

/// Single-pass census of accessor calls plus `static mut` items.
pub(crate) struct Census {
    counts: BTreeMap<String, usize>,
    static_muts: Vec<String>,
}

impl<'ast> Visit<'ast> for Census {
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method = node.method.to_string();
        if TAINT_SOURCES.contains(&method.as_str()) {
            *self.counts.entry(method).or_insert(0) += 1;
        }
        syn::visit::visit_expr_method_call(self, node);
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        // UFCS spelling (`HashMap::get_ptr_mut(..)`): the last
        // segment decides, so a UFCS lookup drifts the census too.
        if let syn::Expr::Path(path) = super::counted_tables::bare(&node.func)
            && let Some(last) = path.path.segments.last()
            && TAINT_SOURCES.contains(&last.ident.to_string().as_str())
        {
            *self.counts.entry(last.ident.to_string()).or_insert(0) += 1;
        }
        syn::visit::visit_expr_call(self, node);
    }
    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if matches!(node.mutability, syn::StaticMutability::Mut(_)) {
            self.static_muts.push(node.ident.to_string());
        }
        syn::visit::visit_item_static(self, node);
    }
}

/// Occurrence census of shared-sink calls per function. Nested
/// functions count under `parent::inner`, matching the walker's
/// naming; closures count under their enclosing function.
pub(crate) struct SinkCensus {
    current: String,
    counts: BTreeMap<(String, String), usize>,
}

impl<'ast> Visit<'ast> for SinkCensus {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let outer = std::mem::take(&mut self.current);
        self.current = format!("{outer}::{}", node.sig.ident);
        syn::visit::visit_item_fn(self, node);
        self.current = outer;
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = strip_parens(&node.func) {
            let full = path_text(&path.path);
            let sink = path.path.segments.len() == 1 && LOCAL_SINKS.contains(&full.as_str())
                || ATOMIC_INTRINSICS.contains(&last_segment(&path.path).as_str());
            if sink {
                *self.counts.entry((self.current.clone(), full)).or_insert(0) += 1;
            }
        }
        syn::visit::visit_expr_call(self, node);
    }
}

/// Scan one Rust source text. `file` is the short name used in records.
/// Iterate return-taint to stability, at most `bound` passes.
/// Returns false when the bound exhausts without convergence (the
/// caller records the violation): with monotone insert-only maps
/// `fns + 1` passes always suffice, so exhaustion is a checker
/// bug, never a slow tree.
pub(crate) fn run_return_fixpoint(ctx: &mut Ctx, bound: usize) -> bool {
    for _ in 0..bound {
        let before = ctx.return_tainted.clone();
        ctx.analyze_all();
        if ctx.return_tainted == before {
            return true;
        }
    }
    false
}

pub fn scan_rust_source(file: &str, text: &str, allow: &mut Allowlist) -> RustScan {
    let parsed: File = match syn::parse_file(text) {
        Ok(file) => file,
        Err(err) => {
            return RustScan {
                sites: BTreeSet::new(),
                violations: vec![Violation {
                    file: file.to_string(),
                    line: err.span().start().line,
                    function: String::new(),
                    shape: "parse_error".to_string(),
                    detail: err.to_string(),
                }],
                accessor_counts: BTreeMap::new(),
                static_muts: Vec::new(),
                sink_counts: BTreeMap::new(),
            };
        }
    };
    let mut ctx = Ctx {
        file,
        allow,
        fns: HashMap::new(),
        closures: HashMap::new(),
        return_tainted: HashMap::new(),
        closures_return: HashMap::new(),
        analyzing: HashSet::new(),
        record: false,
        sites: BTreeSet::new(),
        violations: Vec::new(),
    };
    collect_rust_fns(&parsed.items, String::new(), &mut ctx);
    // Fail closed on unhandled item kinds that could hide bodies.
    assert_no_hidden_rust_items(&parsed.items, file);
    let bodies: Vec<&Block> = ctx.fns.values().map(|info| info.body).collect();
    for body in bodies {
        ctx.collect_closures(body);
    }
    // Return-taint fixpoint (dry runs), then one recording pass.
    // The map grows monotonically (entries only flip false->true),
    // so `fns + 1` passes always converge; anything else is a
    // checker bug and refuses rather than silently under-tainting.
    let fixpoint_bound = ctx.fns.len() + 1;
    if !run_return_fixpoint(&mut ctx, fixpoint_bound) {
        ctx.violations.push(Violation {
            file: file.to_string(),
            line: 0,
            function: String::new(),
            shape: "return_taint_fixpoint".to_string(),
            detail: "return-taint fixpoint did not converge".to_string(),
        });
    }
    ctx.record = true;
    ctx.analyze_all();
    let mut census = Census {
        counts: BTreeMap::new(),
        static_muts: Vec::new(),
    };
    census.visit_file(&parsed);
    let mut sinks = SinkCensus {
        current: String::new(),
        counts: BTreeMap::new(),
    };
    let mut bodies: Vec<(String, &Block)> = ctx
        .fns
        .values()
        .map(|info| (info.name.clone(), info.body))
        .collect();
    bodies.sort_by(|left, right| left.0.cmp(&right.0));
    for (name, body) in bodies {
        sinks.current = name;
        sinks.visit_block(body);
    }
    let mut violations = ctx.violations;
    violations.sort_by_key(|a| a.display());
    violations.dedup_by(|a, b| a.display() == b.display());
    RustScan {
        sites: ctx.sites,
        violations,
        accessor_counts: census.counts,
        static_muts: census.static_muts,
        sink_counts: sinks.counts,
    }
}

#[test]
pub(crate) fn rust_map_values_have_no_unclassified_mutation() {
    let root = repo_root();
    let mut allow = Allowlist::load_lang("rust");
    let mut sites = BTreeSet::new();
    let mut violations = Vec::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut static_muts = Vec::new();
    let mut sinks: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let files = super::scope::expanded_bpf_sources(&root);
    for rel in RUST_BPF_FILES {
        let text: &str = files
            .get(*rel)
            .map(String::as_str)
            .unwrap_or_else(|| panic!("scope missing {rel}"));
        let short = rel.rsplit('/').next().unwrap_or(rel);
        let scan = scan_rust_source(short, text, &mut allow);
        sites.extend(scan.sites);
        violations.extend(scan.violations);
        for (method, count) in scan.accessor_counts {
            *counts.entry(method).or_insert(0) += count;
        }
        for ((function, callee), count) in scan.sink_counts {
            *sinks
                .entry((short.to_string(), function, callee))
                .or_insert(0) += count;
        }
        static_muts.extend(
            scan.static_muts
                .into_iter()
                .map(|name| format!("{short}::{name}")),
        );
    }
    for (method, expected) in ACCESSOR_CENSUS {
        let actual = counts.get(*method).copied().unwrap_or(0);
        assert_eq!(
            actual, *expected,
            "accessor census drift for .{method}(): review the new lookup flow"
        );
    }
    assert_sink_census(&sinks);
    assert!(
        static_muts.is_empty(),
        "unexpected `static mut` items (unowned mutation):\n  {}",
        static_muts.join("\n  ")
    );
    assert_no_violations(&violations, "rust");
    let rust_sites: BTreeSet<Site> = sites.into_iter().collect();
    assert_sites_and_allowlist(rust_sites, &allow, "rust");
}

/// Assert the observed sink-call census equals the pinned table
/// exactly, rendering drifted rows with their counts.
fn assert_sink_census(observed: &BTreeMap<(String, String, String), usize>) {
    let mut expected: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    for (file, function, callee, count) in SINK_CALL_CENSUS {
        let prior = expected.insert(
            (file.to_string(), function.to_string(), callee.to_string()),
            *count,
        );
        assert!(
            prior.is_none(),
            "duplicate sink census row for {file}:{function} {callee}"
        );
    }
    let mut keys: BTreeSet<(String, String, String)> = BTreeSet::new();
    keys.extend(expected.keys().cloned());
    keys.extend(observed.keys().cloned());
    let mut drift = Vec::new();
    for key in &keys {
        let want = expected.get(key).copied().unwrap_or(0);
        let got = observed.get(key).copied().unwrap_or(0);
        if want != got {
            drift.push(format!(
                "{}:{} {}: table {want}, code {got}",
                key.0, key.1, key.2
            ));
        }
    }
    assert!(
        drift.is_empty(),
        "sink-call census drift (review each row):\n  {}",
        drift.join("\n  ")
    );
}
