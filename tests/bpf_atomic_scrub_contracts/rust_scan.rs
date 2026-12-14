//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Rust scanner entry: collection, census, scan driver, test.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use syn::visit::Visit;
use syn::{Block, ExprMethodCall, File, FnArg, Item, ItemFn, Type};

use super::allow::Allowlist;
use super::{
    RUST_BPF_FILES, Site, Violation, assert_no_violations, assert_sites_and_allowlist, read_source,
    repo_root,
};

use super::rust_tables::{
    ACCESSOR_CENSUS, Ctx, FnInfo, RustScan, TAINT_SOURCES, path_text, pattern_idents,
    strip_type_parens,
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
            | Item::ForeignMod(_)
            | Item::Macro(_)
            | Item::Verbatim(_) => {}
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
    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if matches!(node.mutability, syn::StaticMutability::Mut(_)) {
            self.static_muts.push(node.ident.to_string());
        }
        syn::visit::visit_item_static(self, node);
    }
}

/// Scan one Rust source text. `file` is the short name used in records.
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
            };
        }
    };
    let mut ctx = Ctx {
        file,
        allow,
        fns: HashMap::new(),
        closures: HashMap::new(),
        return_tainted: HashMap::new(),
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
    for _ in 0..5 {
        let before = ctx.return_tainted.clone();
        ctx.analyze_all();
        if ctx.return_tainted == before {
            break;
        }
    }
    ctx.record = true;
    ctx.analyze_all();
    let mut census = Census {
        counts: BTreeMap::new(),
        static_muts: Vec::new(),
    };
    census.visit_file(&parsed);
    let mut violations = ctx.violations;
    violations.sort_by_key(|a| a.display());
    violations.dedup_by(|a, b| a.display() == b.display());
    RustScan {
        sites: ctx.sites,
        violations,
        accessor_counts: census.counts,
        static_muts: census.static_muts,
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
    for rel in RUST_BPF_FILES {
        let text = read_source(&root, rel);
        let short = rel.rsplit('/').next().unwrap_or(rel);
        let scan = scan_rust_source(short, &text, &mut allow);
        sites.extend(scan.sites);
        violations.extend(scan.violations);
        for (method, count) in scan.accessor_counts {
            *counts.entry(method).or_insert(0) += count;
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
    assert!(
        static_muts.is_empty(),
        "unexpected `static mut` items (unowned mutation):\n  {}",
        static_muts.join("\n  ")
    );
    assert_no_violations(&violations, "rust");
    let rust_sites: BTreeSet<Site> = sites.into_iter().collect();
    assert_sites_and_allowlist(rust_sites, &allow, "rust");
}
