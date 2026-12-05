// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Configuration (`cfg`) construction for RA-backed resolution.
//!
//! rust-analyzer evaluates `cfg`/`cfg_attr` while resolving modules, so
//! every load states its configuration exactly. Cargo loads take the
//! target/feature configuration from `cargo metadata` plus `rustc --print
//! cfg` (handled inside `ra_ap_project_model`); only the product
//! build-script cfgs are injected, via [`build_script_diff`]. In-memory
//! loads (fixtures, move excerpts) have no cargo run, so [`memory_cfg`]
//! pins the same configuration by hand: Linux x86-64 target atoms (the
//! stable subset of `rustc --print cfg`, see `PINNED_TARGET_ATOMS`), the
//! requested `test` flag, and one `feature = "..."` atom per name the
//! caller collected.

use std::collections::BTreeSet;

use ra_ap_cfg::{CfgAtom, CfgDiff, CfgExpr, CfgOptions};
use ra_ap_intern::Symbol;
use syn::punctuated::Punctuated;
use syn::token::Comma;
use syn::visit::Visit;

/// Target atoms for x86_64-unknown-linux-gnu as printed by
/// `rustc --print cfg`, minus host-varying `target_feature` atoms beyond
/// the x86-64 baseline (`fxsr`, `sse`, `sse2`): the baseline holds on every
/// x86-64 host, while the ambient CPU adds more on some machines.
/// `tests/ra_cfg.rs` asserts this list is a subset of the release
/// compiler's own output, so drift fails loudly instead of silently
/// changing which modules resolve.
pub const PINNED_TARGET_ATOMS: &[&str] = &[
    "debug_assertions",
    "panic=\"unwind\"",
    "target_abi=\"\"",
    "target_arch=\"x86_64\"",
    "target_endian=\"little\"",
    "target_env=\"gnu\"",
    "target_family=\"unix\"",
    "target_feature=\"fxsr\"",
    "target_feature=\"sse\"",
    "target_feature=\"sse2\"",
    "target_has_atomic=\"16\"",
    "target_has_atomic=\"32\"",
    "target_has_atomic=\"64\"",
    "target_has_atomic=\"8\"",
    "target_has_atomic=\"ptr\"",
    "target_has_atomic_primitive_alignment=\"16\"",
    "target_has_atomic_primitive_alignment=\"32\"",
    "target_has_atomic_primitive_alignment=\"64\"",
    "target_has_atomic_primitive_alignment=\"8\"",
    "target_has_atomic_primitive_alignment=\"ptr\"",
    "target_os=\"linux\"",
    "target_pointer_width=\"64\"",
    "target_vendor=\"unknown\"",
    "unix",
];

/// Parse one `rustc --print cfg` line (`name` or `name="value"`) into an
/// atom. Returns `None` for blank lines.
pub fn parse_print_cfg_atom(line: &str) -> Option<CfgAtom> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    match line.split_once('=') {
        Some((key, quoted)) => {
            let value = quoted.trim().trim_matches('"');
            Some(CfgAtom::KeyValue {
                key: Symbol::intern(key.trim()),
                value: Symbol::intern(value),
            })
        }
        None => Some(CfgAtom::Flag(Symbol::intern(line))),
    }
}

/// The pinned Linux x86-64 target configuration.
pub fn linux_target_cfg() -> CfgOptions {
    let mut cfg = CfgOptions::default();
    for atom in PINNED_TARGET_ATOMS {
        let parsed = parse_print_cfg_atom(atom)
            .unwrap_or_else(|| panic!("pinned cfg atom never parses: {atom:?}"));
        match parsed {
            CfgAtom::Flag(key) => cfg.insert_atom(key),
            CfgAtom::KeyValue { key, value } => cfg.insert_key_value(key, value),
        }
    }
    cfg
}

/// The pinned target plus extra flag atoms (test seam for
/// configuration assertions; integration tests cannot construct
/// `cfg` atoms directly).
pub fn cfg_with_flags(flags: &[&str]) -> CfgOptions {
    let mut cfg = linux_target_cfg();
    for flag in flags {
        cfg.insert_atom(Symbol::intern(flag));
    }
    cfg
}

/// Configuration for an in-memory crate: the pinned target, `test` when
/// `with_test` is set, and one `feature = "..."` atom per collected name.
///
/// Move excerpts pass the union of the feature names mentioned on either
/// side (see [`features_in_source`]), so an item two sides wrote under
/// different feature gates still participates on both; the token
/// comparison then decides. Real feature unification across the excerpt is
/// future work (see the crate README).
pub fn memory_cfg(with_test: bool, features: &BTreeSet<String>) -> CfgOptions {
    let mut cfg = linux_target_cfg();
    if with_test {
        cfg.insert_atom(Symbol::intern("test"));
    }
    for name in features {
        cfg.insert_key_value(Symbol::intern("feature"), Symbol::intern(name));
    }
    cfg
}

/// Build-script cfgs for the default FULL product build, as derived from
/// `build.rs` with no `P11SCOPE_*` overrides and default features:
/// `p11scope_journal`, `p11scope_birth_marker` and
/// `p11scope_counter_objects` are enabled; the proof/small/image cfgs stay
/// off. Applied selectively to the `p11scope` package on cargo loads (the
/// key is the cargo package name). Build scripts never run inside the
/// checker: running them would build the BPF objects with a nightly
/// toolchain.
pub fn build_script_diff() -> CfgDiff {
    CfgDiff::new(
        vec![
            CfgAtom::Flag(Symbol::intern("p11scope_journal")),
            CfgAtom::Flag(Symbol::intern("p11scope_birth_marker")),
            CfgAtom::Flag(Symbol::intern("p11scope_counter_objects")),
        ],
        vec![
            CfgAtom::Flag(Symbol::intern("p11scope_journal_roots")),
            CfgAtom::Flag(Symbol::intern("p11scope_small_discovery_ring")),
            CfgAtom::Flag(Symbol::intern("p11scope_image_bank_proof")),
        ],
    )
}

/// Every `feature = "..."` name mentioned in `#[cfg]`/`#[cfg_attr]`
/// attributes in `text`. Unparseable text yields no names; callers
/// validate parsing separately so a syntax error still surfaces as a
/// typed parse failure, never as an empty feature set that silently
/// drops gated items.
pub fn features_in_source(text: &str) -> BTreeSet<String> {
    struct Visitor {
        names: BTreeSet<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Visitor {
        fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
            if crate::attr_path_is(node.path(), "cfg")
                || crate::attr_path_is(node.path(), "cfg_attr")
            {
                collect_feature_names(&node.meta, &mut self.names);
            }
            syn::visit::visit_attribute(self, node);
        }
    }
    let mut visitor = Visitor {
        names: BTreeSet::new(),
    };
    if let Ok(parsed) = syn::parse_file(text) {
        visitor.visit_file(&parsed);
    }
    visitor.names
}

/// One `feature = "name"` per matching nested meta item, recursing
/// through `any`/`all`/`not` and through both the condition and the
/// payload of `cfg_attr` (a payload can expand to a real `cfg` such
/// as `cfg(feature = "...")`, whose names must join the union).
fn collect_feature_names(meta: &syn::Meta, out: &mut BTreeSet<String>) {
    match meta {
        syn::Meta::Path(_) => {}
        syn::Meta::List(list) => {
            let items = list
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::token::Comma>::parse_terminated,
                )
                .unwrap_or_default();
            for item in &items {
                collect_feature_names(item, out);
            }
        }
        syn::Meta::NameValue(named) => {
            if crate::attr_path_is(&named.path, "feature")
                && let syn::Expr::Lit(literal) = &named.value
                && let syn::Lit::Str(name) = &literal.lit
            {
                out.insert(name.value());
            }
        }
    }
}

/// Whether an item carrying `attrs` is compiled under `cfg`: the
/// conjunction of its effective `#[cfg]` predicates after `cfg_attr`
/// expansion, evaluated with the same options rust-analyzer loaded.
/// Returns `None` when any predicate is malformed (callers fail
/// closed with a typed refusal); unknown bare names and string
/// values evaluate `false`, matching rustc without those `--cfg`s.
/// Raw spellings (`r#unix`, `r#feature`, `r#any`) evaluate exactly
/// like their plain form, matching rustc.
pub fn item_cfg_active(attrs: &[syn::Attribute], cfg: &CfgOptions) -> Option<bool> {
    item_cfg_traced(attrs, cfg).ok()
}

/// Activity of an item's attributes under `cfg`: live, dead, or
/// unprovable with the offending attribute's own line (no fallback
/// guessing: every failure below names its attribute). Every cfg
/// gate in the listing, validation, and move collector shares this
/// one interpretation; only expansion-call gating keeps its own
/// (re-parsed attributes carry no file spans, so its refusals anchor
/// at the call).
pub fn cfg_live(attrs: &[syn::Attribute], cfg: &CfgOptions) -> Result<bool, usize> {
    item_cfg_traced(attrs, cfg)
}

/// Activity plus first-failure line: `Ok` for live/dead, `Err` with
/// the malformed attribute's line. A disabled `cfg_attr` never
/// evaluates its payloads (matching rustc, which strips them
/// unexpanded).
fn item_cfg_traced(attrs: &[syn::Attribute], cfg: &CfgOptions) -> Result<bool, usize> {
    use syn::spanned::Spanned;
    let mut active = true;
    for attr in attrs {
        let line = attr.span().start().line;
        for predicate in attr_cfgs(attr, cfg).map_err(|()| line)? {
            active &= cfg.check(&predicate).ok_or(line)?;
        }
    }
    Ok(active)
}

/// Effective `#[cfg]` predicates of one attribute: direct ones plus
/// the payloads of an enabled `#[cfg_attr]` (recursively). `Err` on
/// any malformed predicate or payload; non-cfg attributes and
/// non-cfg payloads (derive, doc, …) contribute nothing.
fn attr_cfgs(attr: &syn::Attribute, cfg: &CfgOptions) -> Result<Vec<CfgExpr>, ()> {
    let mut out = Vec::new();
    if crate::attr_path_is(attr.path(), "cfg") {
        let predicate = attr.parse_args::<syn::Meta>().map_err(|_| ())?;
        out.push(cfg_meta_to_expr(&predicate).ok_or(())?);
    } else if crate::attr_path_is(attr.path(), "cfg_attr") {
        let nested = attr
            .parse_args_with(Punctuated::<syn::Meta, Comma>::parse_terminated)
            .map_err(|_| ())?;
        let mut nested = nested.into_iter();
        let condition = cfg_meta_to_expr(nested.next().as_ref().ok_or(())?).ok_or(())?;
        if cfg.check(&condition).ok_or(())? {
            for payload in nested {
                payload_to_cfgs(&payload, cfg, &mut out)?;
            }
        }
    }
    Ok(out)
}

/// `cfg`/`cfg_attr` predicates inside one `cfg_attr` payload meta.
/// Non-cfg payload attrs (derive, doc, …) do not gate compilation.
fn payload_to_cfgs(
    meta: &syn::Meta,
    cfg: &CfgOptions,
    out: &mut Vec<CfgExpr>,
) -> Result<(), ()> {
    let path = meta.path();
    if crate::attr_path_is(path, "cfg") {
        let predicate = match meta {
            syn::Meta::List(list) => list.parse_args::<syn::Meta>().map_err(|_| ())?,
            _ => return Err(()),
        };
        out.push(cfg_meta_to_expr(&predicate).ok_or(())?);
    } else if crate::attr_path_is(path, "cfg_attr") {
        let nested = match meta {
            syn::Meta::List(list) => list
                .parse_args_with(Punctuated::<syn::Meta, Comma>::parse_terminated)
                .map_err(|_| ())?,
            _ => return Err(()),
        };
        let mut nested = nested.into_iter();
        let condition = cfg_meta_to_expr(nested.next().as_ref().ok_or(())?).ok_or(())?;
        if cfg.check(&condition).ok_or(())? {
            for payload in nested {
                payload_to_cfgs(&payload, cfg, out)?;
            }
        }
    }
    Ok(())
}

/// One `cfg(...)` predicate as rust-analyzer reads it. Bare names,
/// keys, and combinators unescape `r#` first (rustc evaluates them
/// transparently); string values map directly; anything else is
/// malformed.
fn cfg_meta_to_expr(meta: &syn::Meta) -> Option<CfgExpr> {
    match meta {
        syn::Meta::Path(path) => {
            let name = path.get_ident()?.to_string();
            Some(CfgExpr::Atom(CfgAtom::Flag(Symbol::intern(
                crate::unescape_raw(&name),
            ))))
        }
        syn::Meta::NameValue(named) => {
            let name = named.path.get_ident()?.to_string();
            let name = crate::unescape_raw(&name);
            let syn::Expr::Lit(literal) = &named.value else {
                return None;
            };
            let syn::Lit::Str(value) = &literal.lit else {
                return None;
            };
            Some(CfgExpr::Atom(CfgAtom::KeyValue {
                key: Symbol::intern(name),
                value: Symbol::intern(&value.value()),
            }))
        }
        syn::Meta::List(list) => {
            let combinator = list.path.get_ident()?.to_string();
            let combinator = crate::unescape_raw(&combinator);
            let nested = list
                .parse_args_with(Punctuated::<syn::Meta, Comma>::parse_terminated)
                .ok()?;
            let mut exprs = Vec::new();
            for item in nested {
                exprs.push(cfg_meta_to_expr(&item)?);
            }
            match combinator {
                "all" => Some(CfgExpr::All(exprs.into_boxed_slice())),
                "any" => Some(CfgExpr::Any(exprs.into_boxed_slice())),
                "not" => {
                    let [single] = exprs.try_into().ok()?;
                    Some(CfgExpr::Not(Box::new(single)))
                }
                _ => None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn print_cfg_values_unquote_exactly() {
        // Value quotes never leak into the atom: the integration
        // test compares mutant-parsed expectations against each
        // other, so only an exact assertion pins the unquoting.
        assert_eq!(
            parse_print_cfg_atom("target_os = \"linux\""),
            Some(CfgAtom::KeyValue {
                key: Symbol::intern("target_os"),
                value: Symbol::intern("linux"),
            })
        );
    }

    fn attrs_of(item: &str) -> Vec<syn::Attribute> {
        let file: syn::File = syn::parse_str(item).unwrap();
        let syn::Item::Fn(func) = &file.items[0] else {
            panic!("expected fn item");
        };
        func.attrs.clone()
    }

    #[test]
    fn item_cfg_truth_table() {
        let cfg = memory_cfg(false, &BTreeSet::from(["feat".to_owned()]));
        // No predicates: active.
        assert_eq!(item_cfg_active(&attrs_of("fn f() {}"), &cfg), Some(true));
        // Direct predicates, true and false.
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg(unix)] fn f() {}"), &cfg),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg(any())] fn f() {}"), &cfg),
            Some(false)
        );
        // Conjunction across attributes.
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg(unix)] #[cfg(feature = \"feat\")] fn f() {}"),
                &cfg
            ),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg(unix)] #[cfg(feature = \"nope\")] fn f() {}"),
                &cfg
            ),
            Some(false)
        );
        // Unknown names evaluate false, like rustc without the flag.
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg(some_custom)] fn f() {}"), &cfg),
            Some(false)
        );
        // Combinators.
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg(all(unix, feature = \"feat\"))] fn f() {}"),
                &cfg
            ),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg(not(unix))] fn f() {}"), &cfg),
            Some(false)
        );
        // cfg_attr expansion: enabled payload gates, disabled drops.
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg_attr(unix, cfg(feature = \"feat\"))] fn f() {}"),
                &cfg
            ),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg_attr(any(), cfg(feature = \"feat\"))] fn f() {}"),
                &cfg
            ),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg_attr(unix, cfg(feature = \"nope\"))] fn f() {}"),
                &cfg
            ),
            Some(false)
        );
        // Non-cfg payload attrs never gate.
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg_attr(unix, derive(Clone))] fn f() {}"),
                &cfg
            ),
            Some(true)
        );
        // Malformed predicates fail closed (None), never guess.
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg(foo bar)] fn f() {}"), &cfg),
            None
        );
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg(not(unix, x11))] fn f() {}"), &cfg),
            None
        );
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg(feature = 1)] fn f() {}"), &cfg),
            None
        );
        assert_eq!(item_cfg_active(&attrs_of("#[cfg] fn f() {}"), &cfg), None);
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg_attr] fn f() {}"), &cfg),
            None
        );
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg_attr(any(), cfg(feature = \"nope\"))] fn f() {}"),
                &cfg
            ),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg(all(unix, feature = \"nope\"))] fn f() {}"),
                &cfg
            ),
            Some(false)
        );
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg(any(feature = \"nope\", unix))] fn f() {}"),
                &cfg
            ),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg_attr(unix, cfg_attr(unix, cfg(feature = \"nope\")))] fn f() {}"),
                &cfg
            ),
            Some(false)
        );
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg(foo(bar))] fn f() {}"), &cfg),
            None
        );
    }
}
