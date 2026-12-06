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
/// the malformed attribute's line. Attributes evaluate in order and
/// stop at the first false (rustc never reports a malformed cfg
/// after a killing one); a disabled `cfg_attr` never evaluates its
/// payloads (rustc strips them unexpanded). Within one predicate
/// every part must convert (rustc validates all combinator arms).
fn item_cfg_traced(attrs: &[syn::Attribute], cfg: &CfgOptions) -> Result<bool, usize> {
    use syn::spanned::Spanned;
    for attr in attrs {
        let line = attr.span().start().line;
        for predicate in attr_cfgs(attr, cfg).map_err(|()| line)? {
            if !cfg.check(&predicate).ok_or(line)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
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
        // A condition with no payload is a rustc parse error, not a
        // live attribute.
        let mut payloads = nested.peekable();
        payloads.peek().ok_or(())?;
        if cfg.check(&condition).ok_or(())? {
            for payload in payloads {
                payload_to_cfgs(&payload, cfg, &mut out)?;
            }
        }
    }
    Ok(out)
}

/// Builtin attributes that may appear as an enabled `cfg_attr`
/// payload without further proof: rustc knows them by name, so they
/// expand without error (their argument forms and positions are not
/// modeled; see the module docs). Any other single-segment payload
/// is an unresolved attribute on live code (rustc "cannot find
/// attribute"), so it refuses. Extend with a rustc control if the
/// analyzed tree grows a new builtin here; the parity run proves the
/// current tree fits.
const KNOWN_INERT_PAYLOADS: &[&str] = &[
    "allow",
    "bench",
    "deny",
    "deprecated",
    "derive",
    "doc",
    "expect",
    "forbid",
    "ignore",
    "macro_export",
    "must_use",
    "path",
    "should_panic",
    "test",
    "warn",
];

/// Tool modules whose qualified attributes warn (unknown lint) but
/// never error by name alone.
const KNOWN_TOOL_PAYLOADS: &[&str] = &["clippy", "diagnostic", "rustfmt", "rustdoc"];

/// `cfg`/`cfg_attr` predicates inside one `cfg_attr` payload meta.
/// Known inert payloads (derive, doc, allow, …) and registered tool
/// attributes do not gate compilation; an unknown payload on live
/// code is a rustc "cannot find attribute" error, so it refuses.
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
        let mut payloads = nested.peekable();
        payloads.peek().ok_or(())?;
        if cfg.check(&condition).ok_or(())? {
            for payload in payloads {
                payload_to_cfgs(&payload, cfg, out)?;
            }
        }
    } else if !known_inert_payload(path) {
        return Err(());
    }
    Ok(())
}

/// True for payload paths rustc accepts by name alone: known
/// builtins (raw spelling aside) and registered tool modules.
fn known_inert_payload(path: &syn::Path) -> bool {
    if path.segments.len() > 1 {
        return path
            .segments
            .first()
            .is_some_and(|tool| KNOWN_TOOL_PAYLOADS.contains(&tool.ident.to_string().as_str()));
    }
    path.get_ident().is_some_and(|ident| {
        KNOWN_INERT_PAYLOADS.contains(&crate::unescape_raw(&ident.to_string()))
    })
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

/// Activity of a file's inner attributes (`#![...]`): live, dead,
/// or unprovable with the offending line. Callers skip dead files
/// entirely (their text is not compiled) and refuse unprovable ones
/// with a typed `InvalidCfg`.
pub fn file_inner_active(file: &syn::File, cfg: &CfgOptions) -> Result<bool, usize> {
    cfg_live(&file.attrs, cfg)
}

/// Validate every `cfg`/`cfg_attr` in live code of `file`: `Ok` when
/// all live-context predicates are well-formed, `Err` with the first
/// malformed attribute's line otherwise.
///
/// Activity threads from the file's inner attributes through every
/// item, associated item, field, variant, statement, arm, parameter
/// and expression exactly as rustc strips: dead subtrees are never
/// validated (a malformed cfg under `#[cfg(any())]` is silent in
/// rustc), while a malformed cfg anywhere live is an error. Callers
/// map `Err` to a typed `InvalidCfg` refusal. Macro bodies are
/// opaque token streams (validated at their expansion site, if
/// expanded); unknown direct attributes are outside the cfg class.
pub fn validate_file_cfg(file: &syn::File, cfg: &CfgOptions) -> Result<(), usize> {
    let mut walker = Validate {
        cfg,
        alive: true,
        stack: Vec::new(),
        err: None,
    };
    walker.visit_file(file);
    match walker.err {
        Some(line) => Err(line),
        None => Ok(()),
    }
}

struct Validate<'a> {
    cfg: &'a CfgOptions,
    alive: bool,
    stack: Vec<bool>,
    err: Option<usize>,
}

impl Validate<'_> {
    /// Enter a node carrying `attrs`: push the enclosing activity,
    /// then refuse (`false`) when an earlier error already fired,
    /// skip (`false`) when the context is dead, else evaluate and
    /// descend (`true`). Every call pairs with [`Validate::exit`].
    fn enter(&mut self, attrs: Option<&[syn::Attribute]>) -> bool {
        self.stack.push(self.alive);
        if self.err.is_some() {
            return false;
        }
        let Some(attrs) = attrs else {
            return true;
        };
        if !self.alive {
            return false;
        }
        match cfg_live(attrs, self.cfg) {
            Ok(active) => {
                self.alive = active;
                true
            }
            Err(line) => {
                self.err = Some(line);
                false
            }
        }
    }

    fn exit(&mut self) {
        if let Some(alive) = self.stack.pop() {
            self.alive = alive;
        }
    }
}

macro_rules! validate_node {
    ($method:ident, $ty:ty, $attrs:expr, $recurse:expr) => {
        fn $method(&mut self, node: &'ast $ty) {
            let descend = self.enter($attrs(node));
            if descend {
                $recurse(self, node);
            }
            self.exit();
        }
    };
}

impl<'ast> syn::visit::Visit<'ast> for Validate<'_> {
    validate_node!(
        visit_file,
        syn::File,
        |node: &'ast syn::File| Some(node.attrs.as_slice()),
        syn::visit::visit_file
    );
    validate_node!(
        visit_item,
        syn::Item,
        item_attrs,
        syn::visit::visit_item
    );
    validate_node!(
        visit_impl_item,
        syn::ImplItem,
        assoc_attrs,
        syn::visit::visit_impl_item
    );
    validate_node!(
        visit_trait_item,
        syn::TraitItem,
        trait_attrs,
        syn::visit::visit_trait_item
    );
    validate_node!(
        visit_foreign_item,
        syn::ForeignItem,
        foreign_attrs,
        syn::visit::visit_foreign_item
    );
    validate_node!(
        visit_field,
        syn::Field,
        |node: &'ast syn::Field| Some(node.attrs.as_slice()),
        syn::visit::visit_field
    );
    validate_node!(
        visit_variant,
        syn::Variant,
        |node: &'ast syn::Variant| Some(node.attrs.as_slice()),
        syn::visit::visit_variant
    );
    validate_node!(
        visit_stmt,
        syn::Stmt,
        stmt_attrs,
        syn::visit::visit_stmt
    );
    validate_node!(
        visit_arm,
        syn::Arm,
        |node: &'ast syn::Arm| Some(node.attrs.as_slice()),
        syn::visit::visit_arm
    );
    validate_node!(
        visit_expr,
        syn::Expr,
        expr_attrs,
        syn::visit::visit_expr
    );
    validate_node!(
        visit_type_param,
        syn::TypeParam,
        |node: &'ast syn::TypeParam| Some(node.attrs.as_slice()),
        syn::visit::visit_type_param
    );
    validate_node!(
        visit_const_param,
        syn::ConstParam,
        |node: &'ast syn::ConstParam| Some(node.attrs.as_slice()),
        syn::visit::visit_const_param
    );
    validate_node!(
        visit_pat_type,
        syn::PatType,
        |node: &'ast syn::PatType| Some(node.attrs.as_slice()),
        syn::visit::visit_pat_type
    );
}

/// Outer attributes of an item; `None` for verbatim items (opaque
/// tokens, no separable attributes).
fn item_attrs(item: &syn::Item) -> Option<&[syn::Attribute]> {
    match item {
        syn::Item::Const(item) => Some(&item.attrs),
        syn::Item::Enum(item) => Some(&item.attrs),
        syn::Item::ExternCrate(item) => Some(&item.attrs),
        syn::Item::Fn(item) => Some(&item.attrs),
        syn::Item::ForeignMod(item) => Some(&item.attrs),
        syn::Item::Impl(item) => Some(&item.attrs),
        syn::Item::Macro(item) => Some(&item.attrs),
        syn::Item::Mod(item) => Some(&item.attrs),
        syn::Item::Static(item) => Some(&item.attrs),
        syn::Item::Struct(item) => Some(&item.attrs),
        syn::Item::Trait(item) => Some(&item.attrs),
        syn::Item::TraitAlias(item) => Some(&item.attrs),
        syn::Item::Type(item) => Some(&item.attrs),
        syn::Item::Union(item) => Some(&item.attrs),
        syn::Item::Use(item) => Some(&item.attrs),
        syn::Item::Verbatim(_) => None,
        _ => None,
    }
}

/// Outer attributes of an associated item; `None` for macros and
/// verbatim entries.
fn assoc_attrs(item: &syn::ImplItem) -> Option<&[syn::Attribute]> {
    match item {
        syn::ImplItem::Const(item) => Some(&item.attrs),
        syn::ImplItem::Fn(item) => Some(&item.attrs),
        syn::ImplItem::Type(item) => Some(&item.attrs),
        _ => None,
    }
}

/// Outer attributes of a trait item; `None` for macros and verbatim
/// entries.
fn trait_attrs(item: &syn::TraitItem) -> Option<&[syn::Attribute]> {
    match item {
        syn::TraitItem::Const(item) => Some(&item.attrs),
        syn::TraitItem::Fn(item) => Some(&item.attrs),
        syn::TraitItem::Type(item) => Some(&item.attrs),
        _ => None,
    }
}

/// Outer attributes of a foreign item; `None` for macros and verbatim
/// entries.
fn foreign_attrs(item: &syn::ForeignItem) -> Option<&[syn::Attribute]> {
    match item {
        syn::ForeignItem::Fn(item) => Some(&item.attrs),
        syn::ForeignItem::Static(item) => Some(&item.attrs),
        syn::ForeignItem::Type(item) => Some(&item.attrs),
        _ => None,
    }
}

/// Outer attributes of a statement; `None` for items (visited
/// through [`syn::visit::Visit::visit_item`]) and expressions
/// (through `visit_expr`), whose own gates apply.
fn stmt_attrs(stmt: &syn::Stmt) -> Option<&[syn::Attribute]> {
    match stmt {
        syn::Stmt::Local(local) => Some(&local.attrs),
        syn::Stmt::Macro(styled) => Some(&styled.attrs),
        syn::Stmt::Item(_) | syn::Stmt::Expr(_, _) => None,
    }
}

/// String literals of `include!` calls in live code of `file`:
/// the fragment targets whose inner attributes rustc forbids (an
/// inner attribute inside an `include!` expansion is always an
/// error, even a dead one). Dead calls contribute nothing (rustc
/// never expands them); aliases (`use x::include as inc`) resolve
/// per file from live imports, exactly as rust-analyzer does. Callers
/// join each literal against the including file's directory.
pub fn live_include_targets(file: &syn::File, cfg: &CfgOptions) -> Vec<String> {
    let mut walker = LiveIncludes {
        cfg,
        alive: true,
        stack: Vec::new(),
        aliases: std::collections::HashSet::new(),
        targets: Vec::new(),
        collect_aliases: true,
    };
    // Aliases first: imports bind order-independently, so a `use`
    // below the call still routes it.
    walker.visit_file(file);
    walker.collect_aliases = false;
    walker.alive = true;
    walker.stack.clear();
    walker.visit_file(file);
    walker.targets.sort();
    walker.targets.dedup();
    walker.targets
}

struct LiveIncludes<'a> {
    cfg: &'a CfgOptions,
    alive: bool,
    stack: Vec<bool>,
    aliases: std::collections::HashSet<String>,
    targets: Vec<String>,
    /// First pass collects aliases, second pass collects targets.
    collect_aliases: bool,
}

impl LiveIncludes<'_> {
    /// Enter a node carrying `attrs`: push the enclosing activity,
    /// then skip (`false`) when the context is dead or its own
    /// predicates cannot be proved (the validation pass refuses
    /// malformed live predicates separately; dead ones stay silent).
    fn enter(&mut self, attrs: Option<&[syn::Attribute]>) -> bool {
        self.stack.push(self.alive);
        if !self.alive {
            return false;
        }
        let Some(attrs) = attrs else {
            return true;
        };
        match cfg_live(attrs, self.cfg) {
            Ok(active) => {
                self.alive = active;
                true
            }
            Err(_) => false,
        }
    }

    fn exit(&mut self) {
        if let Some(alive) = self.stack.pop() {
            self.alive = alive;
        }
    }
}

impl<'ast> syn::visit::Visit<'ast> for LiveIncludes<'_> {
    validate_node!(
        visit_file,
        syn::File,
        |node: &'ast syn::File| Some(node.attrs.as_slice()),
        syn::visit::visit_file
    );
    validate_node!(
        visit_item,
        syn::Item,
        item_attrs,
        syn::visit::visit_item
    );
    validate_node!(
        visit_impl_item,
        syn::ImplItem,
        assoc_attrs,
        syn::visit::visit_impl_item
    );
    validate_node!(
        visit_trait_item,
        syn::TraitItem,
        trait_attrs,
        syn::visit::visit_trait_item
    );
    validate_node!(
        visit_foreign_item,
        syn::ForeignItem,
        foreign_attrs,
        syn::visit::visit_foreign_item
    );
    validate_node!(
        visit_field,
        syn::Field,
        |node: &'ast syn::Field| Some(node.attrs.as_slice()),
        syn::visit::visit_field
    );
    validate_node!(
        visit_variant,
        syn::Variant,
        |node: &'ast syn::Variant| Some(node.attrs.as_slice()),
        syn::visit::visit_variant
    );
    validate_node!(
        visit_stmt,
        syn::Stmt,
        stmt_attrs,
        syn::visit::visit_stmt
    );
    validate_node!(
        visit_arm,
        syn::Arm,
        |node: &'ast syn::Arm| Some(node.attrs.as_slice()),
        syn::visit::visit_arm
    );
    validate_node!(
        visit_expr,
        syn::Expr,
        expr_attrs,
        syn::visit::visit_expr
    );
    validate_node!(
        visit_type_param,
        syn::TypeParam,
        |node: &'ast syn::TypeParam| Some(node.attrs.as_slice()),
        syn::visit::visit_type_param
    );
    validate_node!(
        visit_const_param,
        syn::ConstParam,
        |node: &'ast syn::ConstParam| Some(node.attrs.as_slice()),
        syn::visit::visit_const_param
    );
    validate_node!(
        visit_pat_type,
        syn::PatType,
        |node: &'ast syn::PatType| Some(node.attrs.as_slice()),
        syn::visit::visit_pat_type
    );

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        // Aliases bind only from live imports (a dead `use` never
        // resolves, so its names cannot route an include).
        if self.collect_aliases && self.alive {
            collect_live_aliases(&node.tree, &mut self.aliases);
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if self.collect_aliases || !self.alive {
            return;
        }
        if !is_include_path(&node.path, &self.aliases) {
            return;
        }
        if let Ok(literal) = node.parse_body::<syn::LitStr>() {
            self.targets.push(literal.value());
        }
    }
}

/// True for paths that name the `include!` builtin: bare `include!`,
/// a file-local alias, or the qualified `std`/`core` spellings.
/// Same-crate `my::include!` is a different macro (never an
/// include), and a raw `r#crate` first segment never acts as the
/// keyword.
fn is_include_path(path: &syn::Path, aliases: &std::collections::HashSet<String>) -> bool {
    if path.segments.len() == 1 {
        let text = path.segments[0].ident.to_string();
        let name = crate::unescape_raw(&text);
        return name == "include" || aliases.contains(name);
    }
    if path.segments.len() == 2 {
        let head_text = path.segments[0].ident.to_string();
        let tail_text = path.segments[1].ident.to_string();
        let head = crate::unescape_raw(&head_text);
        let tail = crate::unescape_raw(&tail_text);
        return (head == "std" || head == "core") && tail == "include";
    }
    false
}

/// Alias names imported from an `include!` path (`use x::include as
/// inc` records `inc`), unescaped to match resolver names.
fn collect_live_aliases(tree: &syn::UseTree, out: &mut std::collections::HashSet<String>) {
    match tree {
        syn::UseTree::Name(_) | syn::UseTree::Glob(_) => {}
        syn::UseTree::Rename(rename) => {
            if crate::unescape_raw(&rename.ident.to_string()) == "include" {
                out.insert(crate::unescape_raw(&rename.rename.to_string()).to_owned());
            }
        }
        syn::UseTree::Path(path) => collect_live_aliases(&path.tree, out),
        syn::UseTree::Group(group) => {
            for tree in &group.items {
                collect_live_aliases(tree, out);
            }
        }
    }
}

/// Outer attributes of an expression (every variant carries them).
fn expr_attrs(expr: &syn::Expr) -> Option<&[syn::Attribute]> {
    let attrs = match expr {
        syn::Expr::Array(expr) => &expr.attrs,
        syn::Expr::Assign(expr) => &expr.attrs,
        syn::Expr::Async(expr) => &expr.attrs,
        syn::Expr::Await(expr) => &expr.attrs,
        syn::Expr::Binary(expr) => &expr.attrs,
        syn::Expr::Block(expr) => &expr.attrs,
        syn::Expr::Break(expr) => &expr.attrs,
        syn::Expr::Call(expr) => &expr.attrs,
        syn::Expr::Cast(expr) => &expr.attrs,
        syn::Expr::Closure(expr) => &expr.attrs,
        syn::Expr::Const(expr) => &expr.attrs,
        syn::Expr::Continue(expr) => &expr.attrs,
        syn::Expr::Field(expr) => &expr.attrs,
        syn::Expr::ForLoop(expr) => &expr.attrs,
        syn::Expr::Group(expr) => &expr.attrs,
        syn::Expr::If(expr) => &expr.attrs,
        syn::Expr::Index(expr) => &expr.attrs,
        syn::Expr::Infer(expr) => &expr.attrs,
        syn::Expr::Let(expr) => &expr.attrs,
        syn::Expr::Lit(expr) => &expr.attrs,
        syn::Expr::Loop(expr) => &expr.attrs,
        syn::Expr::Macro(expr) => &expr.attrs,
        syn::Expr::Match(expr) => &expr.attrs,
        syn::Expr::MethodCall(expr) => &expr.attrs,
        syn::Expr::Paren(expr) => &expr.attrs,
        syn::Expr::Path(expr) => &expr.attrs,
        syn::Expr::Range(expr) => &expr.attrs,
        syn::Expr::RawAddr(expr) => &expr.attrs,
        syn::Expr::Reference(expr) => &expr.attrs,
        syn::Expr::Repeat(expr) => &expr.attrs,
        syn::Expr::Return(expr) => &expr.attrs,
        syn::Expr::Struct(expr) => &expr.attrs,
        syn::Expr::Try(expr) => &expr.attrs,
        syn::Expr::TryBlock(expr) => &expr.attrs,
        syn::Expr::Tuple(expr) => &expr.attrs,
        syn::Expr::Unary(expr) => &expr.attrs,
        syn::Expr::Unsafe(expr) => &expr.attrs,
        syn::Expr::Verbatim(_) => return None,
        syn::Expr::While(expr) => &expr.attrs,
        syn::Expr::Yield(expr) => &expr.attrs,
        _ => return None,
    };
    Some(attrs)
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

    fn validate(source: &str) -> Result<(), usize> {
        let cfg = memory_cfg(false, &BTreeSet::new());
        let file: syn::File = syn::parse_str(source).unwrap();
        validate_file_cfg(&file, &cfg)
    }

    #[test]
    fn validate_file_cfg_threads_activity() {
        // Live malformed items refuse with their own line.
        assert_eq!(
            validate("#[cfg(foo(bar))]\npub fn f() -> u32 { 0 }\n"),
            Err(1)
        );
        assert_eq!(
            validate("pub fn f() -> u32 {\n#[cfg(foo(bar))]\nlet x = 1;\nx\n}\n"),
            Err(2)
        );
        assert_eq!(
            validate("pub struct S {\n#[cfg(foo(bar))]\npub x: u32,\n}\n"),
            Err(2)
        );
        // Dead subtrees never validate, however nested.
        assert_eq!(
            validate("#[cfg(any())]\nmod m {\n#[cfg(foo(bar))]\npub fn f() -> u32 { 0 }\n}\n"),
            Ok(())
        );
        assert_eq!(
            validate("#![cfg(any())]\n#[cfg(foo(bar))]\npub fn f() -> u32 { 0 }\n"),
            Ok(())
        );
        assert_eq!(
            validate("#[cfg(any())]\nfn f() {\n#[cfg(foo(bar))]\nlet x = 1;\n}\n"),
            Ok(())
        );
        // A dead file-inner attribute still refuses when malformed.
        assert_eq!(validate("#![cfg(foo(bar))]\n"), Err(1));
    }

    fn targets(source: &str) -> Vec<String> {
        let cfg = memory_cfg(false, &BTreeSet::new());
        let file: syn::File = syn::parse_str(source).unwrap();
        live_include_targets(&file, &cfg)
    }

    #[test]
    fn live_include_targets_cover_shapes() {
        assert_eq!(targets("include!(\"a.rs\");\n"), vec!["a.rs".to_owned()]);
        // Dead calls never expand.
        assert_eq!(
            targets("#[cfg(any())]\nfn f() {\ninclude!(\"a.rs\");\n}\n"),
            Vec::<String>::new()
        );
        // Aliases bind order-independently, but only from live imports.
        assert_eq!(
            targets("include_call!(\"a.rs\");\nuse x::include as include_call;\n"),
            vec!["a.rs".to_owned()]
        );
        assert_eq!(
            targets(
                "include_call!(\"a.rs\");\n#[cfg(any())]\nuse x::include as include_call;\n"
            ),
            Vec::<String>::new()
        );
        // Qualified std/core spellings count; same-crate paths do not.
        assert_eq!(
            targets("std::include!(\"a.rs\");\n"),
            vec!["a.rs".to_owned()]
        );
        assert!(targets("my::include!(\"a.rs\");\n").is_empty());
        // Computed paths are invisible here (RA evaluates them natively).
        assert!(targets("include!(concat!(\"a\", \".rs\"));\n").is_empty());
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
        // Raw spellings evaluate like their plain form (rustc).
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg(r#unix)] fn f() {}"), &cfg),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(&attrs_of("#[r#cfg(unix)] fn f() {}"), &cfg),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg(r#any(unix))] fn f() {}"), &cfg),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg(r#feature = \"feat\")] fn f() {}"),
                &cfg
            ),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg_attr(r#unix, cfg(unix))] fn f() {}"),
                &cfg
            ),
            Some(true)
        );
        // Across attributes rustc stops at the first false: a killing
        // cfg silences a later malformed one, never the reverse.
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg(any())] #[cfg(foo(bar))] fn f() {}"),
                &cfg
            ),
            Some(false)
        );
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg(foo(bar))] #[cfg(any())] fn f() {}"),
                &cfg
            ),
            None
        );
        // Within one predicate every arm must convert: no
        // short-circuit past an invalid predicate.
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg(all(any(), foo(bar)))] fn f() {}"), &cfg),
            None
        );
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg(any(unix, foo(bar)))] fn f() {}"),
                &cfg
            ),
            None
        );
        // A false cfg_attr condition drops its payloads unvalidated;
        // a malformed condition refuses.
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg_attr(any(), cfg(foo(bar)))] fn f() {}"),
                &cfg
            ),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg_attr(foo(bar), unix)] fn f() {}"), &cfg),
            None
        );
        // A condition with no payload, and an empty predicate, are
        // rustc errors, never live attributes.
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg_attr(unix)] fn f() {}"), &cfg),
            None
        );
        assert_eq!(item_cfg_active(&attrs_of("#[cfg()] fn f() {}"), &cfg), None);
        // An unknown payload on live code is a rustc "cannot find
        // attribute" error; under a false condition it stays silent.
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg_attr(unix, foo(bar))] fn f() {}"), &cfg),
            None
        );
        assert_eq!(
            item_cfg_active(&attrs_of("#[cfg_attr(any(), foo(bar))] fn f() {}"), &cfg),
            Some(true)
        );
        // Registered tool attributes never error by name alone.
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg_attr(unix, clippy::allow)] fn f() {}"),
                &cfg
            ),
            Some(true)
        );
        assert_eq!(
            item_cfg_active(
                &attrs_of("#[cfg_attr(unix, unknown_tool::lint)] fn f() {}"),
                &cfg
            ),
            None
        );
    }
}
