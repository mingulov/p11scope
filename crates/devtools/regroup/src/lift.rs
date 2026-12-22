//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `lift` (level 2): move the methods that use only one component's
//! fields, and call only such methods, into `impl <Component>` in the
//! same file. Inside a moved method `self.component.field` shortens to
//! `self.field`; callers are fixed through the E0599 loop. When the
//! borrow checker objects to a moved method, the method goes back and is
//! listed.
//!
//! `lift --inverse --reference DIR` moves the methods back into
//! `impl Engine` at their reference order, un-shortens `self.` to
//! `self.component.`, and strips method call-site segments.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::apply::{PassMode, Session};
use crate::configs::Configs;
use crate::edits::rewrite_self_prefix;
use crate::files::{item_first_line, node_lines, parse_rs, rust_files};
use crate::plan::{ComponentState, replay_state};
use crate::report::{Record, Report};
use crate::shape::load_shape_split;
use crate::spec::{ComponentSpec, Spec};
use crate::{RegroupError, read_text};

/// Run `lift`.
pub fn lift(
    spec_path: &Path,
    tree: &Path,
    names: &[String],
    configs: &Configs,
    cargo: &[String],
    inverse: bool,
    reference: Option<&Path>,
) -> Result<Report, RegroupError> {
    let spec = crate::spec::load(spec_path)?;
    if inverse {
        let Some(reference) = reference else {
            return Err(RegroupError::Usage(
                "lift --inverse needs --reference DIR".to_string(),
            ));
        };
        return lift_inverse(&spec, spec_path, tree, names, reference);
    }
    if reference.is_some() {
        return Err(RegroupError::Usage(
            "--reference is only for --inverse".to_string(),
        ));
    }
    lift_forward(&spec, spec_path, tree, names, configs, cargo)
}

fn lift_forward(
    spec: &Spec,
    spec_path: &Path,
    tree: &Path,
    names: &[String],
    configs: &Configs,
    cargo: &[String],
) -> Result<Report, RegroupError> {
    let selected = spec.select(spec_path, names)?;
    let comp_names: Vec<String> = selected.iter().map(|comp| comp.field.clone()).collect();
    let mut report = Report::new("lift", spec_path, &comp_names);

    // Level 1 must hold for every selected component.
    let struct_path = tree.join(&spec.target.file);
    let plain = spec.plain_names();
    let shape = match load_shape_split(
        &struct_path,
        &tree.join(spec.target.ctor_file()),
        &spec.target.name,
        &spec.target.constructor,
        &plain,
    )? {
        Ok(shape) => shape,
        Err(_) => {
            report.refuse();
            report.push(Record::plain("level1_missing", "struct shape unreadable"));
            return Ok(report);
        }
    };
    for &comp in &selected {
        if replay_state(comp, &shape) != ComponentState::Applied {
            report.refuse();
            report.push(Record::plain(
                "level1_missing",
                format!("component `{}`: level 1 is not applied", comp.field),
            ));
            return Ok(report);
        }
    }

    // Type identity before any move: every diagnostic the loop reads
    // must name the one proven target.
    let proof = match crate::cargo::prove_engine_unique(tree, spec) {
        Ok(proof) => proof,
        Err(record) => {
            report.refuse();
            report.push(record);
            return Ok(report);
        }
    };

    // Candidate analysis over the whole tree.
    let (methods, ufcs) = collect_engine_methods(tree, spec)?;
    let analysis = analyze(&selected, &methods, &ufcs);
    for refused in &analysis.refused {
        report.push(Record::site(
            "method_not_liftable",
            &refused.file,
            refused.line,
            1,
            format!("{}: {}", refused.name, refused.reason),
        ));
    }
    for candidate in &analysis.candidates {
        report.push(Record::site(
            "method_candidate",
            &candidate.file,
            candidate.line,
            1,
            format!("{}: into impl {}", candidate.name, candidate.struct_name),
        ));
    }
    if analysis.candidates.is_empty() {
        report.push(Record::plain("lift_empty", "no method qualifies"));
        return Ok(report);
    }

    // Batch move with revert iterations: restore and redo the kept set
    // until no lifted method is implicated, then run the E0599 loop.
    let mut session = Session::new(tree, cargo.to_vec());
    let mut kept: BTreeSet<(PathBuf, String)> = analysis
        .candidates
        .iter()
        .map(|candidate| (candidate.file.clone(), candidate.name.clone()))
        .collect();
    let by_key: BTreeMap<(PathBuf, String), &Candidate> = analysis
        .candidates
        .iter()
        .map(|candidate| ((candidate.file.clone(), candidate.name.clone()), candidate))
        .collect();
    // Method-name clashes in the target impl blocks refuse up front.
    for candidate in &analysis.candidates {
        if let Err(record) = check_method_clash(&session, candidate) {
            return session.refuse(report, record);
        }
    }
    let mut rounds = 0u32;
    loop {
        rounds += 1;
        if rounds > analysis.candidates.len() as u32 + 2 {
            return session.refuse(
                report,
                Record::plain("lift_fixpoint", "revert iterations did not converge"),
            );
        }
        // Restore and redo the kept set.
        session.rollback()?;
        let keep_list: Vec<&Candidate> = kept
            .iter()
            .filter_map(|key| by_key.get(key).copied())
            .collect();
        if let Err(record) = move_kept(&mut session, spec, &keep_list) {
            return session.refuse(report, record);
        }
        // E0599 loop per configuration, then borrow mapping. Site
        // records accumulate in a round scratch: a superseded round's
        // edits are restored, so its records must not linger.
        let mut lifted_map: BTreeMap<&str, &str> = BTreeMap::new();
        for candidate in &keep_list {
            lifted_map.insert(candidate.name.as_str(), candidate.comp.as_str());
        }
        let empty_fields: BTreeMap<&str, &str> = BTreeMap::new();
        let mut implicated: BTreeSet<(PathBuf, String)> = BTreeSet::new();
        let mut done = true;
        let mut round = Report::new("lift", spec_path, &comp_names);
        for config in &configs.config {
            // Fixpoint rewrites call sites; other errors are mapped.
            match session.fixpoint(
                spec,
                config,
                &empty_fields,
                &lifted_map,
                &proof,
                &mut round,
                PassMode::Lift,
            ) {
                Ok(passes) => {
                    round.push(Record::plain(
                        "config_clean",
                        format!("config `{}`: clean after {passes} passes", config.name),
                    ));
                }
                Err(record) => {
                    if record.kind != "other_errors" {
                        merge_round(&mut report, round);
                        return session.refuse(report, record);
                    }
                    // Map the round's remaining errors to lifted
                    // methods (no re-run: the fixpoint already
                    // consumed this configuration's diagnostics).
                    // Internal errors here still restore the tree.
                    let ranges = match lifted_ranges(&session, spec, &keep_list) {
                        Ok(ranges) => ranges,
                        Err(error) => {
                            merge_round(&mut report, round);
                            return session.refuse(
                                report,
                                Record::plain(
                                    "lift_internal",
                                    format!("cannot map errors to methods: {error}"),
                                ),
                            );
                        }
                    };
                    for other in round
                        .records
                        .iter()
                        .filter(|record| record.kind == "other_error")
                    {
                        let (Some(file), Some(line)) = (other.file.as_ref(), other.line) else {
                            continue;
                        };
                        let Some(rel) = crate::cargo::resolve_span_file(tree, file) else {
                            continue;
                        };
                        for candidate in &keep_list {
                            if let Some((start, end)) =
                                ranges.get(&(candidate.file.clone(), candidate.name.clone()))
                                && candidate.file == rel
                                && line >= *start
                                && line <= *end
                            {
                                implicated.insert((candidate.file.clone(), candidate.name.clone()));
                            }
                        }
                    }
                    if implicated.is_empty() {
                        merge_round(&mut report, round);
                        return session.refuse(report, record);
                    }
                    done = false;
                    break;
                }
            }
        }
        if done {
            // Merge the final round's records; superseded rounds stay
            // out.
            merge_round(&mut report, round);
            break;
        }
        // Revert the implicated methods (borrow errors and analysis
        // misses alike: any error inside a lifted method sends it back).
        for key in &implicated {
            kept.remove(key);
            if let Some(candidate) = by_key.get(key) {
                report.push(Record::site(
                    "method_reverted",
                    &candidate.file,
                    candidate.line,
                    1,
                    format!("{}: an error inside the lifted method", candidate.name),
                ));
            }
        }
        if kept.is_empty() {
            session.rollback()?;
            report.push(Record::plain("lift_empty", "every candidate reverted"));
            session.commit();
            return Ok(report);
        }
    }
    // Guard strings naming lifted methods: covered rows update, the
    // rest refuse (strings do not affect compilation, so this runs
    // after the loop; a refusal still restores everything).
    let final_methods: BTreeMap<&str, &str> = kept
        .iter()
        .filter_map(|key| by_key.get(key))
        .map(|candidate| (candidate.name.as_str(), candidate.comp.as_str()))
        .collect();
    if let Err(record) = lift_guards(&mut session, spec, &final_methods, &mut report) {
        return session.refuse(report, record);
    }
    session.commit();
    for key in &kept {
        if let Some(candidate) = by_key.get(key) {
            report.push(Record::site(
                "method_lifted",
                &candidate.file,
                candidate.line,
                1,
                format!("{}: into impl {}", candidate.name, candidate.struct_name),
            ));
        }
    }
    report.count("methods_lifted", kept.len() as u64);
    report.count("methods_reverted", (by_key.len() - kept.len()) as u64);
    Ok(report)
}

/// One inherent `impl Engine` method, located.
#[derive(Debug, Clone)]
pub struct EngineMethod {
    /// Tree-relative file.
    pub file: PathBuf,
    /// Method name.
    pub name: String,
    /// First line including attached attrs/docs.
    pub first_line: usize,
    /// Last line.
    pub last_line: usize,
    /// The method lines, exactly as written.
    pub text: Vec<String>,
    /// Receiver shape: `ref_self` (&self), `mut_self` (&mut self), other.
    pub receiver: Receiver,
    /// True for inherited (private) visibility: only private methods
    /// lift, because only engine-subtree callers can traverse the
    /// private component field to the moved method.
    pub private: bool,
    /// `self.<comp>` first segments used (post-level-1 paths).
    pub comp_uses: BTreeSet<String>,
    /// `self.<method>` calls.
    pub self_calls: BTreeSet<String>,
    /// `self` used in an unclassifiable way.
    pub self_other: bool,
    /// A macro in the body mentions `self`.
    pub macro_self: bool,
    /// A macro in the body names a `super`/`crate` path (macro
    /// expansion is opaque; module-relative paths inside one are
    /// not modelled).
    pub macro_path: bool,
    /// Mentions of `Self` (the type would change meaning).
    pub mentions_self_ty: bool,
}

/// Receiver shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Receiver {
    /// `&self`.
    Ref,
    /// `&mut self`.
    Mut,
    /// Anything else (by value, boxed, none): never lifted.
    Other,
}

/// Collect every inherent `impl Engine` method in the tree, plus
/// every member named through an `Engine::` UFCS path. Trait impls
/// are excluded (moving them would change trait resolution), as are
/// files defining their own `Engine` (fixtures with a local struct;
/// only the target file's struct counts).
/// True when the file defines its own type named `name` (any of
/// the identity-scan kinds): `impl Name` blocks there belong to a
/// foreign type, never to the target.
pub(crate) fn defines_local_type(file: &syn::File, name: &str) -> bool {
    file.items
        .iter()
        .any(|item| crate::files::type_item_kind(item).is_some_and(|(ident, _)| ident == name))
}

pub(crate) fn collect_engine_methods(
    tree: &Path,
    spec: &Spec,
) -> Result<(Vec<EngineMethod>, BTreeSet<String>), RegroupError> {
    let mut out = Vec::new();
    let mut ufcs = BTreeSet::new();
    for rel in rust_files(tree)? {
        let full = tree.join(&rel);
        let text = read_text(&full)?;
        let file = parse_rs(&full)?;
        let mut ufcs_probe = UfcsProbe {
            names: BTreeSet::new(),
            struct_name: spec.target.name.clone(),
        };
        syn::visit::visit_file(&mut ufcs_probe, &file);
        ufcs.extend(ufcs_probe.names);
        if rel != spec.target.file && defines_local_type(&file, &spec.target.name) {
            continue;
        }
        let lines: Vec<&str> = text.lines().collect();
        for item in &file.items {
            let syn::Item::Impl(block) = item else {
                continue;
            };
            if block.trait_.is_some() {
                continue;
            }
            let syn::Type::Path(ty) = block.self_ty.as_ref() else {
                continue;
            };
            if ty.qself.is_some() || !ty.path.is_ident(&spec.target.name) {
                continue;
            }
            for inner in &block.items {
                let syn::ImplItem::Fn(method) = inner else {
                    continue;
                };
                let (start, end) = node_lines(method);
                let first = item_first_line(&lines, &method.attrs, start.min(end));
                let probe = SelfProbe::probe(method);
                out.push(EngineMethod {
                    file: rel.clone(),
                    name: method.sig.ident.to_string(),
                    private: matches!(method.vis, syn::Visibility::Inherited),
                    first_line: first,
                    last_line: end,
                    text: lines[first - 1..end.min(lines.len())]
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                    receiver: probe.receiver,
                    comp_uses: probe.comp_uses,
                    self_calls: probe.self_calls,
                    self_other: probe.self_other,
                    macro_self: probe.macro_self,
                    macro_path: probe.macro_path,
                    mentions_self_ty: probe.mentions_self_ty,
                });
            }
        }
    }
    out.sort_by(|a, b| (&a.file, a.first_line).cmp(&(&b.file, b.first_line)));
    Ok((out, ufcs))
}

/// Member names appearing after an `Engine` path segment (`Engine::m`,
/// `<Engine>::m`, qualified forms): UFCS call sites are not rewritten,
/// so methods named here never lift.
struct UfcsProbe {
    names: BTreeSet<String>,
    struct_name: String,
}

impl<'ast> syn::visit::Visit<'ast> for UfcsProbe {
    fn visit_path(&mut self, node: &'ast syn::Path) {
        let segments: Vec<String> = node
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        for window in segments.windows(2) {
            if window[0] == self.struct_name {
                self.names.insert(window[1].clone());
            }
        }
        syn::visit::visit_path(self, node);
    }
}

/// Probe of `self` uses inside one method body.
struct SelfProbe {
    receiver: Receiver,
    comp_uses: BTreeSet<String>,
    self_calls: BTreeSet<String>,
    self_other: bool,
    macro_self: bool,
    macro_path: bool,
    mentions_self_ty: bool,
}

impl SelfProbe {
    fn probe(method: &syn::ImplItemFn) -> Self {
        let receiver = match method.sig.receiver() {
            Some(receiver) if receiver.colon_token.is_none() && receiver.reference.is_some() => {
                if receiver.mutability.is_some() {
                    Receiver::Mut
                } else {
                    Receiver::Ref
                }
            }
            _ => Receiver::Other,
        };
        let mut probe = Self {
            receiver,
            comp_uses: BTreeSet::new(),
            self_calls: BTreeSet::new(),
            self_other: false,
            macro_self: false,
            macro_path: false,
            mentions_self_ty: false,
        };
        syn::visit::visit_block(&mut probe, &method.block);
        // The signature itself: `Self` in generics, arguments or
        // return types changes meaning on move. The receiver is
        // skipped: syn visits a synthesized `Self` type for it, and
        // `&self` becoming `&Component` is the move itself.
        syn::visit::visit_generics(&mut probe, &method.sig.generics);
        for input in &method.sig.inputs {
            if matches!(input, syn::FnArg::Receiver(_)) {
                continue;
            }
            syn::visit::visit_fn_arg(&mut probe, input);
        }
        syn::visit::visit_return_type(&mut probe, &method.sig.output);
        probe
    }
}

/// Complete traversal via `syn::visit::Visit`: no expression variant
/// can be missed (ranges, unsafe and async blocks, break values and
/// the rest are all visited). Macros stay opaque and their token
/// trees are walked for `self`/`Self`/`super`/`crate` instead.
impl<'ast> syn::visit::Visit<'ast> for SelfProbe {
    fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
        if is_self(&node.base) {
            // Direct `self.<member>`: the member is the segment.
            // Never recurse into bare `self` (visit_expr_path would
            // flag it as unmodelled).
            if let syn::Member::Named(ident) = &node.member {
                self.comp_uses.insert(ident.to_string());
            } else {
                self.self_other = true;
            }
            return;
        }
        // Always recurse: the base can hide further self uses a
        // first-segment shortcut would miss (method arguments, nested
        // chains), and missing one is unsound.
        syn::visit::visit_expr_field(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if is_self(&node.receiver) {
            self.self_calls.insert(node.method.to_string());
            for arg in &node.args {
                syn::visit::visit_expr(self, arg);
            }
            if let Some(turbofish) = &node.turbofish {
                syn::visit::visit_angle_bracketed_generic_arguments(self, turbofish);
            }
            return;
        }
        // Any other receiver (including `self.field` and
        // `self.component.field` chains like `self.x.len()`): visit
        // normally. The receiver's field uses record themselves, and
        // the callee is a method on some other type, never an Engine
        // method, so it constrains nothing. A call through the
        // component to an already-lifted method resolves before and
        // after any move.
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if node.qself.is_none() && node.path.is_ident("self") {
            self.self_other = true;
            return;
        }
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        if node
            .segments
            .first()
            .is_some_and(|segment| segment.ident == "Self")
        {
            self.mentions_self_ty = true;
            return;
        }
        syn::visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // Macro expansion is opaque: any `self`/`Self`/`super`/`crate`
        // in the token trees fails the method, since expansion may
        // bind or retype them. (The call path itself is module-stable
        // under a same-file move and is not scanned.) Idents match
        // exactly, so `itself` never counts; string contents are
        // word-scanned as before, since a macro may read them.
        flag_macro_tokens(&node.tokens, self);
    }
}

/// Flag one word of a macro token tree.
fn flag_macro_word(word: &str, probe: &mut SelfProbe) {
    match word {
        "self" => probe.macro_self = true,
        "Self" => probe.mentions_self_ty = true,
        "super" | "crate" => probe.macro_path = true,
        _ => {}
    }
}

/// Flag one ident of a macro token tree. No raw-ident handling:
/// `self`/`Self`/`super`/`crate` are strict keywords, so the lexer
/// never produces `r#` forms of them.
fn flag_macro_ident(ident: &proc_macro2::Ident, probe: &mut SelfProbe) {
    flag_macro_word(&ident.to_string(), probe);
}

/// Recurse macro token trees, flagging idents and scanning literal
/// contents word-wise (a macro may interpret strings).
fn flag_macro_tokens(tokens: &proc_macro2::TokenStream, probe: &mut SelfProbe) {
    for tree in tokens.clone() {
        match tree {
            proc_macro2::TokenTree::Group(group) => flag_macro_tokens(&group.stream(), probe),
            proc_macro2::TokenTree::Ident(ident) => flag_macro_ident(&ident, probe),
            proc_macro2::TokenTree::Literal(literal) => {
                for word in literal
                    .to_string()
                    .split(|char: char| !char.is_alphanumeric() && char != '_')
                {
                    flag_macro_word(word, probe);
                }
            }
            proc_macro2::TokenTree::Punct(_) => {}
        }
    }
}

/// True when `expr` is exactly `self`.
fn is_self(expr: &syn::Expr) -> bool {
    matches!(expr, syn::Expr::Path(path) if path.path.is_ident("self"))
}

/// The first segment after `self` when `expr` is `self.rest...`
/// (`self.comp`, `self.comp.field`, ...).
/// One lift candidate.
#[derive(Debug, Clone)]
pub struct Candidate {
    /// Tree-relative file.
    pub file: PathBuf,
    /// Method name.
    pub name: String,
    /// 1-based line.
    pub line: usize,
    /// Owning component field name.
    pub comp: String,
    /// Component struct name.
    pub struct_name: String,
}

/// One refused method with its reason.
#[derive(Debug, Clone)]
pub struct Refused {
    /// Tree-relative file.
    pub file: PathBuf,
    /// Method name.
    pub name: String,
    /// 1-based line.
    pub line: usize,
    /// Why it does not qualify.
    pub reason: String,
}

/// Candidate analysis outcome.
#[derive(Debug, Default)]
pub struct Analysis {
    /// Methods that qualify, with their component.
    pub candidates: Vec<Candidate>,
    /// Methods that do not, with reasons.
    pub refused: Vec<Refused>,
}

/// Why a method's shape alone disqualifies it, independent of
/// components. Shared by forward lift and the verifier: both must
/// agree on every shape, so the check lives here once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShapeRefusal {
    /// Receiver is not `&self` or `&mut self`.
    Receiver,
    /// Visible outside its module.
    Visibility,
    /// Named through an `Engine::` path somewhere.
    Ufcs,
    /// Mentions `Self` (retyping on move).
    SelfTy,
    /// A macro mentions `self` (unmodelled).
    MacroSelf,
    /// A macro names a `super`/`crate` path (unmodelled expansion).
    MacroPath,
    /// Bare or otherwise unmodelled `self` use.
    BareOther,
}

impl ShapeRefusal {
    /// Stable reason text, shared by both callers.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            ShapeRefusal::Receiver => "receiver is not &self or &mut self",
            ShapeRefusal::Visibility => {
                "visible outside its module (external callers cannot traverse the private field)"
            }
            ShapeRefusal::Ufcs => {
                "called through an `Engine::` path somewhere (UFCS sites are not rewritten)"
            }
            ShapeRefusal::SelfTy => "mentions Self",
            ShapeRefusal::MacroSelf => "a macro mentions self",
            ShapeRefusal::MacroPath => "a macro names a super or crate path",
            ShapeRefusal::BareOther => "unmodelled self use",
        }
    }
}

/// The shape gate every liftable method passes, forward and verify
/// alike. Order matches the historical refusal precedence.
pub(crate) fn check_method_shapes(
    method: &EngineMethod,
    ufcs: &BTreeSet<String>,
) -> Result<(), ShapeRefusal> {
    if method.receiver == Receiver::Other {
        return Err(ShapeRefusal::Receiver);
    }
    if !method.private {
        return Err(ShapeRefusal::Visibility);
    }
    if ufcs.contains(&method.name) {
        return Err(ShapeRefusal::Ufcs);
    }
    if method.mentions_self_ty {
        return Err(ShapeRefusal::SelfTy);
    }
    if method.macro_self {
        return Err(ShapeRefusal::MacroSelf);
    }
    if method.macro_path {
        return Err(ShapeRefusal::MacroPath);
    }
    if method.self_other {
        return Err(ShapeRefusal::BareOther);
    }
    Ok(())
}

/// Why a method's component uses disqualify it. Shared like
/// [`ShapeRefusal`]: the probe records first segments after `self`,
/// which are component names on post-apply trees and direct field
/// names on pre-apply trees; both map onto owning components here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CompUseError {
    /// No `self` use at all.
    None,
    /// More than one owning component (or a mix with unknown uses).
    Several,
    /// The single use names no selected component.
    NonComponent(String),
}

impl CompUseError {
    /// Stable reason text, shared by both callers.
    pub(crate) fn reason(&self) -> String {
        match self {
            CompUseError::None => "uses no component field".to_string(),
            CompUseError::Several => "uses several components".to_string(),
            CompUseError::NonComponent(use_) => format!("uses non-component `{use_}`"),
        }
    }
}

/// Resolve first-segment uses onto exactly one selected component
/// field: a use is a component name itself or one of its fields.
/// Anything else fails closed with the historical reasons.
pub(crate) fn resolve_comp_uses(
    uses: &BTreeSet<String>,
    selected: &[&ComponentSpec],
) -> Result<String, CompUseError> {
    if uses.is_empty() {
        return Err(CompUseError::None);
    }
    let owner_of = |use_: &str| {
        selected.iter().find_map(|comp| {
            if comp.field == use_ || comp.fields.iter().any(|field| field == use_) {
                Some(comp.field.clone())
            } else {
                None
            }
        })
    };
    let mut mapped = BTreeSet::new();
    let mut unknowns = BTreeSet::new();
    for use_ in uses {
        match owner_of(use_) {
            Some(comp) => {
                mapped.insert(comp);
            }
            None => {
                unknowns.insert(use_.clone());
            }
        }
    }
    if uses.len() > 1 && (mapped.len() > 1 || !unknowns.is_empty()) {
        return Err(CompUseError::Several);
    }
    if let Some(use_) = unknowns.into_iter().next() {
        return Err(CompUseError::NonComponent(use_));
    }
    mapped.into_iter().next().ok_or(CompUseError::None)
}

/// First self-call outside `allowed`, if any. Shared membership
/// test: forward passes the union of qualified names per fixpoint
/// round, verify passes the same-component moved names.
pub(crate) fn calls_outside<'a>(
    calls: &'a BTreeSet<String>,
    allowed: &BTreeSet<&str>,
) -> Option<&'a str> {
    calls
        .iter()
        .find(|call| !allowed.contains(call.as_str()))
        .map(String::as_str)
}

/// Greatest fixpoint: a private method qualifies for a component
/// when it uses only that component's first segments (at least one),
/// calls only qualified methods, has no unmodelled `self` use, and is
/// never named through a UFCS path (`Engine::method` sites are not
/// rewritten).
fn analyze(
    selected: &[&ComponentSpec],
    methods: &[EngineMethod],
    ufcs: &BTreeSet<String>,
) -> Analysis {
    let mut outcome = Analysis::default();
    let comp_of: BTreeMap<&str, &ComponentSpec> = selected
        .iter()
        .map(|comp| (comp.field.as_str(), *comp))
        .collect();
    // Pre-filter by receiver and self shape (shared gates; the
    // verifier applies the same checks to moved methods).
    let mut pure: BTreeMap<(PathBuf, String), (&EngineMethod, &str)> = BTreeMap::new();
    for method in methods {
        if let Err(shape) = check_method_shapes(method, ufcs) {
            outcome.refused.push(Refused {
                file: method.file.clone(),
                name: method.name.clone(),
                line: method.first_line,
                reason: shape.reason().to_string(),
            });
            continue;
        }
        match resolve_comp_uses(&method.comp_uses, selected) {
            Ok(comp) => {
                let spec = comp_of[comp.as_str()];
                pure.insert(
                    (method.file.clone(), method.name.clone()),
                    (method, spec.field.as_str()),
                );
            }
            Err(error) => outcome.refused.push(Refused {
                file: method.file.clone(),
                name: method.name.clone(),
                line: method.first_line,
                reason: error.reason(),
            }),
        }
    }
    // Fixpoint over self-calls: a call to a non-pure method disqualifies.
    // Calls resolve by name across the tree (methods are unique per
    // impl; overloads do not exist in Rust).
    let mut qualified: BTreeMap<(PathBuf, String), (&EngineMethod, &str)> = pure;
    loop {
        let names: BTreeSet<&str> = qualified
            .values()
            .map(|(method, _)| method.name.as_str())
            .collect();
        let mut drop_keys = Vec::new();
        for (key, (method, _)) in &qualified {
            // A call to a method that exists on Engine but is not
            // qualified disqualifies; a call to an unknown name
            // (trait or helper) disqualifies too.
            if calls_outside(&method.self_calls, &names).is_some() {
                drop_keys.push(key.clone());
            }
        }
        if drop_keys.is_empty() {
            break;
        }
        for key in drop_keys {
            if let Some((method, _)) = qualified.remove(&key) {
                outcome.refused.push(Refused {
                    file: method.file.clone(),
                    name: method.name.clone(),
                    line: method.first_line,
                    reason: "calls a method outside the component set".to_string(),
                });
            }
        }
    }
    for ((file, name), (method, comp)) in &qualified {
        let spec = comp_of[comp];
        outcome.candidates.push(Candidate {
            file: file.clone(),
            name: name.clone(),
            line: method.first_line,
            comp: comp.to_string(),
            struct_name: spec.struct_name.clone(),
        });
    }
    outcome
        .candidates
        .sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
    outcome
        .refused
        .sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
    outcome
}

/// Refuse when the target `impl Struct` already holds a method of this
/// name (moving would shadow or duplicate it).
fn check_method_clash(session: &Session, candidate: &Candidate) -> Result<(), Record> {
    let text = session
        .text(&candidate.file)
        .map_err(|error| Record::plain("io_error", format!("cannot reread file: {error}")))?;
    let _ = text;
    let file = parse_rs(&session.tree.join(&candidate.file))
        .map_err(|error| Record::plain("parse_refusal", format!("file unparsable: {error}")))?;
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(&candidate.struct_name)
        {
            for inner in &block.items {
                if let syn::ImplItem::Fn(method) = inner
                    && method.sig.ident == candidate.name
                {
                    return Err(Record::site(
                        "method_clash",
                        &candidate.file,
                        candidate.line,
                        1,
                        format!(
                            "impl {} already holds `{}`",
                            candidate.struct_name, candidate.name
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Move the kept methods: out of `impl Engine`, into `impl Struct` in
/// the same file (created after the component struct when missing),
/// with `self.component.` shortened. Removal drops one adjacent blank
/// separator; insertion merges blanks (never doubles).
fn move_kept(session: &mut Session, spec: &Spec, kept: &[&Candidate]) -> Result<(), Record> {
    let mut by_file: BTreeMap<PathBuf, Vec<&Candidate>> = BTreeMap::new();
    for candidate in kept {
        by_file
            .entry(candidate.file.clone())
            .or_default()
            .push(*candidate);
    }
    for (rel, mut candidates) in by_file {
        candidates.sort_by_key(|candidate| candidate.line);
        let text = session
            .text(&rel)
            .map_err(|error| Record::plain("io_error", format!("cannot reread file: {error}")))?;
        let file = parse_rs(&session.tree.join(&rel))
            .map_err(|error| Record::plain("parse_refusal", format!("file unparsable: {error}")))?;
        // Locate each method's current lines by name within impl Engine.
        // Terminator-inclusive lines: carried bytes stay exact.
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let mut moves: Vec<(usize, usize, Vec<String>, &Candidate)> = Vec::new();
        for candidate in &candidates {
            let found = find_engine_method(&file, &lines, &spec.target.name, &candidate.name)
                .ok_or_else(|| {
                    Record::site(
                        "method_vanished",
                        &rel,
                        candidate.line,
                        1,
                        format!("`{}` left impl Engine under lift", candidate.name),
                    )
                })?;
            moves.push((found.0, found.1, found.2, candidate));
        }
        // Rewrite bodies.
        let mut rewritten: Vec<(usize, usize, Vec<String>, &Candidate)> = Vec::new();
        for (first, last, method_lines, candidate) in moves {
            let joined = method_lines.concat();
            let (shortened, count) =
                rewrite_self_prefix(&joined, &candidate.comp).map_err(|stranded| {
                    Record::site(
                        "method_stranded",
                        &rel,
                        first + stranded.line - 1,
                        1,
                        format!(
                            "`{}`: `self.{}` split across lines cannot shorten here",
                            candidate.name, candidate.comp
                        ),
                    )
                })?;
            if count == 0 {
                return Err(Record::site(
                    "lift_without_self_sites",
                    &rel,
                    first,
                    1,
                    format!(
                        "`{}` uses no `self.{}` path",
                        candidate.name, candidate.comp
                    ),
                ));
            }
            rewritten.push((
                first,
                last,
                shortened
                    .split_inclusive('\n')
                    .map(str::to_string)
                    .collect(),
                candidate,
            ));
        }
        // Remove from impl Engine (descending) with the shared rule.
        let mut owned: Vec<String> = lines.iter().map(ToString::to_string).collect();
        let mut ordered = rewritten.clone();
        ordered.sort_by_key(|(first, _, _, _)| std::cmp::Reverse(*first));
        for (first, last, _, _) in &ordered {
            lift_remove_method(&mut owned, *first, *last);
        }
        // Insert into impl Struct per component (ascending base order).
        let mut by_struct: BTreeMap<&str, Vec<(Vec<String>, &Candidate)>> = BTreeMap::new();
        for (_, _, method_lines, candidate) in &rewritten {
            by_struct
                .entry(candidate.struct_name.as_str())
                .or_default()
                .push((method_lines.clone(), candidate));
        }
        for (struct_name, group) in &by_struct {
            // Find or create the impl block in the CURRENT text.
            let current = owned.concat();
            let parsed: syn::File = syn::parse_str(&current).map_err(|error| {
                Record::plain(
                    "parse_refusal",
                    format!("file unparsable mid-lift: {error}"),
                )
            })?;
            let mut anchors = Vec::new();
            for item in &parsed.items {
                if let syn::Item::Impl(block) = item
                    && block.trait_.is_none()
                    && let syn::Type::Path(ty) = block.self_ty.as_ref()
                    && ty.qself.is_none()
                    && ty.path.is_ident(struct_name)
                {
                    anchors.push(node_lines(block).1);
                }
            }
            if anchors.len() > 1 {
                return Err(Record::site(
                    "impl_count",
                    &rel,
                    1,
                    1,
                    format!("two inherent impl {struct_name} blocks: not modelled"),
                ));
            }
            let anchor = anchors.into_iter().next();
            let groups: Vec<Vec<String>> = group
                .iter()
                .map(|(method_lines, _)| method_lines.clone())
                .collect();
            match anchor {
                Some(close_line) => {
                    lift_insert_before_close(&mut owned, close_line, &groups);
                }
                None => {
                    // Create `impl Struct { ... }` after the struct item.
                    let mut struct_end = None;
                    for item in &parsed.items {
                        if let syn::Item::Struct(item) = item
                            && item.ident == *struct_name
                        {
                            struct_end = Some(node_lines(item).1);
                        }
                    }
                    let Some(end) = struct_end else {
                        return Err(Record::site(
                            "lift_anchor",
                            &rel,
                            1,
                            1,
                            format!("struct `{struct_name}` not found in its file"),
                        ));
                    };
                    if end == owned.len() && !current.ends_with('\n') {
                        // Creating after an unterminated last line
                        // would silently terminate it: refuse instead.
                        return Err(Record::site(
                            "lift_anchor",
                            &rel,
                            end,
                            1,
                            format!(
                                "struct `{struct_name}` is last without a newline; format it first"
                            ),
                        ));
                    }
                    lift_create_impl(&mut owned, end, struct_name, &groups);
                }
            }
        }
        let new_text = owned.concat();
        session
            .write(&rel, &new_text)
            .map_err(|error| Record::plain("io_error", format!("cannot write file: {error}")))?;
    }
    Ok(())
}

/// String literals naming lifted methods (`.method` inside a
/// literal) need guard rows: `update` rows rewrite, anything else
/// refuses.
fn lift_guards(
    session: &mut Session,
    spec: &Spec,
    methods: &BTreeMap<&str, &str>,
    report: &mut Report,
) -> Result<(), Record> {
    use crate::edits::{
        GuardSegment, InsertTable, apply_guard_segments, guard_row_expectations, string_hits,
    };
    use crate::spec::GuardAction;
    if methods.is_empty() {
        return Ok(());
    }
    let names: BTreeSet<&str> = methods.keys().copied().collect();
    let mut rows: BTreeMap<(PathBuf, usize), GuardAction> = BTreeMap::new();
    for row in &spec.guard {
        rows.insert((row.file.clone(), row.line), row.action);
    }
    // Component-grouped table for the rewrite.
    let mut by_comp: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (method, comp) in methods {
        by_comp.entry(*comp).or_default().push(*method);
    }
    let owned: Vec<(&str, &[&str])> = by_comp
        .iter()
        .map(|(comp, list)| (*comp, list.as_slice()))
        .collect();
    let table = InsertTable::new(&owned);
    for rel in rust_files(session.tree)
        .map_err(|error| Record::plain("io_error", format!("cannot walk tree: {error}")))?
    {
        if spec
            .guard_exclude
            .iter()
            .any(|pattern| crate::files::matches_glob(pattern, &rel))
        {
            continue;
        }
        let text = session
            .text(&rel)
            .map_err(|error| Record::plain("io_error", format!("cannot reread file: {error}")))?;
        // Lexer-grounded scan: every string token is visible,
        // including multi-line literals; comments never hit.
        let lexed = crate::lex::lex(&text);
        let mut segments: Vec<GuardSegment> = Vec::new();
        let mut updated_rows: BTreeSet<usize> = BTreeSet::new();
        for hit in string_hits(&text, &lexed, &names) {
            // Only literals naming a lifted method count (string_hits
            // already filtered by name set).
            match rows.get(&(rel.clone(), hit.start_line)) {
                Some(GuardAction::Update) => {
                    if !updated_rows.insert(hit.start_line) {
                        continue;
                    }
                    let Some(expected) =
                        guard_row_expectations(&text, &lexed, hit.start_line, &table)
                    else {
                        return Err(Record::site(
                            "guard_row_stale",
                            &rel,
                            hit.start_line,
                            1,
                            "guard row names no string literal here".to_string(),
                        ));
                    };
                    if expected.count == 0 {
                        if expected.replayed {
                            report.push(Record::site(
                                "guard_replay_skipped",
                                &rel,
                                hit.start_line,
                                1,
                                "guard line already updated".to_string(),
                            ));
                            continue;
                        }
                        return Err(Record::site(
                            "guard_row_stale",
                            &rel,
                            hit.start_line,
                            1,
                            "guard line names no lifted method to update".to_string(),
                        ));
                    }
                    segments.extend(expected.segments);
                }
                Some(GuardAction::Keep) => {}
                None => {
                    return Err(Record::site(
                        "guard_uncovered",
                        &rel,
                        hit.start_line,
                        1,
                        "string literal names a lifted method with no [[guard]] row".to_string(),
                    ));
                }
            }
        }
        if !segments.is_empty() {
            let Some(new_bytes) = apply_guard_segments(text.as_bytes(), &segments) else {
                return Err(Record::site(
                    "guard_row_stale",
                    &rel,
                    1,
                    1,
                    "guard rewrite misaligned; refusing".to_string(),
                ));
            };
            let new_text = String::from_utf8(new_bytes).map_err(|_| {
                Record::site(
                    "guard_row_stale",
                    &rel,
                    1,
                    1,
                    "guard rewrite broke UTF-8".to_string(),
                )
            })?;
            session.write(&rel, &new_text).map_err(|error| {
                Record::plain("io_error", format!("cannot write file: {error}"))
            })?;
        }
    }
    Ok(())
}

/// Locate a method by name within inherent `impl Struct` blocks.
/// Returns (first line with attrs, last line, lines).
fn find_engine_method(
    file: &syn::File,
    lines: &[&str],
    struct_name: &str,
    name: &str,
) -> Option<(usize, usize, Vec<String>)> {
    let mut found = None;
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(struct_name)
        {
            for inner in &block.items {
                if let syn::ImplItem::Fn(method) = inner
                    && method.sig.ident == name
                {
                    let (start, end) = node_lines(method);
                    let first = item_first_line(lines, &method.attrs, start.min(end));
                    found = Some((
                        first,
                        end,
                        lines[first - 1..end.min(lines.len())]
                            .iter()
                            .map(ToString::to_string)
                            .collect(),
                    ));
                }
            }
        }
    }
    found
}

/// Lifted-method line ranges by (file, name).
type LiftedRanges = BTreeMap<(PathBuf, String), (usize, usize)>;

/// Current line ranges of the lifted methods (impl Struct, by file+name).
fn lifted_ranges(
    session: &Session,
    spec: &Spec,
    kept: &[&Candidate],
) -> Result<LiftedRanges, RegroupError> {
    let _ = spec;
    let mut out = BTreeMap::new();
    let mut by_file: BTreeMap<PathBuf, Vec<&Candidate>> = BTreeMap::new();
    for candidate in kept {
        by_file
            .entry(candidate.file.clone())
            .or_default()
            .push(candidate);
    }
    for (rel, candidates) in by_file {
        let text = session.text(&rel)?;
        let file = parse_rs(&session.tree.join(&rel))?;
        let lines: Vec<&str> = text.lines().collect();
        for candidate in candidates {
            for item in &file.items {
                if let syn::Item::Impl(block) = item
                    && block.trait_.is_none()
                    && let syn::Type::Path(ty) = block.self_ty.as_ref()
                    && ty.qself.is_none()
                    && ty.path.is_ident(&candidate.struct_name)
                {
                    for inner in &block.items {
                        if let syn::ImplItem::Fn(method) = inner
                            && method.sig.ident == candidate.name
                        {
                            let (start, end) = node_lines(method);
                            let first = item_first_line(&lines, &method.attrs, start.min(end));
                            out.insert(
                                (candidate.file.clone(), candidate.name.clone()),
                                (first, end),
                            );
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Merge a round scratch report into the main report.
fn merge_round(report: &mut Report, round: Report) {
    for (key, count) in round.summary {
        report.count(&key, count);
    }
    for record in round.records {
        report.push(record);
    }
}

/// Remove a method's lines (1-based inclusive) plus one separator
/// blank: the preceding blank, unless the method is first in its block
/// (the line above the blank opens the block) or no blank precedes, in
/// which case the following blank. When the block would empty to a bare
/// opener, the preceding blank goes instead. Blankness and the opener
/// / closer shapes come from the lexer (an empty line inside a
/// multi-line string is not a separator). Shared with `verify`, which
/// simulates removals with this exact function.
pub(crate) fn lift_remove_method(lines: &mut Vec<String>, first: usize, last: usize) {
    let mut ids: Vec<usize> = (1..=lines.len()).collect();
    lift_remove_method_tracked(lines, &mut ids, first, last);
}

/// [`lift_remove_method`] with parallel line identities: `ids` drains
/// identically to `lines`, and the dropped identities return, so
/// `verify` can mask exactly the removed base lines.
pub(crate) fn lift_remove_method_tracked(
    lines: &mut Vec<String>,
    ids: &mut Vec<usize>,
    first: usize,
    last: usize,
) -> Vec<usize> {
    // Lexed in place (whole-file lines: classes are exact, never
    // reconstituted from fragments). Lines are terminator-inclusive.
    let text = lines.concat();
    let lex = crate::lex::lex(&text);
    let classes = lex.classes();
    let blank = |line_no: usize| lex.line_is_blank(line_no);
    // Trailing code byte of a line (whitespace and opaque bytes
    // skipped): the opener/closer tests below.
    let trailing_code = |line_no: usize| -> Option<u8> {
        let (start, end) = lex.line_range(line_no)?;
        let bytes = text.as_bytes();
        (start..end).rev().find_map(|at| {
            (classes[at] == crate::lex::Class::Code && !bytes[at].is_ascii_whitespace())
                .then(|| bytes[at])
        })
    };
    // Trimmed content of a line, for the closer shape.
    let trimmed_is = |line_no: usize, want: &str| {
        lines
            .get(line_no.wrapping_sub(1))
            .is_some_and(|line| line.trim() == want)
    };
    // ... and the closer line must be all code (an opaque-interior
    // `}` is not a block close).
    let all_code = |line_no: usize| {
        lex.line_range(line_no).is_some_and(|(start, end)| {
            classes[start..end]
                .iter()
                .all(|class| *class != crate::lex::Class::Opaque)
        })
    };
    let above_blank = first > 1 && blank(first - 1);
    let opener_above = above_blank && first > 2 && trailing_code(first - 2) == Some(b'{');
    let below_blank = blank(last + 1);
    let below_close = trimmed_is(last + 1, "}") && all_code(last + 1);
    let (mut drain_start, mut drain_end) = (first, last);
    if above_blank && (!opener_above || below_close) {
        drain_start -= 1;
    } else if below_blank {
        drain_end += 1;
    }
    lines.drain(drain_start - 1..drain_end);
    ids.drain(drain_start - 1..drain_end).collect()
}

/// Insert method groups before an impl block's closing brace (1-based
/// `close_line`), with exactly one blank above the first group and
/// between groups. Blankness comes from the lexer. Shared with
/// `verify`.
pub(crate) fn lift_insert_before_close(
    lines: &mut Vec<String>,
    close_line: usize,
    groups: &[Vec<String>],
) {
    let blank_before = |lines: &[String], at: usize| {
        if at == 0 {
            return true;
        }
        let lex = crate::lex::lex(&lines.concat());
        lex.line_is_blank(at)
    };
    let mut at = close_line - 1;
    if !blank_before(lines, at) {
        lines.insert(at, "\n".to_string());
        at += 1;
    }
    let mut first = true;
    for group in groups {
        if !first {
            lines.insert(at, "\n".to_string());
            at += 1;
        }
        first = false;
        for line in group {
            lines.insert(at, line.clone());
            at += 1;
        }
    }
}

/// Undo a lift: every method in `impl Struct` that the reference
/// lacks moves back into `impl Engine` at reference order with
/// reference-matching blanks, bodies un-shortened; method call-site
/// segments are stripped; created impl blocks are removed.
fn lift_inverse(
    spec: &Spec,
    spec_path: &Path,
    tree: &Path,
    names: &[String],
    reference: &Path,
) -> Result<Report, RegroupError> {
    let selected = spec.select(spec_path, names)?;
    let comp_names: Vec<String> = selected.iter().map(|comp| comp.field.clone()).collect();
    let mut report = Report::new("lift", spec_path, &comp_names);
    report.push(Record::plain(
        "inverse",
        "inverse run; method order and blanks come from --reference",
    ));
    let mut session = Session::new(tree, Vec::new());
    // Moved-back set per component: current impl Struct methods minus
    // reference impl Struct methods.
    let mut moved_back: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for &comp in &selected {
        let current_text = session.text(&comp.owner_file)?;
        let ref_text = read_text(&reference.join(&comp.owner_file))?;
        let current = impl_methods(&current_text, &comp.struct_name).map_err(|message| {
            RegroupError::Parse {
                file: comp.owner_file.display().to_string(),
                message,
            }
        })?;
        let prior =
            impl_methods(&ref_text, &comp.struct_name).map_err(|message| RegroupError::Parse {
                file: reference.join(&comp.owner_file).display().to_string(),
                message,
            })?;
        let prior_names: BTreeSet<&str> = prior.iter().map(|method| method.name.as_str()).collect();
        let back: Vec<String> = current
            .iter()
            .filter(|method| !prior_names.contains(method.name.as_str()))
            .map(|method| method.name.clone())
            .collect();
        moved_back.insert(comp.field.as_str(), back);
    }
    // Per file: remove from impl Struct, un-shorten, reinsert into impl
    // Engine at reference order with reference blanks.
    let mut by_file: BTreeMap<PathBuf, Vec<(&ComponentSpec, String)>> = BTreeMap::new();
    for &comp in &selected {
        for name in &moved_back[comp.field.as_str()] {
            by_file
                .entry(comp.owner_file.clone())
                .or_default()
                .push((comp, name.clone()));
        }
    }
    for (rel, methods) in &by_file {
        if let Err(record) = inverse_file(&mut session, spec, reference, rel, methods) {
            return session.refuse(report, record);
        }
        for (_, name) in methods {
            report.push(Record::site(
                "method_restored",
                rel,
                1,
                1,
                format!("`{name}` is back on impl {}", spec.target.name),
            ));
        }
    }
    // Remove emptied created impl blocks.
    for &comp in &selected {
        if let Err(record) = inverse_impl_cleanup(&mut session, reference, comp) {
            return session.refuse(report, record);
        }
    }
    // Strip method call-site segments whole-tree.
    let mut table: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for &comp in &selected {
        table.insert(
            comp.field.as_str(),
            moved_back[comp.field.as_str()]
                .iter()
                .map(String::as_str)
                .collect(),
        );
    }
    if let Err(record) = session.strip_segments_table(&table, &crate::apply::update_lines(spec)) {
        return session.refuse(report, record);
    }
    session.commit();
    Ok(report)
}

/// One method located in an impl block.
#[derive(Debug, Clone)]
struct BlockMethod {
    /// Method name.
    name: String,
    /// First line including attached attrs/docs.
    first: usize,
    /// Last line.
    last: usize,
}

/// Every method of every inherent `impl Struct` in `text`, in order.
fn impl_methods(text: &str, struct_name: &str) -> Result<Vec<BlockMethod>, String> {
    let file: syn::File = syn::parse_str(text).map_err(|error| error.to_string())?;
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(struct_name)
        {
            for inner in &block.items {
                if let syn::ImplItem::Fn(method) = inner {
                    let (start, end) = node_lines(method);
                    out.push(BlockMethod {
                        name: method.sig.ident.to_string(),
                        first: item_first_line(&lines, &method.attrs, start.min(end)),
                        last: end,
                    });
                }
            }
        }
    }
    Ok(out)
}

/// Inherent impl blocks: (open line, close line, methods in order
/// with blanks around each).
type EngineBlocks = Vec<(usize, usize, Vec<(String, bool, bool)>)>;

/// Inherent `impl Engine` blocks of `text`.
fn engine_blocks(text: &str, struct_name: &str) -> Result<EngineBlocks, String> {
    let file: syn::File = syn::parse_str(text).map_err(|error| {
        let start = error.span().start();
        format!("{} at {}:{}", error, start.line, start.column)
    })?;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let lex = crate::lex::lex(text);
    let mut out = Vec::new();
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(struct_name)
        {
            let (open, close) = node_lines(block);
            let mut methods = Vec::new();
            for inner in &block.items {
                if let syn::ImplItem::Fn(method) = inner {
                    let (start, end) = node_lines(method);
                    let first = item_first_line(&lines, &method.attrs, start.min(end));
                    let above_blank = first > 1 && lex.line_is_blank(first - 1);
                    let below_blank = lex.line_is_blank(end + 1);
                    methods.push((method.sig.ident.to_string(), above_blank, below_blank));
                }
            }
            out.push((open, close, methods));
        }
    }
    Ok(out)
}

/// Move one file's methods back: out of impl Struct (un-shortened),
/// into impl Engine at reference order with reference blanks.
fn inverse_file(
    session: &mut Session,
    spec: &Spec,
    reference: &Path,
    rel: &Path,
    methods: &[(&ComponentSpec, String)],
) -> Result<(), Record> {
    let err = |what: String| Record::site("inverse_shape", rel, 1, 1, what);
    // Remove from impl Struct (descending by line), capturing bodies.
    // Terminator-inclusive lines: carried bytes stay exact.
    let text = session
        .text(rel)
        .map_err(|error| err(format!("cannot reread file: {error}")))?;
    let mut bodies: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut owned: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
    // Method names to keep during un-shortening: every method of each
    // touched impl Struct block (moved-back plus pre-existing).
    let mut keep_names: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    // Locate each method in its current impl Struct.
    let mut removals: Vec<(usize, usize, &ComponentSpec, String)> = Vec::new();
    for (comp, name) in methods {
        let all = impl_methods(&owned.concat(), &comp.struct_name)
            .map_err(|message| err(format!("file unparsable: {message}")))?;
        keep_names
            .entry(comp.field.as_str())
            .or_default()
            .extend(all.iter().map(|method| method.name.clone()));
        let found = all
            .into_iter()
            .find(|method| &method.name == name)
            .ok_or_else(|| err(format!("`{name}` is not in impl {}", comp.struct_name)))?;
        removals.push((found.first, found.last, comp, name.clone()));
    }
    removals.sort_by_key(|(first, _, _, _)| std::cmp::Reverse(*first));
    for (first, last, comp, name) in &removals {
        let body = owned[first - 1..*last].to_vec();
        lift_remove_method(&mut owned, *first, *last);
        let keep = &keep_names[comp.field.as_str()];
        bodies.insert(
            name.clone(),
            unshorten(comp, keep, &body.concat(), rel, name)?,
        );
    }
    let new_text = owned.concat();
    session
        .write(rel, &new_text)
        .map_err(|error| err(format!("cannot write file: {error}")))?;
    // Reference order and blanks per impl Engine block.
    let ref_text = read_text(&reference.join(rel))
        .map_err(|error| err(format!("reference unreadable: {error}")))?;
    let ref_blocks = engine_blocks(&ref_text, &spec.target.name)
        .map_err(|message| err(format!("reference unparsable: {message}")))?;
    // Assign each method to its reference block.
    let mut assignment: BTreeMap<String, usize> = BTreeMap::new();
    for (comp, name) in methods {
        let mut at = None;
        for (index, (_, _, names)) in ref_blocks.iter().enumerate() {
            if names.iter().any(|(candidate, _, _)| candidate == name) {
                at = Some(index);
                break;
            }
        }
        let Some(index) = at else {
            return Err(err(format!(
                "`{name}` is in no reference impl {} (component `{}`)",
                spec.target.name, comp.field
            )));
        };
        assignment.insert(name.clone(), index);
    }
    // Reinsert in reference order (re-parsing per method: positions
    // shift; method counts are small).
    for (block_index, (_, _, ref_names)) in ref_blocks.iter().enumerate() {
        for (name, ref_above, ref_below) in ref_names {
            if !assignment.get(name).is_some_and(|at| *at == block_index) {
                continue;
            }
            let Some(body) = bodies.get(name) else {
                continue;
            };
            let current = session
                .text(rel)
                .map_err(|error| err(format!("cannot reread file: {error}")))?;
            let cur_blocks = engine_blocks(&current, &spec.target.name)
                .map_err(|message| err(format!("file unparsable: {message}")))?;
            if cur_blocks.len() != ref_blocks.len() {
                return Err(err(format!(
                    "impl {} count changed ({} vs {})",
                    spec.target.name,
                    cur_blocks.len(),
                    ref_blocks.len()
                )));
            }
            // Nearest reference-predecessor present now.
            let position = ref_names
                .iter()
                .position(|(candidate, _, _)| candidate == name)
                .expect("name is in its block");
            let cur_names: BTreeSet<&str> = cur_blocks[block_index]
                .2
                .iter()
                .map(|(candidate, _, _)| candidate.as_str())
                .collect();
            let mut predecessor: Option<&str> = None;
            for (candidate, _, _) in ref_names.iter().take(position).rev() {
                if cur_names.contains(candidate.as_str()) {
                    predecessor = Some(candidate);
                    break;
                }
            }
            let mut owned: Vec<String> =
                current.split_inclusive('\n').map(str::to_string).collect();
            // Insertion index (0-based): after the predecessor's last
            // line, or after the block opener.
            let mut at = match predecessor {
                Some(before) => {
                    let cur = impl_methods(&current, &spec.target.name)
                        .map_err(|message| err(format!("file unparsable: {message}")))?;
                    cur.iter()
                        .find(|method| method.name == before)
                        .map(|method| method.last)
                        .ok_or_else(|| err(format!("`{before}` vanished under inverse")))?
                }
                None => cur_blocks[block_index].0,
            };
            // The above-blank always inserts: the body lands at `at`
            // and pushes any blank down, so a blank already there can
            // never serve the above gap (skipping starves stacked
            // reinserts). `at` is 1-based last line; the next 0-based
            // index is `at`.
            if *ref_above {
                owned.insert(at, "\n".to_string());
                at += 1;
            }
            for line in body {
                owned.insert(at, line.clone());
                at += 1;
            }
            // The below-blank inserts only when no later reinsert
            // lands between this method and the next line: the next
            // reference sibling moved back here brings its own
            // above-blank for that gap. A blank already there serves.
            let next_returns = ref_names
                .get(position + 1)
                .is_some_and(|(candidate, _, _)| {
                    assignment
                        .get(candidate)
                        .is_some_and(|at| *at == block_index)
                        && bodies.contains_key(candidate)
                });
            // Blankness from the lexer over the current lines.
            let below_serves = (|| {
                if at >= owned.len() {
                    // Nothing below: the file ending serves.
                    return true;
                }
                let lex = crate::lex::lex(&owned.concat());
                lex.line_is_blank(at + 1)
            })();
            if *ref_below && !next_returns && !below_serves {
                owned.insert(at, "\n".to_string());
            }
            let rebuilt = owned.concat();
            session
                .write(rel, &rebuilt)
                .map_err(|error| err(format!("cannot write file: {error}")))?;
        }
    }
    Ok(())
}

/// Split a moved-back method into its frozen prefix (attrs plus
/// signature, byte-identical through forward and inverse: the
/// receiver's `self` is never a shortened path) and the body from
/// its opening brace (the only part un-shortening may touch).
/// The brace line comes from `syn`, so comments cannot mislead it;
/// the brace itself is the first code `{` on that line. Also returns
/// the 1-based brace line for error offsets.
fn split_sig_body(text: &str) -> Result<(String, String, usize), String> {
    use syn::spanned::Spanned as _;
    let method: syn::ItemFn =
        syn::parse_str(text).map_err(|error| format!("method unparsable: {error}"))?;
    let brace_line = method.block.span().start().line;
    let lexed = crate::lex::lex(text);
    let (start, end) = lexed
        .line_range(brace_line)
        .ok_or_else(|| "brace line out of range".to_string())?;
    let bytes = text.as_bytes();
    let at = (start..end)
        .find(|at| bytes[*at] == b'{' && lexed.class_at(*at) == crate::lex::Class::Code)
        .ok_or_else(|| "body brace not found".to_string())?;
    Ok((text[..at].to_string(), text[at..].to_string(), brace_line))
}

/// Un-shorten one moved-back method body. `keep` holds every method
/// name of the impl block the body leaves (moved-back plus
/// pre-existing): `self.<name>` stays for those. The signature is
/// frozen: only the body from its opening brace is rewritten.
fn unshorten(
    comp: &ComponentSpec,
    keep: &BTreeSet<String>,
    body: &str,
    rel: &Path,
    name: &str,
) -> Result<Vec<String>, Record> {
    let err = |what: String| Record::site("inverse_shape", rel, 1, 1, what);
    let (prefix, suffix, brace_line) =
        split_sig_body(body).map_err(|message| err(format!("`{name}`: {message}")))?;
    let fields: BTreeSet<&str> = comp.fields.iter().map(String::as_str).collect();
    let methods: BTreeSet<&str> = keep.iter().map(String::as_str).collect();
    match crate::edits::unrewrite_self_prefix(&suffix, &comp.field, &fields, &methods) {
        Ok(text) => Ok((prefix + &text)
            .split_inclusive('\n')
            .map(str::to_string)
            .collect()),
        Err(line) => Err(Record::site(
            "inverse_ambiguous_self",
            rel,
            brace_line - 1 + line,
            1,
            format!("`{name}`: `self.<name>` is both a field and a method here"),
        )),
    }
}

/// Remove a created impl block emptied by the inverse: the reference
/// has no impl Struct and the current one holds no methods. The block
/// must be exactly `impl X {` plus `}` with the creation blank above.
fn inverse_impl_cleanup(
    session: &mut Session,
    reference: &Path,
    comp: &ComponentSpec,
) -> Result<(), Record> {
    let err = |what: String| {
        Record::site(
            "inverse_shape",
            &comp.owner_file,
            1,
            1,
            format!("component `{}`: {what}", comp.field),
        )
    };
    let ref_text = read_text(&reference.join(&comp.owner_file))
        .map_err(|error| err(format!("reference unreadable: {error}")))?;
    let ref_file: syn::File =
        syn::parse_str(&ref_text).map_err(|error| err(format!("reference unparsable: {error}")))?;
    let ref_has_impl = ref_file.items.iter().any(|item| {
        matches!(item, syn::Item::Impl(block)
            if block.trait_.is_none()
                && matches!(block.self_ty.as_ref(), syn::Type::Path(ty)
                    if ty.qself.is_none() && ty.path.is_ident(&comp.struct_name)))
    });
    if ref_has_impl {
        return Ok(());
    }
    let text = session
        .text(&comp.owner_file)
        .map_err(|error| err(format!("cannot reread file: {error}")))?;
    let file: syn::File =
        syn::parse_str(&text).map_err(|error| err(format!("file unparsable: {error}")))?;
    let mut blocks = Vec::new();
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(&comp.struct_name)
        {
            blocks.push((node_lines(block), block.items.len()));
        }
    }
    if blocks.is_empty() {
        return Ok(());
    }
    if blocks.len() > 1 {
        return Err(err("two impl blocks for the component".to_string()));
    }
    let ((open, close), items) = blocks[0];
    if items > 0 {
        return Err(err("impl block still holds items".to_string()));
    }
    if close != open + 1 {
        return Err(err("emptied impl block is not a bare pair".to_string()));
    }
    let mut owned: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
    let lex = crate::lex::lex(&text);
    if open < 2 || !lex.line_is_blank(open - 1) {
        return Err(err("no creation blank above the impl block".to_string()));
    }
    // Below: EOF, a blank line, or anything else refuses (the created
    // block was trailing or blank-separated).
    let below_ok = close + 1 > owned.len() || lex.line_is_blank(close + 1);
    if !below_ok {
        return Err(err(
            "impl block is not trailing or blank-separated".to_string()
        ));
    }
    owned.drain(open - 2..close);
    let mut new_text = owned.concat();
    if !new_text.ends_with('\n') {
        new_text.push('\n');
    }
    session
        .write(&comp.owner_file, &new_text)
        .map_err(|error| err(format!("cannot write file: {error}")))?;
    Ok(())
}

/// Create `impl Struct { ... }` after a struct item ending at 1-based
/// `struct_end`, with single blanks around and between groups. Shared
/// with `verify`.
pub(crate) fn lift_create_impl(
    lines: &mut Vec<String>,
    struct_end: usize,
    struct_name: &str,
    groups: &[Vec<String>],
) {
    let mut at = struct_end;
    lines.insert(at, "\n".to_string());
    at += 1;
    lines.insert(at, format!("impl {struct_name} {{\n"));
    at += 1;
    let mut first = true;
    for group in groups {
        if !first {
            lines.insert(at, "\n".to_string());
            at += 1;
        }
        first = false;
        for line in group {
            lines.insert(at, line.clone());
            at += 1;
        }
    }
    lines.insert(at, "}\n".to_string());
    at += 1;
    // A blank below the closer only when a non-blank line follows
    // (nothing at EOF: the file ending owns the terminator).
    if at < lines.len() {
        let lex = crate::lex::lex(&lines.concat());
        // `at` is 0-based here: the line below is 1-based `at + 1`.
        if !lex.line_is_blank(at + 1) {
            lines.insert(at, "\n".to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(tokens: &str) -> (bool, bool, bool) {
        let stream: proc_macro2::TokenStream = tokens.parse().expect("tokens");
        let mut probe = SelfProbe {
            receiver: Receiver::Other,
            comp_uses: BTreeSet::new(),
            self_calls: BTreeSet::new(),
            self_other: false,
            macro_self: false,
            macro_path: false,
            mentions_self_ty: false,
        };
        flag_macro_tokens(&stream, &mut probe);
        (probe.macro_self, probe.mentions_self_ty, probe.macro_path)
    }

    #[test]
    fn macro_word_flags() {
        // (tokens, macro_self, mentions_self_ty, macro_path)
        for (tokens, want) in [
            ("Self :: marker ()", (false, true, false)),
            ("{ Self :: NAME }", (false, true, false)),
            ("[vec ![Self :: new ()]]", (false, true, false)),
            ("self . trace . ta", (true, false, false)),
            ("super :: limit :: MAX", (false, false, true)),
            ("crate :: LIM", (false, false, true)),
            ("\"self Self super crate\"", (true, true, true)),
            ("1 + 2", (false, false, false)),
            ("'a", (false, false, false)),
            (
                "itself selff Selfx cratey super_ Myself",
                (false, false, false),
            ),
            ("\"cratey Selfish\"", (false, false, false)),
        ] {
            assert_eq!(flags(tokens), want, "{tokens}");
        }
    }
}
