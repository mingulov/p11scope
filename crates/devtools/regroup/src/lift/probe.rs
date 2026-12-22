//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/lift.rs

use super::*;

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
pub(super) struct UfcsProbe {
    pub(super) names: BTreeSet<String>,
    pub(super) struct_name: String,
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
pub(super) struct SelfProbe {
    pub(super) receiver: Receiver,
    pub(super) comp_uses: BTreeSet<String>,
    pub(super) self_calls: BTreeSet<String>,
    pub(super) self_other: bool,
    pub(super) macro_self: bool,
    pub(super) macro_path: bool,
    pub(super) mentions_self_ty: bool,
}

impl SelfProbe {
    pub(super) fn probe(method: &syn::ImplItemFn) -> Self {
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
pub(super) fn flag_macro_word(word: &str, probe: &mut SelfProbe) {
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
pub(super) fn flag_macro_ident(ident: &proc_macro2::Ident, probe: &mut SelfProbe) {
    flag_macro_word(&ident.to_string(), probe);
}

/// Recurse macro token trees, flagging idents and scanning literal
/// contents word-wise (a macro may interpret strings).
pub(super) fn flag_macro_tokens(tokens: &proc_macro2::TokenStream, probe: &mut SelfProbe) {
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
pub(super) fn is_self(expr: &syn::Expr) -> bool {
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
