//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/cargo.rs

use super::*;

/// Proof that exactly one type named the target exists tree-wide,
/// in the spec's target file. The diagnostic matcher takes this
/// token instead of a bare name, so no call site can classify
/// without the uniqueness proof. Carries the accepted exact
/// spellings: bare `name`, plus the spec's `diag_path` when set.
pub struct EngineProof {
    pub(crate) paths: Vec<String>,
}

impl EngineProof {
    /// Accepted spellings, for refusal details.
    pub fn wanted(&self) -> String {
        self.paths
            .iter()
            .map(|path| format!("`{path}`"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// One same-named type definition found by the uniqueness scan.
pub(super) struct EngineDef {
    pub(super) file: PathBuf,
    pub(super) line: usize,
    pub(super) kind: &'static str,
}

/// Collector for same-named type definitions at every nesting
/// level: top-level items, inline modules, function bodies, impl
/// and trait bodies, associated types, and foreign types. A bare
/// `Engine` in diagnostics could resolve to any of these, so all
/// of them count toward the one-definition proof. Macro
/// expansions are opaque to syn and stay outside the syntactic
/// proof (see below).
pub(super) struct EngineDefCollector<'a> {
    pub(super) name: &'a str,
    pub(super) defs: Vec<(usize, &'static str)>,
}

impl<'ast> syn::visit::Visit<'ast> for EngineDefCollector<'ast> {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        if let Some((ident, kind)) = crate::files::type_item_kind(node)
            && ident == self.name
        {
            let (line, _) = crate::files::node_lines(node);
            self.defs.push((line, kind));
        }
        syn::visit::visit_item(self, node);
    }

    fn visit_impl_item_type(&mut self, node: &'ast syn::ImplItemType) {
        if node.ident == self.name {
            self.defs
                .push((node.ident.span().start().line, "assoc type"));
        }
        syn::visit::visit_impl_item_type(self, node);
    }

    fn visit_trait_item_type(&mut self, node: &'ast syn::TraitItemType) {
        if node.ident == self.name {
            self.defs
                .push((node.ident.span().start().line, "assoc type"));
        }
        syn::visit::visit_trait_item_type(self, node);
    }

    fn visit_foreign_item(&mut self, node: &'ast syn::ForeignItem) {
        if let syn::ForeignItem::Type(item) = node
            && item.ident == self.name
        {
            self.defs
                .push((item.ident.span().start().line, "extern type"));
        }
        syn::visit::visit_foreign_item(self, node);
    }
}

/// Prove tree-wide type identity for the target: exactly one
/// struct/enum/union/trait/type-alias named `spec.target.name`
/// exists at any nesting level, and it is a struct, enum or union
/// in the spec's target file. Anything else is a typed refusal
/// (fail closed: a second `Engine` anywhere could spell the
/// diagnostics the matcher reads). IO/parse failures refuse too:
/// an unscanned tree proves nothing.
///
/// Residual, decided explicitly: macro expansions are opaque, so
/// a macro-generated `Engine` is outside this syntactic proof. A
/// textual audit of the v0.7.3 tree found no macro body defining
/// one (the only syntactic match tree-wide is the target itself),
/// and a blanket refusal on item-position macros is infeasible
/// (289 in-tree, mostly test generators). If expansion-proof
/// identity is ever required, that needs a controller decision;
/// until then the proof covers every syntactic definition.
/// External crates are out of scope as before: the proof is over
/// the tree.
pub fn prove_engine_unique(
    tree: &Path,
    spec: &crate::spec::Spec,
) -> Result<EngineProof, crate::report::Record> {
    use crate::report::Record;
    let name = spec.target.name.as_str();
    let mut defs = Vec::new();
    for rel in crate::files::rust_files(tree).map_err(|error| {
        Record::plain(
            "io_error",
            format!("identity scan cannot walk tree: {error}"),
        )
    })? {
        let full = tree.join(&rel);
        let text = crate::read_text(&full).map_err(|error| {
            Record::plain(
                "io_error",
                format!(
                    "identity scan cannot read {rel}: {error}",
                    rel = rel.display()
                ),
            )
        })?;
        let file: syn::File = syn::parse_str(&text).map_err(|error| {
            Record::site(
                "parse_refusal",
                &rel,
                1,
                1,
                format!("identity scan cannot parse: {error}"),
            )
        })?;
        let mut collector = EngineDefCollector {
            name,
            defs: Vec::new(),
        };
        syn::visit::visit_file(&mut collector, &file);
        for (line, kind) in collector.defs {
            defs.push(EngineDef {
                file: rel.clone(),
                line,
                kind,
            });
        }
    }
    defs.sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
    let here = defs
        .iter()
        .filter(|def| def.file == spec.target.file)
        .count();
    let all: Vec<String> = defs
        .iter()
        .map(|def| format!("{}:{} ({})", def.file.display(), def.line, def.kind))
        .collect();
    if defs.len() != 1 || here != 1 {
        let detail = if defs.is_empty() {
            format!("no type named `{name}` in the tree")
        } else {
            format!(
                "{} types named `{name}` (want exactly one, in {}): {}",
                defs.len(),
                spec.target.file.display(),
                all.join(", ")
            )
        };
        return Err(Record::plain("engine_identity", detail));
    }
    let only = &defs[0];
    if !matches!(only.kind, "struct" | "enum" | "union") {
        return Err(Record::plain(
            "engine_identity",
            format!(
                "only `{name}` is a {} at {}:{}, not a struct/enum/union",
                only.kind,
                only.file.display(),
                only.line
            ),
        ));
    }
    let mut paths = vec![name.to_string()];
    if let Some(diag) = spec.target.diag_path.as_deref()
        && diag != name
    {
        paths.push(diag.to_string());
    }
    Ok(EngineProof { paths })
}

/// True when `text` is exactly one of the proof's accepted spellings
/// behind references or a `Box`: `&Engine`, `&mut engine::Engine`,
/// `&'a Engine`, `Box<Engine>`. Raw pointers are not references and
/// fail closed, as do generics, tuples, trait objects, closures and
/// other paths. Parsed with `syn`: peeling is structural, so
/// lifetimes, nesting and spacing cannot confuse it.
pub fn is_struct_type(text: &str, proof: &EngineProof) -> bool {
    let Ok(parsed) = syn::parse_str::<syn::Type>(text) else {
        return false;
    };
    let mut ty = &parsed;
    loop {
        match ty {
            syn::Type::Reference(reference) => {
                ty = &reference.elem;
            }
            syn::Type::Path(path) => match single_box_inner(path) {
                Some(inner) => {
                    ty = inner;
                }
                None => break,
            },
            _ => break,
        }
    }
    let syn::Type::Path(path) = ty else {
        return false;
    };
    if path.qself.is_some() || path.path.leading_colon.is_some() {
        return false;
    }
    let mut segments = Vec::new();
    for segment in &path.path.segments {
        if !matches!(segment.arguments, syn::PathArguments::None) {
            return false;
        }
        segments.push(segment.ident.to_string());
    }
    let spelled = segments.join("::");
    proof.paths.iter().any(|path| path == &spelled)
}

/// The inner type of exactly `Box<T>` (one type argument, no
/// qualifier, no leading colon): the only peelable path.
pub(super) fn single_box_inner(path: &syn::TypePath) -> Option<&syn::Type> {
    if path.qself.is_some() || path.path.leading_colon.is_some() {
        return None;
    }
    let mut segments = path.path.segments.iter();
    let first = segments.next()?;
    if first.ident != "Box" || segments.next().is_some() {
        return None;
    }
    let syn::PathArguments::AngleBracketed(args) = &first.arguments else {
        return None;
    };
    if args.args.len() != 1 {
        return None;
    }
    let syn::GenericArgument::Type(inner) = &args.args[0] else {
        return None;
    };
    Some(inner)
}
