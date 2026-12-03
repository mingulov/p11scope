// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The field census: every collection-typed field of the paced owners.
//!
//! [`collection_fields`] lists each field whose type is one of the
//! six metered containers (`HashMap`, `BTreeMap`, `HashSet`, `BTreeSet`,
//! `Vec`, `VecDeque`), or that container wrapped in `Metered<…>`, on any
//! struct or enum whose name is in `owners`. Named, tuple and enum-variant
//! fields all route through the single [`classify`] type visitor; tuple
//! positions are named `0`, `1`, … and variant fields `Variant.field` or
//! `Variant.0`. An `Option<…>` around the collection (or around the
//! `Metered<…>`) is still owned when `Some`, so it is a census row with
//! [`FieldRow::optional`] set; the full type text stays in
//! [`FieldRow::ty`]. Only owned path types (through parentheses) are
//! recognised; a field behind a reference, an alias or a smart pointer
//! other than `Option` is not a census row.
//!
//! [`admit_sites`] recognises the pre-charged I/O metering pattern
//! (`admit: &mut dyn FnMut() -> bool`, batch 9 `process/metered_io.rs`):
//! every function or method whose signature takes a mutable `dyn FnMut() ->
//! bool` parameter.

use std::collections::BTreeSet;
use std::path::Path;

use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::{ArchError, normalize_ws, read_source, walk_rs_files};

/// Schema id written by the `census` CLI output.
pub const SCHEMA: &str = "p11scope-archcheck-census/2";

/// The six containers a `Metered` table may wrap.
const CONTAINERS: [&str; 6] = [
    "HashMap", "BTreeMap", "HashSet", "BTreeSet", "Vec", "VecDeque",
];

/// One collection-typed field of a paced owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldRow {
    /// The owner struct name.
    pub owner: String,
    /// The field name.
    pub field: String,
    /// The normalised field type text.
    pub ty: String,
    /// The container (`HashMap`, `Vec`, …).
    pub container: String,
    /// True when the container is wrapped in `Metered<…>`.
    pub metered: bool,
    /// True when the collection is wrapped in `Option<…>` (directly or
    /// around the `Metered<…>`): owned when `Some`, still a census row.
    pub optional: bool,
    /// The file holding the struct (display form).
    pub file: String,
    /// The 1-based line of the field.
    pub line: usize,
}

/// One function taking the pre-charged I/O metering closure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmitSite {
    /// The function (`name`) or method (`Type::method`) name.
    pub function: String,
    /// The parameter name (usually `admit`).
    pub param: String,
    /// The file holding the signature (display form).
    pub file: String,
    /// The 1-based line of the signature.
    pub line: usize,
}

/// List every collection-typed field of the structs named in `owners`.
///
/// Rows follow file walk order, then field order.
pub fn collection_fields(src: &Path, owners: &[String]) -> Result<Vec<FieldRow>, ArchError> {
    let owned: BTreeSet<&str> = owners.iter().map(String::as_str).collect();
    let mut rows = Vec::new();
    for file in walk_rs_files(src)? {
        let text = read_source(&file)?;
        let parsed = syn::parse_file(&text).map_err(|error| ArchError::Parse {
            file: file.display().to_string(),
            message: error.to_string(),
        })?;
        let mut visitor = FieldVisitor {
            owners: &owned,
            rows: &mut rows,
            file: file.display().to_string(),
        };
        visitor.visit_file(&parsed);
    }
    Ok(rows)
}

/// List every function or method taking `&mut dyn FnMut() -> bool`.
///
/// Sites follow file walk order, then source order.
pub fn admit_sites(src: &Path) -> Result<Vec<AdmitSite>, ArchError> {
    let mut sites = Vec::new();
    for file in walk_rs_files(src)? {
        let text = read_source(&file)?;
        let parsed = syn::parse_file(&text).map_err(|error| ArchError::Parse {
            file: file.display().to_string(),
            message: error.to_string(),
        })?;
        let mut visitor = AdmitVisitor {
            sites: &mut sites,
            file: file.display().to_string(),
            context: Vec::new(),
        };
        visitor.visit_file(&parsed);
    }
    Ok(sites)
}

struct FieldVisitor<'a> {
    owners: &'a BTreeSet<&'a str>,
    rows: &'a mut Vec<FieldRow>,
    file: String,
}

impl FieldVisitor<'_> {
    fn push_row(&mut self, owner: &str, field: String, ty: &syn::Type, line: usize) {
        if let Some((container, metered, optional)) = classify(ty) {
            self.rows.push(FieldRow {
                owner: owner.to_owned(),
                field,
                ty: normalize_ws(&ty.to_token_stream().to_string()),
                container,
                metered,
                optional,
                file: self.file.clone(),
                line,
            });
        }
    }

    fn struct_fields(&mut self, owner: &str, fields: &syn::Fields) {
        match fields {
            syn::Fields::Named(named) => {
                for field in &named.named {
                    let Some(name) = field.ident.as_ref().map(ToString::to_string) else {
                        continue;
                    };
                    let line = field.span().start().line;
                    self.push_row(owner, name, &field.ty, line);
                }
            }
            syn::Fields::Unnamed(unnamed) => {
                for (index, field) in unnamed.unnamed.iter().enumerate() {
                    let line = field.span().start().line;
                    self.push_row(owner, index.to_string(), &field.ty, line);
                }
            }
            syn::Fields::Unit => {}
        }
    }
}

impl<'ast> Visit<'ast> for FieldVisitor<'_> {
    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        let owner = node.ident.to_string();
        if self.owners.contains(owner.as_str()) {
            self.struct_fields(&owner, &node.fields);
        }
        syn::visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        let owner = node.ident.to_string();
        if self.owners.contains(owner.as_str()) {
            for variant in &node.variants {
                let variant_name = variant.ident.to_string();
                match &variant.fields {
                    syn::Fields::Named(named) => {
                        for field in &named.named {
                            let Some(name) = field.ident.as_ref().map(ToString::to_string) else {
                                continue;
                            };
                            let line = field.span().start().line;
                            self.push_row(
                                &owner,
                                format!("{variant_name}.{name}"),
                                &field.ty,
                                line,
                            );
                        }
                    }
                    syn::Fields::Unnamed(unnamed) => {
                        for (index, field) in unnamed.unnamed.iter().enumerate() {
                            let line = field.span().start().line;
                            self.push_row(
                                &owner,
                                format!("{variant_name}.{index}"),
                                &field.ty,
                                line,
                            );
                        }
                    }
                    syn::Fields::Unit => {}
                }
            }
        }
        syn::visit::visit_item_enum(self, node);
    }
}

/// Classify a field type as `(container, metered, optional)`, or `None`
/// when it is not a directly held collection.
fn classify(ty: &syn::Type) -> Option<(String, bool, bool)> {
    let (ty, optional) = peel_option(ty);
    let syn::Type::Path(typed) = ty else {
        return None;
    };
    if typed.qself.is_some() {
        return None;
    }
    let last = typed.path.segments.last()?;
    let name = last.ident.to_string();
    if CONTAINERS.contains(&name.as_str()) {
        return Some((name, false, optional));
    }
    if name == "Metered" {
        let (inner, inner_optional) = metered_container(&last.arguments);
        return Some((inner, true, optional || inner_optional));
    }
    None
}

/// Peel `Option<…>` (and parentheses) to the held type, reporting whether
/// any `Option` was peeled. `std::option::Option` and `core::option::Option`
/// match by last segment.
fn peel_option(mut ty: &syn::Type) -> (&syn::Type, bool) {
    let mut optional = false;
    loop {
        match ty {
            syn::Type::Paren(parenthesized) => ty = &parenthesized.elem,
            syn::Type::Group(group) => ty = &group.elem,
            syn::Type::Path(typed) if typed.qself.is_none() => {
                let Some(last) = typed.path.segments.last() else {
                    break;
                };
                if last.ident != "Option" {
                    break;
                }
                if let syn::PathArguments::AngleBracketed(bracketed) = &last.arguments
                    && let Some(syn::GenericArgument::Type(inner)) = bracketed.args.first()
                {
                    optional = true;
                    ty = inner;
                    continue;
                }
                break;
            }
            _ => break,
        }
    }
    (ty, optional)
}

/// The container wrapped by `Metered<…>` (the first generic type argument,
/// through `Option`) and whether that inner type was optional; the
/// container is `"unknown"` when it is not a plain path.
fn metered_container(arguments: &syn::PathArguments) -> (String, bool) {
    if let syn::PathArguments::AngleBracketed(bracketed) = arguments
        && let Some(syn::GenericArgument::Type(inner)) = bracketed.args.first()
    {
        let (inner, optional) = peel_option(inner);
        if let syn::Type::Path(typed) = inner
            && typed.qself.is_none()
            && let Some(last) = typed.path.segments.last()
        {
            return (last.ident.to_string(), optional);
        }
        return ("unknown".to_owned(), optional);
    }
    ("unknown".to_owned(), false)
}

struct AdmitVisitor<'a> {
    sites: &'a mut Vec<AdmitSite>,
    file: String,
    /// `impl`/`trait` self-type stack for method qualification.
    context: Vec<String>,
}

impl AdmitVisitor<'_> {
    fn signature(&mut self, name: &str, sig: &syn::Signature) {
        for input in &sig.inputs {
            let syn::FnArg::Typed(typed) = input else {
                continue;
            };
            if !is_admit_type(&typed.ty) {
                continue;
            }
            let param = match &*typed.pat {
                syn::Pat::Ident(named) => named.ident.to_string(),
                _ => normalize_ws(&typed.pat.to_token_stream().to_string()),
            };
            let function = match self.context.last() {
                Some(owner) => format!("{owner}::{name}"),
                None => name.to_owned(),
            };
            self.sites.push(AdmitSite {
                function,
                param,
                file: self.file.clone(),
                line: sig.span().start().line,
            });
        }
    }
}

impl<'ast> Visit<'ast> for AdmitVisitor<'_> {
    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        self.context.push(simple_name(&node.self_ty));
        syn::visit::visit_item_impl(self, node);
        self.context.pop();
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        self.context.push(node.ident.to_string());
        syn::visit::visit_item_trait(self, node);
        self.context.pop();
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.signature(&node.sig.ident.to_string(), &node.sig);
        syn::visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.signature(&node.sig.ident.to_string(), &node.sig);
        syn::visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.signature(&node.sig.ident.to_string(), &node.sig);
        syn::visit::visit_trait_item_fn(self, node);
    }
}

/// True for `&mut dyn FnMut() -> bool` (any parameter name, `dyn` optional).
fn is_admit_type(ty: &syn::Type) -> bool {
    let syn::Type::Reference(reference) = ty else {
        return false;
    };
    if reference.mutability.is_none() {
        return false;
    }
    let syn::Type::TraitObject(object) = &*reference.elem else {
        return false;
    };
    object.bounds.iter().any(|bound| {
        let syn::TypeParamBound::Trait(bound) = bound else {
            return false;
        };
        let Some(last) = bound.path.segments.last() else {
            return false;
        };
        if last.ident != "FnMut" {
            return false;
        }
        let syn::PathArguments::Parenthesized(arguments) = &last.arguments else {
            return false;
        };
        if !arguments.inputs.is_empty() {
            return false;
        }
        let syn::ReturnType::Type(_, output) = &arguments.output else {
            return false;
        };
        is_bool(output)
    })
}

fn is_bool(ty: &syn::Type) -> bool {
    if let syn::Type::Path(typed) = ty
        && typed.qself.is_none()
        && let Some(last) = typed.path.segments.last()
    {
        return last.ident == "bool" && matches!(last.arguments, syn::PathArguments::None);
    }
    false
}

fn simple_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(typed) if typed.qself.is_none() => typed
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_else(|| normalize_ws(&ty.to_token_stream().to_string())),
        syn::Type::Reference(reference) => simple_name(&reference.elem),
        _ => normalize_ws(&ty.to_token_stream().to_string()),
    }
}
