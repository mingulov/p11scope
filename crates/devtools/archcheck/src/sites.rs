// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Call-site and `#[allow]`-attribute listings for site tables.
//!
//! [`calls_of`] finds call expressions whose callee path ends with
//! `path_suffix` at a segment boundary (`std::fs::read` matches
//! `std::fs::read` and `::std::fs::read`, but not `my::read` unless the
//! suffix is `read`). A suffix without `::` additionally matches method
//! calls by method name (`join` matches `handle.join()`). A suffix with a
//! trailing `!` (`include_str!`) matches macro invocations instead of
//! calls, which is how the M1.1 reader re-listing finds the in-crate
//! `include_str!("*.rs")` readers.
//!
//! [`allow_attrs`] finds `#[allow(…)]` attributes whose list contains
//! `lint` as one path (`clippy::disallowed_methods`).
//!
//! Calls and macros nested inside other macro invocations (for example a
//! `std::fs::read` inside `assert_eq!(…)`) are found by scanning macro
//! token streams for call- and macro-shaped token runs. A token run that
//! merely mentions the shape (a `quote!` template, a `stringify!`) is
//! listed too: for site tables recall beats precision, and such mentions
//! are all but nonexistent in this tree.

use std::path::Path;

use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::{ArchError, normalize_ws, read_source, walk_rs_files};

/// Schema id written by the `sites` CLI output.
pub const SCHEMA: &str = "p11scope-archcheck-sites/1";

/// One matched site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    /// The file holding the site (display form).
    pub file: String,
    /// The 1-based line of the site.
    pub line: usize,
    /// The matched path, method, attribute or macro text.
    pub text: String,
    /// The enclosing function (`name`) or method (`Type::method`); empty
    /// at the top level.
    pub context: String,
}

/// List every call (or macro, with a trailing-`!` suffix) matching
/// `path_suffix` under `src`. Sites follow file walk order, then source
/// order.
pub fn calls_of(src: &Path, path_suffix: &str) -> Result<Vec<Site>, ArchError> {
    let mut sites = Vec::new();
    for file in walk_rs_files(src)? {
        let text = read_source(&file)?;
        let parsed = syn::parse_file(&text).map_err(|error| ArchError::Parse {
            file: file.display().to_string(),
            message: error.to_string(),
        })?;
        let mut visitor = CallVisitor {
            sites: &mut sites,
            file: file.display().to_string(),
            suffix: path_suffix.to_owned(),
            macros: path_suffix.ends_with('!'),
            functions: Vec::new(),
            methods: Vec::new(),
            context: Vec::new(),
        };
        visitor.visit_file(&parsed);
    }
    Ok(sites)
}

/// List every `#[allow(…)]` attribute naming `lint` under `src`. Sites
/// follow file walk order, then source order.
pub fn allow_attrs(src: &Path, lint: &str) -> Result<Vec<Site>, ArchError> {
    let mut sites = Vec::new();
    for file in walk_rs_files(src)? {
        let text = read_source(&file)?;
        let parsed = syn::parse_file(&text).map_err(|error| ArchError::Parse {
            file: file.display().to_string(),
            message: error.to_string(),
        })?;
        let mut visitor = AllowVisitor {
            sites: &mut sites,
            file: file.display().to_string(),
            lint: lint.to_owned(),
            functions: Vec::new(),
            methods: Vec::new(),
            context: Vec::new(),
        };
        visitor.visit_file(&parsed);
    }
    Ok(sites)
}

/// True when `full` equals `suffix` or ends with `::` + `suffix`.
fn path_matches(full: &str, suffix: &str) -> bool {
    full == suffix || full.ends_with(&format!("::{suffix}"))
}

fn path_text(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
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

/// The enclosing function (`name`) or method (`Type::method`) for the
/// current visitor stacks; empty at the top level.
fn current_context(functions: &[String], methods: &[String], context: &[String]) -> String {
    if let Some(name) = functions.last() {
        return name.clone();
    }
    match (context.last(), methods.last()) {
        (Some(owner), Some(method)) => format!("{owner}::{method}"),
        (None, Some(method)) => method.clone(),
        _ => String::new(),
    }
}

struct CallVisitor<'a> {
    sites: &'a mut Vec<Site>,
    file: String,
    suffix: String,
    macros: bool,
    functions: Vec<String>,
    methods: Vec<String>,
    context: Vec<String>,
}

impl CallVisitor<'_> {
    fn current(&self) -> String {
        current_context(&self.functions, &self.methods, &self.context)
    }
}

impl<'ast> Visit<'ast> for CallVisitor<'_> {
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
        self.functions.push(node.sig.ident.to_string());
        syn::visit::visit_item_fn(self, node);
        self.functions.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.methods.push(node.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, node);
        self.methods.pop();
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.methods.push(node.sig.ident.to_string());
        syn::visit::visit_trait_item_fn(self, node);
        self.methods.pop();
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if !self.macros
            && let syn::Expr::Path(callee) = &*node.func
            && callee.qself.is_none()
        {
            let full = path_text(&callee.path);
            if path_matches(&full, &self.suffix) {
                self.sites.push(Site {
                    file: self.file.clone(),
                    line: node.span().start().line,
                    text: full,
                    context: self.current(),
                });
            }
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if !self.macros && !self.suffix.contains("::") && node.method == self.suffix {
            self.sites.push(Site {
                file: self.file.clone(),
                line: node.span().start().line,
                text: node.method.to_string(),
                context: self.current(),
            });
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if self.macros {
            let full = format!("{}!", path_text(&node.path));
            if path_matches(&full, &self.suffix) {
                let mut text = normalize_ws(&node.to_token_stream().to_string());
                if text.len() > 200 {
                    text.truncate(200);
                }
                self.sites.push(Site {
                    file: self.file.clone(),
                    line: node.span().start().line,
                    text,
                    context: self.current(),
                });
            }
            scan_nested_macros(
                &node.tokens,
                &self.suffix,
                &self.file,
                &self.current(),
                self.sites,
            );
        } else {
            scan_nested_calls(
                &node.tokens,
                &self.suffix,
                &self.file,
                &self.current(),
                self.sites,
            );
        }
        syn::visit::visit_macro(self, node);
    }
}

/// Find `name!(…)`-shaped runs in macro tokens (recursing into groups),
/// recording those matching `suffix`. A `!` only counts when a group
/// follows it, so `!=` never matches.
fn scan_nested_macros(
    tokens: &proc_macro2::TokenStream,
    suffix: &str,
    file: &str,
    context: &str,
    sites: &mut Vec<Site>,
) {
    let tokens: Vec<_> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < tokens.len() {
        match &tokens[index] {
            proc_macro2::TokenTree::Group(group) => {
                scan_nested_macros(&group.stream(), suffix, file, context, sites);
                index += 1;
            }
            proc_macro2::TokenTree::Ident(first) => {
                let (run, end) = ident_run(&tokens, index);
                let line = first.span().start().line;
                match tokens.get(end) {
                    Some(proc_macro2::TokenTree::Punct(bang)) if bang.as_char() == '!' => {
                        match tokens.get(end + 1) {
                            Some(proc_macro2::TokenTree::Group(args)) => {
                                let full = format!("{}!", run.join("::"));
                                if path_matches(&full, suffix) {
                                    let mut text =
                                        normalize_ws(&format!("{full} {}", args.stream()));
                                    if text.len() > 200 {
                                        text.truncate(200);
                                    }
                                    sites.push(Site {
                                        file: file.to_owned(),
                                        line,
                                        text,
                                        context: context.to_owned(),
                                    });
                                }
                                scan_nested_macros(&args.stream(), suffix, file, context, sites);
                                index = end + 2;
                            }
                            _ => {
                                index = end + 1;
                            }
                        }
                    }
                    _ => {
                        index = end.max(index + 1);
                    }
                }
            }
            _ => {
                index += 1;
            }
        }
    }
}

/// Find call-shaped runs in macro tokens (recursing into groups): a path
/// matching `suffix` followed by a parenthesised group. A bare `fn name(`
/// definition never matches.
fn scan_nested_calls(
    tokens: &proc_macro2::TokenStream,
    suffix: &str,
    file: &str,
    context: &str,
    sites: &mut Vec<Site>,
) {
    let wanted: Vec<&str> = suffix.split("::").collect();
    let tokens: Vec<_> = tokens.clone().into_iter().collect();
    let mut index = 0;
    let mut previous_ident: Option<String> = None;
    while index < tokens.len() {
        match &tokens[index] {
            proc_macro2::TokenTree::Group(group) => {
                scan_nested_calls(&group.stream(), suffix, file, context, sites);
                previous_ident = None;
                index += 1;
            }
            proc_macro2::TokenTree::Ident(first) => {
                let (run, end) = ident_run(&tokens, index);
                let line = first.span().start().line;
                let is_definition = previous_ident.as_deref() == Some("fn") && run.len() == 1;
                let full = run.join("::");
                let matches = if wanted.len() == 1 {
                    run.last().is_some_and(|last| last == suffix)
                } else {
                    path_matches(&full, suffix)
                };
                match tokens.get(end) {
                    Some(proc_macro2::TokenTree::Group(args))
                        if args.delimiter() == proc_macro2::Delimiter::Parenthesis =>
                    {
                        if matches && !is_definition {
                            sites.push(Site {
                                file: file.to_owned(),
                                line,
                                text: full.clone(),
                                context: context.to_owned(),
                            });
                        }
                        scan_nested_calls(&args.stream(), suffix, file, context, sites);
                        previous_ident = None;
                        index = end + 1;
                    }
                    _ => {
                        previous_ident = run.last().cloned();
                        index = end.max(index + 1);
                    }
                }
            }
            proc_macro2::TokenTree::Punct(_) => {
                // A `.` before the next ident marks a method call, which
                // the bare-name rule matches like a path call.
                index += 1;
            }
            _ => {
                previous_ident = None;
                index += 1;
            }
        }
    }
}

/// The `::`-joined ident run starting at `tokens[start]` (which must be an
/// ident), plus the index of the first token after it.
fn ident_run(tokens: &[proc_macro2::TokenTree], start: usize) -> (Vec<String>, usize) {
    let mut run = Vec::new();
    let mut index = start;
    while let Some(proc_macro2::TokenTree::Ident(ident)) = tokens.get(index) {
        run.push(ident.to_string());
        index += 1;
        if is_double_colon(tokens, index) {
            index += 2;
            continue;
        }
        break;
    }
    (run, index)
}

fn is_double_colon(tokens: &[proc_macro2::TokenTree], index: usize) -> bool {
    matches!(
        (tokens.get(index), tokens.get(index + 1)),
        (
            Some(proc_macro2::TokenTree::Punct(first)),
            Some(proc_macro2::TokenTree::Punct(second)),
        ) if first.as_char() == ':' && second.as_char() == ':'
    )
}

struct AllowVisitor<'a> {
    sites: &'a mut Vec<Site>,
    file: String,
    lint: String,
    functions: Vec<String>,
    methods: Vec<String>,
    context: Vec<String>,
}

impl AllowVisitor<'_> {
    fn current(&self) -> String {
        current_context(&self.functions, &self.methods, &self.context)
    }
}

impl<'ast> Visit<'ast> for AllowVisitor<'_> {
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
        self.functions.push(node.sig.ident.to_string());
        syn::visit::visit_item_fn(self, node);
        self.functions.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.methods.push(node.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, node);
        self.methods.pop();
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.methods.push(node.sig.ident.to_string());
        syn::visit::visit_trait_item_fn(self, node);
        self.methods.pop();
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        if node.path().is_ident("allow")
            && let Ok(metas) = node.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::token::Comma>::parse_terminated,
            )
            && metas.iter().any(|meta| match meta {
                syn::Meta::Path(path) => path_text(path) == self.lint,
                _ => false,
            })
        {
            self.sites.push(Site {
                file: self.file.clone(),
                line: node.span().start().line,
                text: normalize_ws(&node.to_token_stream().to_string()),
                context: self.current(),
            });
        }
        syn::visit::visit_attribute(self, node);
    }
}
