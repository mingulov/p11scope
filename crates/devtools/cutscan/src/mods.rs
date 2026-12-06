//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! File-backed `mod` discovery shared by the cutscan binary and the
//! split-sources test helper (which includes this file via `#[path]`).
//! syn-based, so multi-line attributes resolve exactly as rustc sees
//! them. Anything unresolvable fails closed. Deliberate pilot subset:
//! file-backed declarations inside inline modules need rustc's logical
//! module-path ownership state, which this reader does not implement,
//! so they are refused (typed error), never resolved by file position.
//! The shared v073-readers resolver will handle the general case.

use serde::Serialize;
use syn::visit::Visit;

/// A file-backed `mod` declaration found anywhere in a file: its name,
/// its optional `#[path]` value, and its 1-based declaration line.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ModDecl {
    pub name: String,
    pub path: Option<String>,
    pub line: u32,
}

/// Every file-backed `mod` declaration in source text, in order.
/// Only top-level (file-relative) declarations are reported: a
/// file-backed declaration inside an inline module, or a `#[path]` on
/// an inline module itself, is refused with a typed error, since
/// resolving it needs module-path ownership state this pilot reader
/// deliberately lacks. Anything else unresolvable fails closed; macro
/// bodies are opaque to a static parse and are therefore invisible
/// here by design.
pub fn mods_of_source(text: &str) -> Result<Vec<ModDecl>, String> {
    let file: syn::File =
        syn::parse_file(text).map_err(|error| format!("cannot parse: {error}"))?;
    let mut collector = ModCollector::default();
    collector.visit_file(&file);
    collector.error.map(Err).unwrap_or(Ok(collector.decls))
}

#[derive(Default)]
struct ModCollector {
    decls: Vec<ModDecl>,
    error: Option<String>,
    inline_stack: Vec<String>,
}

impl<'ast> syn::visit::Visit<'ast> for ModCollector {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if self.error.is_some() {
            return;
        }
        let line = node.mod_token.span.start().line;
        if node.content.is_none() {
            if let Some(outer) = self.inline_stack.last() {
                self.error = Some(format!(
                    "line {line}: inline-child: `mod {}` inside inline `mod {outer}` is outside the pilot reader subset",
                    node.ident
                ));
                return;
            }
            match mod_path_of(node) {
                Ok(path) => self.decls.push(ModDecl {
                    name: node.ident.to_string(),
                    path,
                    line: line as u32,
                }),
                Err(message) => {
                    self.error = Some(format!("line {line}: {message}"));
                    return;
                }
            }
        } else {
            match mod_path_of(node) {
                Ok(None) => {}
                Ok(Some(_)) => {
                    self.error = Some(format!(
                        "line {line}: inline-path: `#[path]` on inline `mod {}` is outside the pilot reader subset",
                        node.ident
                    ));
                    return;
                }
                Err(message) => {
                    self.error = Some(format!("line {line}: {message}"));
                    return;
                }
            }
        }
        if node.content.is_some() {
            self.inline_stack.push(node.ident.to_string());
        }
        syn::visit::visit_item_mod(self, node);
        if node.content.is_some() {
            self.inline_stack.pop();
        }
    }
}

/// The `#[path]` value of a `mod` declaration, if any. A non-literal
/// value, a doubled value, or a `path =` assignment hiding in any
/// other attribute (such as `cfg_attr`) is an error, never a guess.
fn mod_path_of(node: &syn::ItemMod) -> Result<Option<String>, String> {
    let mut found = None;
    for attr in &node.attrs {
        if attr.path().is_ident("path") {
            let syn::Meta::NameValue(named) = &attr.meta else {
                return Err("#[path] without a value".to_string());
            };
            let syn::Expr::Lit(literal) = &named.value else {
                return Err("#[path] value is not a literal".to_string());
            };
            let syn::Lit::Str(text) = &literal.lit else {
                return Err("#[path] value is not a string literal".to_string());
            };
            if text.value().is_empty() {
                return Err("empty #[path] value".to_string());
            }
            if found.replace(text.value()).is_some() {
                return Err("two #[path] values on one `mod`".to_string());
            }
        } else if attr_may_carry_path(attr) {
            return Err(
                "unsupported path form in a non-#[path] attribute (cfg_attr path?)".to_string(),
            );
        }
    }
    Ok(found)
}

/// True when an attribute other than plain `#[path]` may still carry
/// a path assignment rustc would honor: a `path = ...` nested meta at
/// any depth (the `cfg_attr` shape). Anything that does not parse as
/// nested meta cannot be one, so unparseable contents are ignored.
fn attr_may_carry_path(attr: &syn::Attribute) -> bool {
    let mut found = false;
    let _ = attr.parse_nested_meta(|meta| {
        check_nested_meta(&meta, &mut found);
        Ok(())
    });
    found
}

fn check_nested_meta(meta: &syn::meta::ParseNestedMeta<'_>, found: &mut bool) {
    if meta.path.is_ident("path") && meta.value().is_ok() {
        *found = true;
    }
    let _ = meta.parse_nested_meta(|inner| {
        check_nested_meta(&inner, found);
        Ok(())
    });
}
