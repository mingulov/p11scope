//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! File-backed `mod` discovery shared by the cutscan binary and the
//! split-sources test helper (which includes this file via `#[path]`).
//! syn-based, so multi-line attributes resolve exactly as rustc sees
//! them. Anything unresolvable fails closed. Deliberate pilot subset:
//! positions needing module-path ownership state or macro expansion
//! are refused with typed errors (never a guess, never a silent skip):
//! file-backed declarations inside inline modules or blocks, `#[path]`
//! on an inline module, macro definitions mentioning `mod`, any
//! item-position macro invocation, any other macro invocation mentioning
//! `mod` or invoking `include!`. The shared v073-readers resolver will
//! handle the general case.

use serde::Serialize;
use syn::spanned::Spanned;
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
/// Only top-level (file-relative) declarations are reported: anything
/// needing module-path ownership state or macro expansion is refused
/// with a typed error instead (inline-nested declarations, block-nested
/// declarations without `#[path]`, `#[path]` on an inline module,
/// macro definitions or invocations mentioning `mod`, any item-position
/// macro invocation, any `include!`). Anything else unresolvable fails
/// closed. A block-nested declaration WITH `#[path]` resolves by plain
/// file-directory join exactly like a top-level one (rustc ground truth,
/// probed at introduction time), so it stays resolvable.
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
    block_depth: u32,
}

impl<'ast> syn::visit::Visit<'ast> for ModCollector {
    fn visit_block(&mut self, node: &'ast syn::Block) {
        if self.error.is_some() {
            return;
        }
        self.block_depth += 1;
        syn::visit::visit_block(self, node);
        self.block_depth -= 1;
    }

    fn visit_item(&mut self, node: &'ast syn::Item) {
        if self.error.is_some() {
            return;
        }
        // syn could not parse this item: it could hide anything,
        // including module declarations. Refuse outright.
        if let syn::Item::Verbatim(tokens) = node {
            let line = tokens
                .clone()
                .into_iter()
                .next()
                .map(|first| first.span().start().line)
                .unwrap_or(0);
            self.error = Some(format!(
                "line {line}: verbatim-item: unparsed item is outside the pilot reader subset"
            ));
            return;
        }
        syn::visit::visit_item(self, node);
    }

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
                Ok(path) => {
                    // rustc rejects a file-backed `mod` inside a block
                    // unless it carries `#[path]` (probed ground truth),
                    // so resolving one would model uncompilable code.
                    if path.is_none() && self.block_depth > 0 {
                        self.error = Some(format!(
                            "line {line}: block-child: `mod {}` inside a block without `#[path]` is outside the pilot reader subset",
                            node.ident
                        ));
                        return;
                    }
                    self.decls.push(ModDecl {
                        name: node.ident.to_string(),
                        path,
                        line: line as u32,
                    });
                }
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

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if self.error.is_some() {
            return;
        }
        // Macro tokens are opaque: no recursion into them. A macro
        // definition mentioning `mod` could expand to module
        // declarations at use sites; any other item-position invocation
        // could expand to anything, including modules.
        if node.mac.path.is_ident("macro_rules") {
            if let Some(line) = mod_token_line(&node.mac.tokens) {
                self.error = Some(format!(
                    "line {line}: macro-def-mod: `mod` inside a `macro_rules!` definition is outside the pilot reader subset"
                ));
            }
            return;
        }
        let line = node.mac.path.span().start().line;
        self.error = Some(format!(
            "line {line}: item-invoke: item-position macro invocation is outside the pilot reader subset"
        ));
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if self.error.is_some() {
            return;
        }
        // Statement/expression-position invocation: refuse file inclusion
        // by name and anything mentioning `mod` (an expansion with a
        // `#[path]` module would be a compiled file we cannot see).
        // Macro tokens are opaque: no recursion into them.
        if node
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "include")
        {
            let line = node.path.span().start().line;
            self.error = Some(format!(
                "line {line}: include: `include!` is outside the pilot reader subset"
            ));
            return;
        }
        if let Some(line) = mod_token_line(&node.tokens) {
            self.error = Some(format!(
                "line {line}: invoke-mod: `mod` inside a macro invocation is outside the pilot reader subset"
            ));
        }
    }
}

/// 1-based line of the first `mod` keyword token in a token stream, if
/// any. Comments and string literals are single opaque tokens, so they
/// can never match; `r#mod` spells `r#mod`, not `mod`.
fn mod_token_line(tokens: &proc_macro2::TokenStream) -> Option<usize> {
    for token in tokens.clone() {
        match token {
            proc_macro2::TokenTree::Group(group) => {
                if let Some(line) = mod_token_line(&group.stream()) {
                    return Some(line);
                }
            }
            proc_macro2::TokenTree::Ident(ident) if ident == "mod" => {
                return Some(ident.span().start().line);
            }
            _ => {}
        }
    }
    None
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
