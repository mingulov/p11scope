// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Public API listing with signatures, for seam tables.
//!
//! [`public_items`] walks the crate's `src` directory (or `crate_root`
//! itself when it holds no `src` subdirectory, or the single file when
//! `crate_root` is a file) and lists every unrestricted-`pub` item: top
//! level functions, types, constants, statics, traits, re-exports and
//! modules, `pub` methods and associated items of `impl` blocks, and the
//! methods of `pub` traits.
//!
//! Module paths and effective publicity come from a resolution index built
//! from `mod` declarations (including `#[path]`, first-wins for a file
//! included twice): a `pub` item in a file reached through a private `mod`
//! is not listed, and items in a `#[path]`-mapped file are reported under
//! the declared module name. Files outside the index (no crate root, or
//! orphan files no declaration reaches) fall back to file layout and are
//! assumed public. `#[macro_export]` macros always escape to the crate
//! root, whatever module defines them.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use proc_macro2::TokenStream;
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::{
    ArchError, clean_path, module_path_for, normalize_ws, path_attr_value, read_source,
    walk_rs_files,
};

/// Schema id written by the `api` CLI output.
pub const SCHEMA: &str = "p11scope-archcheck-api/1";

/// One public item with its signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiItem {
    /// Module-qualified path (`worker::Cache::insert`).
    pub path: String,
    /// `fn`, `struct`, `enum`, `union`, `const`, `static`, `type`,
    /// `trait`, `trait-alias`, `trait-method`, `method`, `assoc-const`,
    /// `assoc-type`, `mod`, `use`, `macro` or `extern-crate`.
    pub kind: String,
    /// The normalised signature (functions and methods) or declaration.
    pub signature: String,
    /// The file holding the item (display form).
    pub file: String,
    /// The 1-based line of the item.
    pub line: usize,
}

/// List the public items of the crate rooted at `crate_root`, sorted by
/// path.
pub fn public_items(crate_root: &Path) -> Result<Vec<ApiItem>, ArchError> {
    let (src_dir, single) = if crate_root.is_file() {
        (None, true)
    } else if crate_root.join("src").is_dir() {
        (Some(crate_root.join("src")), false)
    } else {
        (Some(crate_root.to_path_buf()), false)
    };
    let files = if single {
        vec![crate_root.to_path_buf()]
    } else {
        walk_rs_files(&src_dir.clone().unwrap_or_else(|| crate_root.to_path_buf()))?
    };
    let index = if single {
        HashMap::new()
    } else {
        let root = src_dir.clone().unwrap_or_else(|| crate_root.to_path_buf());
        index_modules(&root)?
    };
    let mut items = Vec::new();
    for file in &files {
        let text = read_source(file)?;
        let parsed = syn::parse_file(&text).map_err(|error| ArchError::Parse {
            file: file.display().to_string(),
            message: error.to_string(),
        })?;
        let (module, file_public) = if single {
            (String::new(), true)
        } else {
            let root = src_dir.clone().unwrap_or_else(|| crate_root.to_path_buf());
            match index.get(file) {
                Some(info) => (info.path.join("::"), info.public),
                // No crate root, or an orphan no declaration reaches:
                // file layout, assumed public.
                None => (module_path_for(&root, file), true),
            }
        };
        let mut stack = Vec::new();
        if !module.is_empty() {
            stack.push(ModFrame {
                name: module,
                public: file_public,
            });
        }
        let mut visitor = ApiVisitor {
            items: &mut items,
            file: file.display().to_string(),
            stack,
        };
        visitor.visit_file(&parsed);
    }
    items.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.kind.cmp(&right.kind))
    });
    Ok(items)
}

/// One indexed file: its declared module path and whether every `mod`
/// on the chain from the crate root is unrestricted `pub`.
#[derive(Debug, Clone)]
struct FileModule {
    path: Vec<String>,
    public: bool,
}

/// Index every file reachable from the crate root (`src/lib.rs`, else
/// `src/main.rs`) through `mod` declarations, following `#[path]`.
/// First-wins for a file included twice. Empty when there is no root.
fn index_modules(src: &Path) -> Result<HashMap<PathBuf, FileModule>, ArchError> {
    let mut index = HashMap::new();
    let root = if src.join("lib.rs").is_file() {
        src.join("lib.rs")
    } else if src.join("main.rs").is_file() {
        src.join("main.rs")
    } else {
        return Ok(index);
    };
    index_file(&root, Vec::new(), true, &mut index)?;
    Ok(index)
}

fn index_file(
    file: &Path,
    path: Vec<String>,
    public: bool,
    index: &mut HashMap<PathBuf, FileModule>,
) -> Result<(), ArchError> {
    if index.contains_key(file) {
        return Ok(());
    }
    index.insert(
        file.to_path_buf(),
        FileModule {
            path: path.clone(),
            public,
        },
    );
    let text = read_source(file)?;
    let parsed = syn::parse_file(&text).map_err(|error| ArchError::Parse {
        file: file.display().to_string(),
        message: error.to_string(),
    })?;
    let dir = children_dir(file);
    index_items(&parsed.items, &path, public, &dir, index)
}

fn index_items(
    items: &[syn::Item],
    path: &[String],
    public: bool,
    dir: &Path,
    index: &mut HashMap<PathBuf, FileModule>,
) -> Result<(), ArchError> {
    for item in items {
        let syn::Item::Mod(item_mod) = item else {
            continue;
        };
        let name = item_mod.ident.to_string();
        let item_public = public && is_public(&item_mod.vis);
        if let Some((_, content)) = &item_mod.content {
            let mut child_path = path.to_vec();
            child_path.push(name.clone());
            index_items(content, &child_path, item_public, &dir.join(&name), index)?;
            continue;
        }
        let target = match path_attr_value(&item_mod.attrs) {
            Some(mapped) => clean_path(&dir.join(&mapped)),
            None => {
                let sibling = dir.join(format!("{name}.rs"));
                if sibling.is_file() {
                    sibling
                } else {
                    dir.join(&name).join("mod.rs")
                }
            }
        };
        // A declaration without a file cannot compile; there is nothing
        // to index for it.
        if !target.is_file() {
            continue;
        }
        let mut child_path = path.to_vec();
        child_path.push(name);
        index_file(&target, child_path, item_public, index)?;
    }
    Ok(())
}

/// Directory holding a file's out-of-line children: the parent directory
/// for `mod.rs`/`lib.rs`/`main.rs`, else the sibling directory named for
/// the file stem.
fn children_dir(file: &Path) -> PathBuf {
    let parent = file.parent().unwrap_or(file).to_path_buf();
    match file.file_stem().and_then(|stem| stem.to_str()) {
        Some("mod" | "lib" | "main") => parent,
        Some(stem) => parent.join(stem),
        None => parent,
    }
}

struct ModFrame {
    name: String,
    /// Effective publicity: every enclosing module is `pub`.
    public: bool,
}

struct ApiVisitor<'a> {
    items: &'a mut Vec<ApiItem>,
    file: String,
    stack: Vec<ModFrame>,
}

impl ApiVisitor<'_> {
    fn prefix(&self) -> String {
        self.stack
            .iter()
            .map(|frame| frame.name.as_str())
            .collect::<Vec<_>>()
            .join("::")
    }

    fn effective_public(&self) -> bool {
        self.stack.iter().all(|frame| frame.public)
    }

    fn path(&self, name: &str) -> String {
        let prefix = self.prefix();
        if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}::{name}")
        }
    }

    fn record(&mut self, name: &str, kind: &str, signature: String, line: usize) {
        self.items.push(ApiItem {
            path: self.path(name),
            kind: kind.to_owned(),
            signature,
            file: self.file.clone(),
            line,
        });
    }

    /// Record an item at the crate root, whatever module defines it (for
    /// `#[macro_export]`, which always escapes its module).
    fn record_root(&mut self, name: &str, kind: &str, signature: String, line: usize) {
        self.items.push(ApiItem {
            path: name.to_owned(),
            kind: kind.to_owned(),
            signature,
            file: self.file.clone(),
            line,
        });
    }

    fn signature_of(tokens: &TokenStream) -> String {
        normalize_ws(&tokens.to_string())
    }
}

fn is_public(vis: &syn::Visibility) -> bool {
    matches!(vis, syn::Visibility::Public(_))
}

impl<'ast> Visit<'ast> for ApiVisitor<'_> {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        // No recursion into the body: nested items are not API.
        if is_public(&node.vis) && self.effective_public() {
            let signature = Self::signature_of(&node.sig.to_token_stream());
            let line = node.span().start().line;
            self.record(&node.sig.ident.to_string(), "fn", signature, line);
        }
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if is_public(&node.vis) && self.effective_public() {
            let signature = Self::signature_of(&node.to_token_stream());
            let line = node.span().start().line;
            self.record(&node.ident.to_string(), "struct", signature, line);
        }
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        if is_public(&node.vis) && self.effective_public() {
            let signature = Self::signature_of(&node.to_token_stream());
            let line = node.span().start().line;
            self.record(&node.ident.to_string(), "enum", signature, line);
        }
    }

    fn visit_item_union(&mut self, node: &'ast syn::ItemUnion) {
        if is_public(&node.vis) && self.effective_public() {
            let signature = Self::signature_of(&node.to_token_stream());
            let line = node.span().start().line;
            self.record(&node.ident.to_string(), "union", signature, line);
        }
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        if is_public(&node.vis) && self.effective_public() {
            let signature = Self::signature_of(&node.to_token_stream());
            let line = node.span().start().line;
            self.record(&node.ident.to_string(), "const", signature, line);
        }
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if is_public(&node.vis) && self.effective_public() {
            let signature = Self::signature_of(&node.to_token_stream());
            let line = node.span().start().line;
            self.record(&node.ident.to_string(), "static", signature, line);
        }
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        if is_public(&node.vis) && self.effective_public() {
            let signature = Self::signature_of(&node.to_token_stream());
            let line = node.span().start().line;
            self.record(&node.ident.to_string(), "type", signature, line);
        }
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        if is_public(&node.vis) && self.effective_public() {
            let signature = Self::signature_of(&node.to_token_stream());
            let line = node.span().start().line;
            let name = node.ident.to_string();
            self.record(&name, "trait", signature, line);
            for item in &node.items {
                if let syn::TraitItem::Fn(method) = item {
                    let signature = Self::signature_of(&method.sig.to_token_stream());
                    let line = method.span().start().line;
                    self.record(
                        &format!("{name}::{}", method.sig.ident),
                        "trait-method",
                        signature,
                        line,
                    );
                }
            }
        }
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        // No recursion into method bodies.
        if !self.effective_public() {
            return;
        }
        let owner = simple_name(&node.self_ty);
        for item in &node.items {
            match item {
                syn::ImplItem::Fn(method) => {
                    if is_public(&method.vis) {
                        let signature = Self::signature_of(&method.sig.to_token_stream());
                        let line = method.span().start().line;
                        self.record(
                            &format!("{owner}::{}", method.sig.ident),
                            "method",
                            signature,
                            line,
                        );
                    }
                }
                syn::ImplItem::Const(associated) => {
                    if is_public(&associated.vis) {
                        let signature = Self::signature_of(&associated.to_token_stream());
                        let line = associated.span().start().line;
                        self.record(
                            &format!("{owner}::{}", associated.ident),
                            "assoc-const",
                            signature,
                            line,
                        );
                    }
                }
                syn::ImplItem::Type(associated) => {
                    let signature = Self::signature_of(&associated.to_token_stream());
                    let line = associated.span().start().line;
                    self.record(
                        &format!("{owner}::{}", associated.ident),
                        "assoc-type",
                        signature,
                        line,
                    );
                }
                _ => {}
            }
        }
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if is_public(&node.vis) && self.effective_public() {
            let line = node.span().start().line;
            self.record(
                &node.ident.to_string(),
                "mod",
                format!("pub mod {}", node.ident),
                line,
            );
        }
        if let Some((_, content)) = &node.content {
            self.stack.push(ModFrame {
                name: node.ident.to_string(),
                public: is_public(&node.vis),
            });
            for item in content {
                self.visit_item(item);
            }
            self.stack.pop();
        }
    }

    fn visit_item_trait_alias(&mut self, node: &'ast syn::ItemTraitAlias) {
        if is_public(&node.vis) && self.effective_public() {
            let signature = Self::signature_of(&node.to_token_stream());
            let line = node.span().start().line;
            self.record(&node.ident.to_string(), "trait-alias", signature, line);
        }
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if is_public(&node.vis) && self.effective_public() {
            let signature = Self::signature_of(&node.to_token_stream());
            let line = node.span().start().line;
            for name in use_leaf_names(&node.tree) {
                self.record(&name, "use", signature.clone(), line);
            }
        }
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        // Only `#[macro_export]` macros escape their module, and they
        // land at the crate root whatever module defines them.
        let exported = node
            .attrs
            .iter()
            .any(|attr| attr.path().is_ident("macro_export"));
        if exported {
            let name = node
                .ident
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "macro".to_owned());
            let signature = Self::signature_of(&node.to_token_stream());
            let line = node.span().start().line;
            self.record_root(&name, "macro", signature, line);
        }
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        if is_public(&node.vis) && self.effective_public() {
            let name = node
                .rename
                .as_ref()
                .map(|(_, renamed)| renamed.to_string())
                .unwrap_or_else(|| node.ident.to_string());
            let signature = Self::signature_of(&node.to_token_stream());
            let line = node.span().start().line;
            self.record(&name, "extern-crate", signature, line);
        }
    }
}

/// One display name per `pub use` leaf: the imported (or renamed)
/// ident, or the glob target. Every leaf is listed so a grouped
/// re-export never hides a name.
fn use_leaf_names(tree: &syn::UseTree) -> Vec<String> {
    let mut out = Vec::new();
    collect_use_leaves(tree, &mut Vec::new(), &mut out);
    out
}

fn collect_use_leaves(tree: &syn::UseTree, prefix: &mut Vec<String>, out: &mut Vec<String>) {
    match tree {
        syn::UseTree::Name(name) => out.push(name.ident.to_string()),
        syn::UseTree::Rename(rename) => out.push(rename.rename.to_string()),
        syn::UseTree::Glob(_) => {
            prefix.push("*".to_owned());
            out.push(prefix.join("::"));
            prefix.pop();
        }
        syn::UseTree::Path(path) => {
            prefix.push(path.ident.to_string());
            collect_use_leaves(&path.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Group(group) => {
            for tree in &group.items {
                collect_use_leaves(tree, prefix, out);
            }
        }
    }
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
