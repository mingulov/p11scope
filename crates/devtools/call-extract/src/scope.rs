//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Single-file name resolution for call paths.
//!
//! Tracks `use` aliases (including nested groups, renames, block-level
//! imports, and globs), local modules, and same-file items along the
//! scope chain. Resolution is order-aware: an import or binding only
//! applies to calls after its line within its scope. Anything that
//! cannot be resolved exactly is reported as ambiguous or unresolved
//! so the checker fails closed instead of guessing.

use std::collections::{HashMap, HashSet};

/// One import: ident bound to canonical segments. Imports apply to
/// their whole scope regardless of line order (items hoist); only
/// scope nesting restricts them.
#[derive(Debug, Clone)]
struct Import {
    target: Vec<String>,
}

/// One lexical scope: module, function body, or block.
#[derive(Debug, Default)]
struct Scope {
    /// ident -> imports (several = cfg-exclusive or duplicate).
    aliases: HashMap<String, Vec<Import>>,
    /// Glob bases (`use a::*`).
    globs: Vec<Vec<String>>,
    /// Local module names (`mod foo`).
    mods: HashSet<String>,
    /// Same-file item names visible in this module scope.
    items: HashSet<String>,
    /// Binding idents with visibility-start positions (line, col).
    /// Positions are exact per construct (see the walker).
    bound: HashMap<String, Vec<(usize, usize)>>,
}

/// How a callee path resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    /// Canonical segments (aliases expanded).
    Path(Vec<String>),
    /// Shadowed by a same-or-outer-scope binding before the call.
    Shadowed,
    /// Several imports, or a binding plus an import, or a glob.
    Ambiguous,
    /// No import, item, or scope explains the root.
    Unresolved,
}

/// Scope chain plus per-file item index.
pub struct Resolver {
    scopes: Vec<Scope>,
}

impl Resolver {
    pub fn new() -> Self {
        Self {
            scopes: vec![Scope::default()],
        }
    }

    /// Enter a nested scope (module or fn body).
    pub fn push(&mut self) {
        self.scopes.push(Scope::default());
    }

    pub fn pop(&mut self) {
        self.scopes.pop();
    }

    fn current(&mut self) -> &mut Scope {
        self.scopes.last_mut().expect("scope stack")
    }

    /// Record `use` aliases from one item into the current scope.
    pub fn record_use(&mut self, item: &syn::ItemUse) {
        let mut base = Vec::new();
        let mut found_aliases: Vec<(String, Vec<String>)> = Vec::new();
        let mut found_globs: Vec<Vec<String>> = Vec::new();
        Self::flatten_use(
            &item.tree,
            &mut base,
            &mut |ident, target| {
                found_aliases.push((ident, target));
            },
            &mut |glob| {
                found_globs.push(glob);
            },
        );
        let scope = self.current();
        for (ident, target) in found_aliases {
            let entry = scope.aliases.entry(ident).or_default();
            // Identical re-recording (pre-collect plus walk) is a no-op;
            // distinct targets stay ambiguous (cfg-exclusive pairs).
            if !entry.iter().any(|import| import.target == target) {
                entry.push(Import { target });
            }
        }
        for glob in found_globs {
            if !scope.globs.contains(&glob) {
                scope.globs.push(glob);
            }
        }
    }

    fn flatten_use(
        tree: &syn::UseTree,
        base: &mut Vec<String>,
        alias: &mut impl FnMut(String, Vec<String>),
        glob: &mut impl FnMut(Vec<String>),
    ) {
        match tree {
            syn::UseTree::Path(path) => {
                base.push(path.ident.to_string());
                Self::flatten_use(&path.tree, base, alias, glob);
                base.pop();
            }
            syn::UseTree::Name(name) => {
                let mut target = base.clone();
                target.push(name.ident.to_string());
                alias(name.ident.to_string(), target);
            }
            syn::UseTree::Rename(rename) => {
                let mut target = base.clone();
                target.push(rename.ident.to_string());
                alias(rename.rename.to_string(), target);
            }
            syn::UseTree::Glob(_) => {
                glob(base.clone());
            }
            syn::UseTree::Group(group) => {
                for tree in &group.items {
                    Self::flatten_use(tree, base, alias, glob);
                }
            }
        }
    }

    pub fn record_mod(&mut self, name: &str) {
        self.current().mods.insert(name.to_string());
    }

    pub fn record_item(&mut self, name: &str) {
        self.current().items.insert(name.to_string());
    }

    pub fn record_bound(&mut self, name: &str, pos: (usize, usize)) {
        self.current()
            .bound
            .entry(name.to_string())
            .or_default()
            .push(pos);
    }

    /// Imports of `ident`, innermost scope outward. Inner scopes
    /// shadow outer ones; order within a scope is irrelevant.
    fn imports_of(&self, ident: &str) -> Vec<Vec<String>> {
        for scope in self.scopes.iter().rev() {
            if let Some(list) = scope.aliases.get(ident) {
                return list.iter().map(|import| import.target.clone()).collect();
            }
        }
        Vec::new()
    }

    fn has_glob(&self) -> bool {
        self.scopes.iter().any(|scope| !scope.globs.is_empty())
    }

    fn has_mod(&self, ident: &str) -> bool {
        self.scopes.iter().any(|scope| scope.mods.contains(ident))
    }

    fn has_item(&self, ident: &str) -> bool {
        self.scopes.iter().any(|scope| scope.items.contains(ident))
    }

    fn bound_before(&self, ident: &str, pos: (usize, usize)) -> bool {
        self.scopes.iter().rev().any(|scope| {
            scope
                .bound
                .get(ident)
                .is_some_and(|ls| ls.iter().any(|&p| p < pos))
        })
    }

    /// Resolve path segments at a call at `pos`.
    pub fn resolve(&self, segments: &[String], pos: (usize, usize)) -> Resolved {
        if segments.is_empty() {
            return Resolved::Unresolved;
        }
        let root = &segments[0];
        if root == "crate" || root == "self" || root == "super" || root == "Self" {
            return Resolved::Path(segments.to_vec());
        }
        if ["std", "core", "alloc", "libc", "nix"].contains(&root.as_str()) {
            return Resolved::Path(segments.to_vec());
        }
        if segments.len() == 1 {
            let shadowed = self.bound_before(root, pos);
            let imports = self.imports_of(root);
            // Function scope is flat and line-ordered, so a textual
            // shadow may be out of scope at the call; with an import
            // or a glob in scope the call could still resolve through
            // it. Genuine shadowing (no import, no glob) is local.
            if shadowed && (!imports.is_empty() || self.has_glob()) {
                return Resolved::Ambiguous;
            }
            if shadowed {
                return Resolved::Shadowed;
            }
            if imports.len() == 1 {
                return Resolved::Path(imports[0].clone());
            }
            if imports.len() > 1 {
                return Resolved::Ambiguous;
            }
            if self.has_item(root) {
                return Resolved::Path(vec![root.clone()]);
            }
            if self.has_glob() {
                return Resolved::Ambiguous;
            }
            return Resolved::Unresolved;
        }
        let imports = self.imports_of(root);
        if imports.len() == 1 {
            let mut full = imports[0].clone();
            full.extend(segments[1..].iter().cloned());
            return Resolved::Path(full);
        }
        if imports.len() > 1 {
            return Resolved::Ambiguous;
        }
        if self.has_mod(root) || self.has_item(root) {
            return Resolved::Path(segments.to_vec());
        }
        Resolved::Unresolved
    }
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}
