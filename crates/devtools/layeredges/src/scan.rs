//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Per-top-level-module reference scan of the `p11scope` app crate,
//! resolved against the real Rust module tree.
//!
//! [`parse_tree`] builds the module tree from `mod` declarations only,
//! the way `rustc` does: conventional files (`foo.rs`, `foo/mod.rs`),
//! `#[path]` targets, and inline `mod name { ... }` bodies. Ownership and
//! `super::`/`self::` depth come from that tree, never from filesystem
//! prefixes. Then [`layer_edges`] counts crate-local references — `use`
//! leaves (terminal module leaves included) and qualified paths — per
//! `(from, to)` top-level-module pair.
//!
//! # Counting limitations (binding for readers of the ratchets)
//!
//! * Glob imports (`use crate::foo::*`) count as one reference site for
//!   `foo` at the `use` line. The scan does not resolve which names the
//!   glob brings in, so later bare uses of those names are not edges.
//! * Macro invocation paths (`foo::bar!(...)`) count as one reference site
//!   for `foo` at the invocation. Macro token streams are opaque to `syn`
//!   and are never descended into.
//! * `macro_rules!` definitions are skipped: the template body names paths
//!   that only become references where the macro expands.
//! * A leading segment that names both an extern crate and a top-level
//!   module counts as a module edge. No such collision exists in the app
//!   crate today; if one appears, qualify with `crate::`.
//! * `#[cfg]`-gated code (including `#[cfg(test)]`) is scanned like any
//!   other code for the layer ratchet: the ratchet covers the whole tree,
//!   not one build. (The hot-path checker excludes test code separately.)
//! * File-local module aliases (`use crate::high as h;`, then `h::T`)
//!   resolve through a per-file alias map built from the file's own `use`
//!   renames (fixpoint, so one chaining level works). A generic parameter
//!   or item sharing the alias name in head position is misattributed to
//!   the alias target; no such collision exists in the tree today.
//! * Calls and paths that resolve to several same-named crate items
//!   (overloaded method names, ambiguous heads) are invisible: only
//!   unambiguous resolutions count. Method dispatch is therefore covered
//!   only where the method name is unique in the crate.
//! * Counts are reference sites (one `use` leaf, one qualified path), not
//!   source lines.
//! * Nested `#[path]` modules resolve against their declaring module's
//!   directory (for inline modules that is the inline module's own
//!   directory, e.g. `mod tests` in `counter_reader.rs` owns
//!   `counter_reader/tests/`), and `include!` is not followed: its tokens
//!   are opaque like any macro invocation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use syn::visit::Visit as _;

use crate::LayeredgesError;

/// Pseudo-module that owns `src/lib.rs` and `src/main.rs`: the crate root.
pub const ROOT_MODULE: &str = "root";

/// The crate name as it appears in absolute paths inside `src/main.rs`.
pub(crate) const CRATE_NAME: &str = "p11scope";

/// One module in the tree. The root has depth 0 and owns the crate-root
/// files; top-level modules have depth 1.
#[derive(Debug, Clone)]
pub struct Node {
    /// Segment name (`""` for the root).
    pub name: String,
    /// Parent node id (the root is its own parent).
    pub parent: usize,
    /// Child name -> node id.
    pub children: BTreeMap<String, usize>,
    /// Implementing file, relative to the tree root (for inline modules,
    /// the enclosing file).
    pub file: PathBuf,
    /// True for `mod name { ... }`: no file of its own.
    pub inline: bool,
    /// Module directory for resolving child `mod` items, relative to the
    /// tree root. For `foo.rs` that is `foo/` beside the file, for
    /// `mod.rs` the file's own directory, for inline modules the parent
    /// directory extended by the inline names.
    pub dir: PathBuf,
    /// Tree depth (root 0).
    pub depth: usize,
    /// True under a `#[cfg(test)]` (or `#[test]`) declaration.
    pub cfg_test: bool,
    /// Owning top-level module name ([`ROOT_MODULE`] for the root).
    pub top: String,
}

/// The module tree plus the parsed files it was built from.
pub struct ParsedTree {
    /// All nodes; `nodes[root]` is the crate root.
    pub nodes: Vec<Node>,
    /// Crate-root node id.
    pub root: usize,
    /// Top-level module names, plus [`ROOT_MODULE`].
    pub tops: BTreeSet<String>,
    /// Tree-relative file -> parsed AST, shared by every consumer so the
    /// tree is parsed exactly once.
    pub files: BTreeMap<PathBuf, std::rc::Rc<syn::File>>,
    /// Extra crate-root files scanned under the root node (`src/main.rs`).
    pub root_extra_files: Vec<PathBuf>,
}

impl ParsedTree {
    /// Node file pairs to scan: every file-owning node, each scanned once
    /// under its owning node. The root's extra files (`src/main.rs`) scan
    /// under the root node.
    pub(crate) fn scan_units(&self) -> Vec<(PathBuf, usize)> {
        let mut seen = BTreeSet::new();
        let mut units = Vec::new();
        // Node creation order is deterministic, so this order is too.
        for (id, node) in self.nodes.iter().enumerate() {
            let is_owner = id == self.root || !node.inline;
            if is_owner && seen.insert((node.file.clone(), id)) {
                units.push((node.file.clone(), id));
            }
        }
        for extra in &self.root_extra_files {
            if seen.insert((extra.clone(), self.root)) {
                units.push((extra.clone(), self.root));
            }
        }
        units
    }

    /// Look up a child module by name; error when the source and the tree
    /// disagree (fail-closed: the tree is built from the same sources).
    pub fn child(&self, node: usize, name: &str) -> Result<usize, LayeredgesError> {
        self.nodes[node]
            .children
            .get(name)
            .copied()
            .ok_or_else(|| LayeredgesError::Spec {
                message: format!(
                    "module `{}` has no child `{name}` in the module tree",
                    self.mod_path(node)
                ),
            })
    }

    /// `a::b::c` display path of a node ("" for the root).
    pub fn mod_path(&self, node: usize) -> String {
        let mut parts = Vec::new();
        let mut id = node;
        while id != self.root {
            parts.push(self.nodes[id].name.clone());
            id = self.nodes[id].parent;
        }
        parts.reverse();
        parts.join("::")
    }
}

/// Parse the app crate rooted at `tree_root` (the directory holding `src/`)
/// and build its module tree.
///
/// Fails closed: an unparsable file, a missing or ambiguous module file, a
/// duplicate module name, or a `src/` file owned by no module is a
/// [`LayeredgesError`], never a silent skip.
pub fn parse_tree(tree_root: &Path) -> Result<ParsedTree, LayeredgesError> {
    let src_dir = tree_root.join("src");
    let mut files: BTreeMap<PathBuf, std::rc::Rc<syn::File>> = BTreeMap::new();

    let mut load = |rel: &Path| -> Result<std::rc::Rc<syn::File>, LayeredgesError> {
        if let Some(hit) = files.get(rel) {
            return Ok(hit.clone());
        }
        let abs = tree_root.join(rel);
        let text = std::fs::read_to_string(&abs).map_err(|e| LayeredgesError::Io {
            path: abs.clone(),
            message: e.to_string(),
        })?;
        let file: syn::File = syn::parse_file(&text).map_err(|e| LayeredgesError::Parse {
            file: rel.to_path_buf(),
            message: e.to_string(),
        })?;
        let rc = std::rc::Rc::new(file);
        files.insert(rel.to_path_buf(), rc.clone());
        Ok(rc)
    };

    let lib_rel = PathBuf::from("src/lib.rs");
    let main_rel = PathBuf::from("src/main.rs");
    if !tree_root.join(&lib_rel).is_file() {
        return Err(LayeredgesError::Spec {
            message: "tree has no src/lib.rs".to_string(),
        });
    }
    load(&lib_rel)?;
    // Root owns two files: the library root always, and the binary root
    // when it exists.
    let has_main = tree_root.join(&main_rel).is_file();
    if has_main {
        load(&main_rel)?;
    }

    let mut tree = ParsedTree {
        nodes: vec![Node {
            name: String::new(),
            parent: 0,
            children: BTreeMap::new(),
            file: lib_rel.clone(),
            inline: false,
            dir: PathBuf::from("src"),
            depth: 0,
            cfg_test: false,
            top: ROOT_MODULE.to_string(),
        }],
        root: 0,
        tops: BTreeSet::from([ROOT_MODULE.to_string()]),
        files: BTreeMap::new(),
        root_extra_files: if has_main {
            vec![main_rel.clone()]
        } else {
            vec![]
        },
    };

    let root_files: Vec<PathBuf> = if has_main {
        vec![lib_rel.clone(), main_rel.clone()]
    } else {
        vec![lib_rel.clone()]
    };

    // Expand every node once, in creation order (parents first).
    let mut next = 0;
    while next < tree.nodes.len() {
        let id = next;
        next += 1;
        let node = tree.nodes[id].clone();
        if node.inline {
            let enclosing = load(&node.file)?;
            let items = descend_inline(&enclosing, &node, &tree)?;
            expand_items(tree_root, &mut tree, id, &items)?;
        } else if id == tree.root {
            for rel in &root_files {
                let file = load(rel)?;
                expand_items(tree_root, &mut tree, id, &file.items)?;
            }
        } else {
            let file = load(&node.file)?;
            expand_items(tree_root, &mut tree, id, &file.items)?;
        }
    }

    // Every `src/**/*.rs` file must belong to the tree.
    let mut stack = vec![src_dir.clone()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| LayeredgesError::Io {
            path: dir.clone(),
            message: e.to_string(),
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| LayeredgesError::Io {
                path: dir.clone(),
                message: e.to_string(),
            })?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let rel = path
                    .strip_prefix(tree_root)
                    .map(|p| p.to_path_buf())
                    .map_err(|e| LayeredgesError::Spec {
                        message: format!("cannot relativize {}: {e}", path.display()),
                    })?;
                let owned = tree.nodes.iter().any(|n| !n.inline && n.file == rel)
                    || tree.root_extra_files.contains(&rel);
                if !owned {
                    return Err(LayeredgesError::Spec {
                        message: format!(
                            "file {} is owned by no module in the module tree",
                            rel.display()
                        ),
                    });
                }
            }
        }
    }

    tree.files = files;
    Ok(tree)
}

/// All inline bodies with one name among sibling items. Same-name inline
/// modules under disjoint `#[cfg]` merge: every body counts.
pub(crate) fn inline_bodies<'a>(items: &'a [syn::Item], name: &str) -> Vec<&'a Vec<syn::Item>> {
    items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Mod(m) if m.ident == name => m.content.as_ref().map(|(_, body)| body),
            _ => None,
        })
        .collect()
}

/// Items of an inline node: descend the enclosing file along the inline
/// name chain (node up to its file module), concatenating every same-name
/// body on the way (disjoint-`#[cfg]` duplicates merge).
fn descend_inline(
    enclosing: &syn::File,
    node: &Node,
    tree: &ParsedTree,
) -> Result<Vec<syn::Item>, LayeredgesError> {
    let mut chain = vec![node.name.clone()];
    let mut parent = node.parent;
    while tree.nodes[parent].inline {
        chain.push(tree.nodes[parent].name.clone());
        parent = tree.nodes[parent].parent;
    }
    chain.reverse();
    let mut levels: Vec<&[syn::Item]> = vec![&enclosing.items];
    for name in &chain {
        let mut next: Vec<&[syn::Item]> = Vec::new();
        for items in levels.drain(..) {
            next.extend(inline_bodies(items, name).iter().map(|b| b.as_slice()));
        }
        if next.is_empty() {
            return Err(LayeredgesError::Spec {
                message: format!("inline module `{name}` not found while expanding the tree"),
            });
        }
        levels = next;
    }
    Ok(levels.concat())
}

/// Expand the `mod` items of one module into child nodes.
fn expand_items(
    tree_root: &Path,
    tree: &mut ParsedTree,
    id: usize,
    items: &[syn::Item],
) -> Result<(), LayeredgesError> {
    for item in items {
        let syn::Item::Mod(item_mod) = item else {
            continue;
        };
        let name = item_mod.ident.to_string();
        if let Some(&existing) = tree.nodes[id].children.get(&name) {
            // `rustc` accepts same-name modules under disjoint `#[cfg]`
            // (the tree has one case: two inline `mod imp`). Inline bodies
            // merge (the scan covers all cfgs); anything involving files
            // stays an error, since one node owns one file.
            let both_inline = item_mod.content.is_some() && tree.nodes[existing].inline;
            if !both_inline {
                return Err(LayeredgesError::Spec {
                    message: format!(
                        "duplicate module `{name}` in {} involves files",
                        tree.mod_path(id)
                    ),
                });
            }
            continue;
        }
        let cfg_test = tree.nodes[id].cfg_test || attrs_are_test(&item_mod.attrs);
        if item_mod.content.is_some() {
            // Inline module: no file of its own; children resolve under
            // the parent directory extended by the inline name.
            let dir = tree.nodes[id].dir.join(&name);
            let child = Node {
                name: name.clone(),
                parent: id,
                children: BTreeMap::new(),
                file: tree.nodes[id].file.clone(),
                inline: true,
                dir,
                depth: tree.nodes[id].depth + 1,
                cfg_test,
                top: tree.nodes[id].top.clone(),
            };
            push_child(tree, id, name, child);
        } else if let Some(attr_path) = path_attr(&item_mod.attrs) {
            // `#[path]`: relative to the declaring module's directory for
            // inline modules, else relative to the declaring file's
            // directory (e.g. `mod tests` in `counter_reader.rs` owns
            // `counter_reader/tests/`, while `attach.rs` owns `src/attach/`
            // from `src/`).
            let base = if tree.nodes[id].inline {
                tree.nodes[id].dir.clone()
            } else {
                tree.nodes[id]
                    .file
                    .parent()
                    .unwrap_or(Path::new(""))
                    .to_path_buf()
            };
            let rel = base.join(attr_path);
            if !rel.extension().is_some_and(|e| e == "rs") {
                return Err(LayeredgesError::Spec {
                    message: format!(
                        "{}: #[path] target is not a Rust file: {}",
                        tree.mod_path(id),
                        rel.display()
                    ),
                });
            }
            if !tree_root.join(&rel).is_file() {
                return Err(LayeredgesError::Spec {
                    message: format!(
                        "{}: #[path] target does not exist: {}",
                        tree.mod_path(id),
                        rel.display()
                    ),
                });
            }
            push_child(
                tree,
                id,
                name.clone(),
                file_node(tree, id, name, rel, cfg_test),
            );
        } else {
            // Conventional lookup under the module directory.
            let dir = tree.nodes[id].dir.clone();
            let plain = dir.join(format!("{name}.rs"));
            let nested = dir.join(&name).join("mod.rs");
            let rel = match (
                tree_root.join(&plain).is_file(),
                tree_root.join(&nested).is_file(),
            ) {
                (true, false) => plain,
                (false, true) => nested,
                (false, false) => {
                    return Err(LayeredgesError::Spec {
                        message: format!(
                            "module `{name}` in {} has no file (no #[path], no {}, no {})",
                            tree.mod_path(id),
                            plain.display(),
                            nested.display()
                        ),
                    });
                }
                (true, true) => {
                    return Err(LayeredgesError::Spec {
                        message: format!(
                            "module `{name}` in {} is ambiguous ({} and {})",
                            tree.mod_path(id),
                            plain.display(),
                            nested.display()
                        ),
                    });
                }
            };
            push_child(
                tree,
                id,
                name.clone(),
                file_node(tree, id, name, rel, cfg_test),
            );
        }
    }
    Ok(())
}

/// A file-backed child node: `mod.rs` files own their own directory,
/// other files own the sibling directory named after their stem.
fn file_node(tree: &ParsedTree, parent: usize, name: String, rel: PathBuf, cfg_test: bool) -> Node {
    let file_name = rel
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dir = if file_name == "mod.rs" {
        rel.parent().unwrap_or(Path::new("")).to_path_buf()
    } else {
        let stem = rel
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        rel.parent().unwrap_or(Path::new("")).join(stem)
    };
    let top = if tree.nodes[parent].depth == 0 {
        name.clone()
    } else {
        tree.nodes[parent].top.clone()
    };
    Node {
        name,
        parent,
        children: BTreeMap::new(),
        file: rel,
        inline: false,
        dir,
        depth: tree.nodes[parent].depth + 1,
        cfg_test,
        top,
    }
}

fn push_child(tree: &mut ParsedTree, parent: usize, name: String, mut child: Node) {
    child.parent = parent;
    let id = tree.nodes.len();
    tree.nodes.push(child);
    tree.nodes[parent].children.insert(name.clone(), id);
    if tree.nodes[parent].depth == 0 {
        tree.tops.insert(name);
    }
}

/// The `#[path = "..."]` value on a `mod` item, if present.
fn path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    for attr in attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        if let syn::Meta::NameValue(nv) = &attr.meta
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
        {
            return Some(s.value());
        }
    }
    None
}

/// Result of [`parse_tree`] plus the raw module-level edge counts
/// (reference sites, self-edges excluded).
#[derive(Debug)]
pub struct TreeScan {
    /// Every top-level module (plus [`ROOT_MODULE`]).
    pub modules: BTreeSet<String>,
    /// `(from_module, to_module) -> reference sites`.
    pub edges: BTreeMap<(String, String), u64>,
    /// Rust files parsed.
    pub files_scanned: u64,
}

/// Scan the parsed tree and count crate-local references per
/// `(from, to)` top-level-module pair.
pub fn layer_edges(parsed: &ParsedTree) -> TreeScan {
    let modules = parsed.tops.clone();
    let mut edges: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut files_scanned = 0u64;
    for (rel, start) in parsed.scan_units() {
        let file = parsed.files.get(&rel).expect("scanned file is parsed");
        let aliases = collect_aliases(parsed, file, start);
        let mut refs = Vec::new();
        {
            let mut visitor = RefVisitor {
                parsed,
                node: start,
                aliases: &aliases,
                refs: &mut refs,
            };
            visitor.visit_file(file);
        }
        for target in refs {
            let from = parsed.nodes[start].top.clone();
            if target != from {
                *edges.entry((from, target)).or_insert(0) += 1;
            }
        }
        files_scanned += 1;
    }
    TreeScan {
        modules,
        edges,
        files_scanned,
    }
}

/// Scan the app crate rooted at `tree_root` and count references.
pub fn scan_tree(tree_root: &Path) -> Result<TreeScan, LayeredgesError> {
    let parsed = parse_tree(tree_root)?;
    Ok(layer_edges(&parsed))
}

/// File-local module aliases: `use <module-path> as alias;` maps the alias
/// to the target top-level module. Runs to a fixpoint so one chaining
/// level (`use h::T as u` after `use crate::high as h`) works; item
/// renames (`use foo::Bar as B`) map nothing.
fn collect_aliases(
    parsed: &ParsedTree,
    file: &syn::File,
    start: usize,
) -> BTreeMap<String, String> {
    let mut aliases: BTreeMap<String, String> = BTreeMap::new();
    for _ in 0..8 {
        let mut round = AliasVisitor {
            parsed,
            node: start,
            aliases: &aliases,
            fresh: BTreeMap::new(),
        };
        round.visit_file(file);
        if round.fresh.is_empty() {
            break;
        }
        for (alias, target) in round.fresh {
            aliases.entry(alias).or_insert(target);
        }
    }
    aliases
}

/// Count `dyn Trait` objects and explicit generic parameters in one file,
/// skipping `#[cfg(test)]`/`#[test]` items. `dyn_count` is the number of
/// `dyn Trait` type nodes; `generic_count` is the number of generic
/// parameters on any item. `impl Trait` in argument position counts as
/// neither (see crate docs).
pub fn count_hot_metrics(file: &syn::File) -> (u64, u64) {
    struct V {
        dyn_count: u64,
        generic_count: u64,
    }
    impl<'ast> syn::visit::Visit<'ast> for V {
        fn visit_type_trait_object(&mut self, node: &'ast syn::TypeTraitObject) {
            if node.dyn_token.is_some() {
                self.dyn_count += 1;
            }
            syn::visit::visit_type_trait_object(self, node);
        }
        fn visit_generic_param(&mut self, node: &'ast syn::GenericParam) {
            self.generic_count += 1;
            syn::visit::visit_generic_param(self, node);
        }
        fn visit_item(&mut self, node: &'ast syn::Item) {
            if item_is_test(node) {
                return;
            }
            syn::visit::visit_item(self, node);
        }
        fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
            if attrs_are_test(&node.attrs) {
                return;
            }
            syn::visit::visit_item_impl(self, node);
        }
    }
    let mut v = V {
        dyn_count: 0,
        generic_count: 0,
    };
    v.visit_file(file);
    (v.dyn_count, v.generic_count)
}

/// True for items (modules, functions, ...) carrying `#[cfg(test)]` or
/// `#[test]`.
pub fn item_is_test(item: &syn::Item) -> bool {
    attrs_are_test(match item {
        syn::Item::Const(i) => &i.attrs,
        syn::Item::Enum(i) => &i.attrs,
        syn::Item::ExternCrate(i) => &i.attrs,
        syn::Item::Fn(i) => &i.attrs,
        syn::Item::ForeignMod(i) => &i.attrs,
        syn::Item::Impl(i) => &i.attrs,
        syn::Item::Macro(i) => &i.attrs,
        syn::Item::Mod(i) => &i.attrs,
        syn::Item::Static(i) => &i.attrs,
        syn::Item::Struct(i) => &i.attrs,
        syn::Item::Trait(i) => &i.attrs,
        syn::Item::TraitAlias(i) => &i.attrs,
        syn::Item::Type(i) => &i.attrs,
        syn::Item::Union(i) => &i.attrs,
        syn::Item::Use(i) => &i.attrs,
        syn::Item::Verbatim(_) => return false,
        _ => return false,
    })
}

/// True for `#[cfg(test)]` (including `any`/`all`/`not` nesting) and bare
/// `#[test]`.
pub fn attrs_are_test(attrs: &[syn::Attribute]) -> bool {
    fn meta_has_test(meta: &syn::Meta) -> bool {
        match meta {
            syn::Meta::Path(p) => p.is_ident("test"),
            syn::Meta::List(list) if list.path.is_ident("cfg") => {
                match syn::parse2::<syn::Meta>(list.tokens.clone()) {
                    Ok(nested) => meta_has_test(&nested),
                    // `cfg(any(test, ...))` does not parse as one Meta;
                    // fall back to a token scan for the test predicate.
                    Err(_) => list.tokens.to_string().contains("test"),
                }
            }
            _ => false,
        }
    }
    attrs.iter().any(|attr| meta_has_test(&attr.meta))
}

struct AliasVisitor<'a> {
    parsed: &'a ParsedTree,
    node: usize,
    aliases: &'a BTreeMap<String, String>,
    fresh: BTreeMap<String, String>,
}

impl<'a> AliasVisitor<'a> {
    fn walk_use_tree(&mut self, node: usize, tree: &syn::UseTree, prefix: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.walk_use_tree(node, &p.tree, prefix);
                prefix.pop();
            }
            syn::UseTree::Name(n) => {
                let mut full = prefix.clone();
                full.push(n.ident.to_string());
                // `use <head> as ...` is a Rename; a bare Name imports an
                // item, never a module alias.
                let _ = (node, full);
            }
            syn::UseTree::Rename(r) => {
                let mut full = prefix.clone();
                full.push(r.ident.to_string());
                // Record the alias only when the full path names exactly
                // a module (`use <mod> as a`, `use crate::<mod> as a`).
                if let Some(target) = full_names_module(self.parsed, node, &full, self.aliases) {
                    self.fresh.entry(r.rename.to_string()).or_insert(target);
                }
            }
            syn::UseTree::Glob(_) => {}
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    self.walk_use_tree(node, item, prefix);
                }
            }
        }
    }
}

/// The full `use` path (prefix plus the renamed leaf) names exactly one
/// top-level module: `use <mod> as a` or `use crate::<mod> as a`, with the
/// head already substituted through known aliases. Longer paths name items
/// (`use crate::foo::Bar as B` is an item alias and maps nothing), and
/// `super::`/`self::` heads stay inside the owner module. Returns the
/// module name for the alias map.
fn full_names_module(
    parsed: &ParsedTree,
    node: usize,
    full: &[String],
    aliases: &BTreeMap<String, String>,
) -> Option<String> {
    let top = &parsed.nodes[node].top;
    let single = |name: &String| {
        if parsed.tops.contains(name) && name != top {
            Some(name.clone())
        } else {
            None
        }
    };
    let (head, rest) = full.split_first()?;
    if head == "crate" || head == CRATE_NAME {
        let [only] = rest else { return None };
        return single(only);
    }
    if head == "super" || head == "self" {
        return None;
    }
    if !rest.is_empty() {
        return None;
    }
    single(aliases.get(head).unwrap_or(head))
}

impl<'ast, 'a> syn::visit::Visit<'ast> for AliasVisitor<'a> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let name = node.ident.to_string();
        if node.content.is_some() {
            let Ok(child) = self.parsed.child(self.node, &name) else {
                return;
            };
            if !self.parsed.nodes[child].inline {
                return;
            }
            let saved = self.node;
            self.node = child;
            if let Some((_, items)) = &node.content {
                for item in items {
                    self.visit_item(item);
                }
            }
            self.node = saved;
        }
        // File children are scanned under their own node.
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut prefix = Vec::new();
        let current = self.node;
        self.walk_use_tree(current, &node.tree, &mut prefix);
    }
}

/// Reference visitor: `use` leaves (terminal module leaves included) and
/// qualified paths, resolved against the module tree.
struct RefVisitor<'a> {
    parsed: &'a ParsedTree,
    node: usize,
    aliases: &'a BTreeMap<String, String>,
    refs: &'a mut Vec<String>,
}

impl<'a> RefVisitor<'a> {
    fn resolve(&self, segments: &[String]) -> Option<String> {
        resolve_path(self.parsed, self.node, segments, self.aliases)
    }

    /// Walk a `use` tree with the segments collected so far; each leaf
    /// (`Name`, `Rename`, `Glob`) is one reference site resolved with its
    /// complete path, terminal module leaf included.
    fn walk_use_tree(&mut self, tree: &syn::UseTree, prefix: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.walk_use_tree(&p.tree, prefix);
                prefix.pop();
            }
            syn::UseTree::Name(n) => {
                prefix.push(n.ident.to_string());
                if let Some(target) = self.resolve(prefix) {
                    self.refs.push(target);
                }
                prefix.pop();
            }
            syn::UseTree::Rename(r) => {
                prefix.push(r.ident.to_string());
                if let Some(target) = self.resolve(prefix) {
                    self.refs.push(target);
                }
                prefix.pop();
            }
            syn::UseTree::Glob(_) => {
                if let Some(target) = self.resolve(prefix) {
                    self.refs.push(target);
                }
            }
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    self.walk_use_tree(item, prefix);
                }
            }
        }
    }
}

impl<'ast, 'a> syn::visit::Visit<'ast> for RefVisitor<'a> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let name = node.ident.to_string();
        if node.content.is_some() {
            let Ok(child) = self.parsed.child(self.node, &name) else {
                return;
            };
            if !self.parsed.nodes[child].inline {
                return;
            }
            let saved = self.node;
            self.node = child;
            if let Some((_, items)) = &node.content {
                for item in items {
                    self.visit_item(item);
                }
            }
            self.node = saved;
        }
        // File children are scanned under their own node.
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        // Consumed whole: the walker records one site per leaf with its
        // complete path, and the default recursion into the tree's paths
        // is skipped so a `use` line is never counted twice.
        let mut prefix = Vec::new();
        self.walk_use_tree(&node.tree, &mut prefix);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let segments: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
        if let Some(target) = self.resolve(&segments) {
            self.refs.push(target);
        }
        // Recurse: generic arguments may hide qualified paths
        // (`Vec<crate::foo::T>`).
        syn::visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // Invocation path only; the token stream is opaque.
        let segments: Vec<String> = node
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if let Some(target) = self.resolve(&segments) {
            self.refs.push(target);
        }
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        // `macro_rules!` definitions are templates, not references.
        if node.ident.is_none() {
            self.visit_macro(&node.mac);
        }
    }
}

/// Resolve a segment list from a module node to a target top-level module.
///
/// `super::` chains count against the tree depth (landing on the crate
/// root resolves from the root namespace; landing inside stays in the
/// owner module); `self::` at the crate root is `crate::`; `crate::` and
/// the binary crate name resolve from the root. File-local aliases apply
/// to plain heads. Anything else (unknown names, self-imports, internal
/// ancestors) is `None`.
fn resolve_path(
    parsed: &ParsedTree,
    node: usize,
    segments: &[String],
    aliases: &BTreeMap<String, String>,
) -> Option<String> {
    let depth = parsed.nodes[node].depth;
    let mut segs: &[String] = segments;
    // Relative base: `self` is the current module, each `super` pops one
    // tree level. Inside the owner module nothing can name another
    // top-level module; escaped above it (or plain absolute paths), the
    // rest resolves from the crate root.
    let from_root = if segs.first().is_some_and(|s| s == "self") {
        segs = &segs[1..];
        // `self::X` in the crate root (lib.rs/main.rs) is `crate::X`;
        // anywhere else it stays inside the owner module.
        depth == 0
    } else {
        let supers = segs.iter().take_while(|s| *s == "super").count();
        segs = &segs[supers..];
        // No `super`s: absolute lookup from the root. Exactly as many
        // as the tree depth: landed on the crate root. Fewer: still
        // inside the owner module. More: above the root, which `rustc`
        // rejects, so there is nothing to resolve.
        supers == 0 || supers == depth
    };
    if !from_root {
        return None;
    }
    let (head, rest) = segs.split_first()?;
    // File-local aliases apply to plain heads only, never past `crate::`.
    let owned;
    let target = if head == "crate" || head == CRATE_NAME {
        rest.first()?
    } else {
        owned = aliases.get(head).cloned().unwrap_or_else(|| head.clone());
        &owned
    };
    if target == "super" || target == "self" || target == "crate" {
        return None;
    }
    let top = &parsed.nodes[node].top;
    if parsed.tops.contains(target) && target != top {
        Some(target.clone())
    } else {
        None
    }
}
