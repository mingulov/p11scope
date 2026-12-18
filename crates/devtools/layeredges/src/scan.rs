//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Per-top-level-module reference scan of the `p11scope` app crate.
//!
//! [`scan_tree`] parses `src/lib.rs` for the module list, attributes every
//! `src/**/*.rs` file to exactly one top-level module (a `lib.rs`-level
//! `#[path]` target wins over the directory prefix), then counts crate-local
//! references — `use` leaves and qualified paths whose resolved head is a
//! top-level module — per `(from, to)` module pair. See the crate docs for
//! the counting limitations.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use syn::visit::Visit as _;

use crate::LayeredgesError;

/// Pseudo-module that owns `src/lib.rs` and `src/main.rs`: the crate root.
pub const ROOT_MODULE: &str = "root";

/// The crate name as it appears in absolute paths inside `src/main.rs`.
const CRATE_NAME: &str = "p11scope";

/// Result of [`scan_tree`]: the module inventory and the raw module-level
/// edge counts (reference sites, self-edges excluded).
#[derive(Debug)]
pub struct TreeScan {
    /// Every top-level module (plus [`ROOT_MODULE`]) with its declaring
    /// file relative to the tree root (`src/lib.rs` for `root`).
    pub modules: BTreeMap<String, PathBuf>,
    /// `(from_module, to_module) -> reference sites`.
    pub edges: BTreeMap<(String, String), u64>,
    /// Rust files parsed (including `#[path]`-followed files outside
    /// `src/`).
    pub files_scanned: u64,
}

/// Scan the app crate rooted at `tree_root` (the directory holding `src/`).
///
/// Fails closed: an unknown file owner, a missing module file, an
/// unparsable file or an inconsistent module map is a [`LayeredgesError`],
/// never a silent skip.
pub fn scan_tree(tree_root: &Path) -> Result<TreeScan, LayeredgesError> {
    let src_dir = tree_root.join("src");
    let lib_rs = src_dir.join("lib.rs");
    let lib_text = read_file(&lib_rs)?;
    let lib_file = parse_rust(&lib_rs, &lib_text, tree_root)?;

    // 1. Module inventory from `src/lib.rs`: `mod name;` with an optional
    // `#[path]`; the file must exist.
    let mut modules: BTreeMap<String, PathBuf> = BTreeMap::new();
    modules.insert(ROOT_MODULE.to_string(), PathBuf::from("src/lib.rs"));
    for item in &lib_file.items {
        let syn::Item::Mod(item_mod) = item else {
            continue;
        };
        let name = item_mod.ident.to_string();
        if modules
            .insert(name.clone(), module_file(&src_dir, item_mod)?)
            .is_some()
        {
            return Err(LayeredgesError::Spec {
                message: format!("src/lib.rs declares module `{name}` twice"),
            });
        }
    }

    // 2. `#[path]` targets win over the directory prefix: map each target
    // file (relative to the tree root) to its declaring module.
    let mut path_targets: BTreeMap<PathBuf, String> = BTreeMap::new();
    for (module, rel) in &modules {
        if module == ROOT_MODULE {
            continue;
        }
        let abs = tree_root.join(rel);
        if let Some(parent) = abs.parent() {
            let text = read_file(&abs)?;
            let file = parse_rust(&abs, &text, tree_root)?;
            collect_path_targets(&file, parent, tree_root, module, &mut path_targets)?;
        }
    }

    // 3. Attribute every `src/**/*.rs` file to one top-level module.
    let mut owned: BTreeMap<PathBuf, String> = BTreeMap::new();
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
                    .map_err(|e| LayeredgesError::Spec {
                        message: format!("cannot relativize {}: {e}", path.display()),
                    })?
                    .to_path_buf();
                let owner = owner_of(&rel, &modules, &path_targets)?;
                if owned.insert(rel, owner).is_some() {
                    // Unreachable: a filesystem walk visits each file once.
                    return Err(LayeredgesError::Spec {
                        message: format!("file visited twice: {}", path.display()),
                    });
                }
            }
        }
    }

    // 4. Parse each owned file (following nested `#[path]` modules, which
    // keep the declaring file's owner) and count references.
    let module_names: BTreeSet<String> = modules.keys().cloned().collect();
    let mut edges: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
    let mut files_scanned = 0u64;
    for (rel, owner) in &owned {
        let anchor = modules.get(owner).expect("owner is a declared module");
        let depth = module_depth(rel, anchor);
        files_scanned += scan_file(
            tree_root,
            rel,
            owner,
            depth,
            &module_names,
            &mut edges,
            &mut visited,
        )?;
    }

    Ok(TreeScan {
        modules,
        edges,
        files_scanned,
    })
}

/// Count `dyn Trait` objects and explicit generic parameters in one file.
///
/// `dyn_count` is the number of `dyn Trait` type nodes; `generic_count` is
/// the number of generic parameters (`<T, 'a, const N: ...>`) on any item.
/// `impl Trait` in argument position counts as neither (see crate docs).
pub fn count_hot_metrics(tree_root: &Path, rel: &Path) -> Result<(u64, u64), LayeredgesError> {
    let abs = tree_root.join(rel);
    let text = read_file(&abs)?;
    let file = parse_rust(&abs, &text, tree_root)?;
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
    }
    let mut v = V {
        dyn_count: 0,
        generic_count: 0,
    };
    v.visit_file(&file);
    Ok((v.dyn_count, v.generic_count))
}

fn read_file(path: &Path) -> Result<String, LayeredgesError> {
    std::fs::read_to_string(path).map_err(|e| LayeredgesError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })
}

fn parse_rust(abs: &Path, text: &str, tree_root: &Path) -> Result<syn::File, LayeredgesError> {
    syn::parse_file(text).map_err(|e| LayeredgesError::Parse {
        file: abs.strip_prefix(tree_root).unwrap_or(abs).to_path_buf(),
        message: e.to_string(),
    })
}

/// Resolve a `src/lib.rs` `mod` item to its file, relative to the tree
/// root. `#[path]` is relative to `src/`; otherwise `name.rs`, then
/// `name/mod.rs`. Missing files are an error, never a skip.
fn module_file(src_dir: &Path, item: &syn::ItemMod) -> Result<PathBuf, LayeredgesError> {
    let name = item.ident.to_string();
    if item.content.is_some() {
        // `mod name { ... }` inline in lib.rs: no separate file; the body
        // is scanned as part of the crate root.
        return Ok(PathBuf::from("src/lib.rs"));
    }
    if let Some(attr_path) = path_attr(&item.attrs) {
        let rel = PathBuf::from("src").join(attr_path);
        return Ok(rel);
    }
    for candidate in [
        src_dir.join(format!("{name}.rs")),
        src_dir.join(&name).join("mod.rs"),
    ] {
        if candidate.is_file() {
            return Ok(PathBuf::from("src").join(
                candidate
                    .strip_prefix(src_dir)
                    .expect("candidate is under src"),
            ));
        }
    }
    Err(LayeredgesError::Spec {
        message: format!(
            "module `{name}` in src/lib.rs has no file (no #[path], no src/{name}.rs, no src/{name}/mod.rs)"
        ),
    })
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

/// Map `#[path]`-declared nested modules to their declaring top-level
/// module. Only direct `mod` items of the file are collected here; deeper
/// nesting is followed during [`scan_file`].
fn collect_path_targets(
    file: &syn::File,
    file_parent: &Path,
    tree_root: &Path,
    owner: &str,
    out: &mut BTreeMap<PathBuf, String>,
) -> Result<(), LayeredgesError> {
    for item in &file.items {
        let syn::Item::Mod(item_mod) = item else {
            continue;
        };
        if item_mod.content.is_some() {
            continue;
        }
        let Some(attr_path) = path_attr(&item_mod.attrs) else {
            continue;
        };
        let target = file_parent.join(attr_path);
        let rel = target
            .strip_prefix(tree_root)
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|_| target.clone());
        out.insert(rel, owner.to_string());
    }
    Ok(())
}

/// Attribute one `src/`-relative file to its top-level module.
fn owner_of(
    rel: &Path,
    modules: &BTreeMap<String, PathBuf>,
    path_targets: &BTreeMap<PathBuf, String>,
) -> Result<String, LayeredgesError> {
    if rel == Path::new("src/lib.rs") || rel == Path::new("src/main.rs") {
        return Ok(ROOT_MODULE.to_string());
    }
    if let Some(owner) = path_targets.get(rel) {
        return Ok(owner.clone());
    }
    let top = rel.strip_prefix("src").map_err(|e| LayeredgesError::Spec {
        message: format!("file {} is not under src/: {e}", rel.display()),
    })?;
    let mut components = top.components();
    let first = components.next().ok_or_else(|| LayeredgesError::Spec {
        message: format!("file {} has no top component", rel.display()),
    })?;
    let first = first.as_os_str().to_string_lossy().to_string();
    // `foo.rs` -> `foo`; `foo/...` -> `foo`.
    let owner = first.strip_suffix(".rs").unwrap_or(&first).to_string();
    if !modules.contains_key(&owner) {
        return Err(LayeredgesError::Spec {
            message: format!(
                "file {} belongs to undeclared top-level module `{owner}`",
                rel.display()
            ),
        });
    }
    Ok(owner)
}

/// Depth of a file below its top-level module's anchor (the declaring
/// file from `src/lib.rs`): the anchor itself is 0 (its `super` is the
/// crate root), each level below adds one.
fn module_depth(rel: &Path, anchor: &Path) -> usize {
    let anchor_dir = anchor.parent().unwrap_or(Path::new(""));
    match rel.strip_prefix(anchor_dir) {
        Ok(rest) => rest.components().count().saturating_sub(1),
        // Outside the anchor directory (a `#[path]` target outside `src/`):
        // the file is a child module of its declarer; the caller passes
        // the declarer's depth plus one, so this is unreachable here.
        Err(_) => 1,
    }
}

/// Parse one owned file and count its crate-local references into `edges`.
/// Nested `#[path]` modules resolve against the declaring file's directory
/// and are scanned with the same owner at depth + 1 (guarded by `visited`);
/// returns the number of files parsed (the file itself plus newly followed
/// targets).
fn scan_file(
    tree_root: &Path,
    rel: &Path,
    owner: &str,
    depth: usize,
    module_names: &BTreeSet<String>,
    edges: &mut BTreeMap<(String, String), u64>,
    visited: &mut BTreeSet<PathBuf>,
) -> Result<u64, LayeredgesError> {
    if !visited.insert(rel.to_path_buf()) {
        return Ok(0);
    }
    let abs = tree_root.join(rel);
    let text = read_file(&abs)?;
    let file = parse_rust(&abs, &text, tree_root)?;
    let mut refs: Vec<String> = Vec::new();
    {
        let mut visitor = RefVisitor {
            module_names,
            owner,
            depth,
            refs: &mut refs,
        };
        visitor.visit_file(&file);
    }
    for target in refs {
        if target != owner {
            *edges.entry((owner.to_string(), target)).or_insert(0) += 1;
        }
    }
    let mut count = 1u64;
    // Follow nested `#[path]` modules (test files); in-`src/` targets are
    // visited through the walk, outside ones only here.
    let parent = abs.parent().unwrap_or(tree_root);
    for item in &file.items {
        let syn::Item::Mod(item_mod) = item else {
            continue;
        };
        if item_mod.content.is_some() {
            continue;
        }
        let Some(attr_path) = path_attr(&item_mod.attrs) else {
            continue;
        };
        if !attr_path.ends_with(".rs") {
            continue;
        }
        let target_abs = parent.join(&attr_path);
        if !target_abs.is_file() {
            return Err(LayeredgesError::Spec {
                message: format!(
                    "{}: #[path = \"{attr_path}\"] target does not exist",
                    rel.display()
                ),
            });
        }
        let target_rel = target_abs
            .strip_prefix(tree_root)
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|_| target_abs.clone());
        count += scan_file(
            tree_root,
            &target_rel,
            owner,
            depth + 1,
            module_names,
            edges,
            visited,
        )?;
    }
    Ok(count)
}

/// Reference visitor: `use` leaves and qualified paths whose resolved head
/// is a top-level module. `use` items are consumed whole (no recursion
/// into their paths, so no double count); macro invocations count their
/// path only; `macro_rules!` definitions are skipped.
struct RefVisitor<'a> {
    module_names: &'a BTreeSet<String>,
    owner: &'a str,
    depth: usize,
    refs: &'a mut Vec<String>,
}

impl<'a> RefVisitor<'a> {
    /// Resolve a segment list to a target top-level module, if it names
    /// one outside the owner module. `crate::` and the binary crate name
    /// resolve from the root; `self::` and `super::` chains resolve
    /// against the file depth (still inside the owner, or escaped above
    /// it back to the root).
    fn resolve(&self, segments: &[String]) -> Option<String> {
        let mut segs: &[String] = segments;
        // Relative base: `self` is the current module, each `super` pops
        // one level. Inside the owner module the rest cannot name another
        // top-level module; escaped above it (or plain absolute paths),
        // the rest resolves from the crate root.
        let from_root = if segs.first().is_some_and(|s| s == "self") {
            segs = &segs[1..];
            // `self::X` in the crate root (lib.rs/main.rs) is `crate::X`;
            // anywhere else it stays inside the owner module.
            self.owner == ROOT_MODULE
        } else {
            let supers = segs.iter().take_while(|s| *s == "super").count();
            segs = &segs[supers..];
            // No `super`s: absolute lookup from the root. Fewer `super`s
            // than the file depth: still inside the owner module. More:
            // escaped above the top module back to the root.
            supers == 0 || supers > self.depth
        };
        if !from_root {
            return None;
        }
        let (head, rest) = segs.split_first()?;
        let target = if head == "crate" || head == CRATE_NAME {
            rest.first()?
        } else {
            head
        };
        if target == "super" || target == "self" || target == "crate" {
            return None;
        }
        if self.module_names.contains(target) && target != self.owner {
            Some(target.clone())
        } else {
            None
        }
    }

    /// Walk a `use` tree with the segments collected so far; each leaf
    /// (`Name`, `Rename`, `Glob`) is one reference site.
    fn walk_use_tree(&mut self, tree: &syn::UseTree, prefix: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.walk_use_tree(&p.tree, prefix);
                prefix.pop();
            }
            syn::UseTree::Name(_) | syn::UseTree::Rename(_) | syn::UseTree::Glob(_) => {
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

impl<'ast> syn::visit::Visit<'ast> for RefVisitor<'_> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        // Consumed whole: the walker records one site per leaf, and the
        // default recursion into the tree's paths is skipped so a `use`
        // line is never counted twice. A leading `::` changes nothing:
        // only a matching top-level module name counts either way (see
        // the extern-collision limitation in the crate docs).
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
