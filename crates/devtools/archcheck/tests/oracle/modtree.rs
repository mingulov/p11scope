// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared Rust module-tree resolution for [`moves`](p11scope_archcheck::moves),
//! retired to the differential oracle. Unused parts stay for fidelity;
//! only `for_crate`, `for_files`, `get` and `root` are exercised.
#![allow(dead_code)]
//! [`layers`](p11scope_archcheck::layers) and [`api`](p11scope_archcheck::api).
//!
//! One resolver, three consumers. Declaration-to-file rules (Rust Reference,
//! modules and the `path` attribute):
//!
//! * Plain `mod name;` under base directory `dir`: `dir/name.rs`, else
//!   `dir/name/mod.rs`. The base is the containing file's child directory
//!   (its parent directory when the file is `mod.rs`/`lib.rs`/`main.rs` or
//!   was itself loaded through `#[path]`, else the sibling directory named
//!   for the file stem), extended by enclosing inline modules.
//! * `#[path = "p"] mod name;` directly in a file (not inside an inline
//!   module): the containing file's own directory joined with `p`. Note this
//!   differs from the plain rule for non-`mod.rs` files: `#[path]` never
//!   inserts the file-stem directory.
//! * `#[path = "p"]` inside inline modules: the extended base joined with
//!   `p`.
//!
//! Fail closed: a `#[path]` on an inline module itself, a malformed
//! `#[path]` value (non-string, empty, duplicated), a macro invocation
//! whose tokens mention a module declaration or definition, or a module
//! declaration outside module scope (inside a block) is a typed
//! [`ArchError::Unsupported`] refusal, never an approximation. The real
//! tree uses none of these (see the fix3 survey evidence).
//!
//! [`ModuleTree::for_crate`] builds a rooted tree (`src/lib.rs`, else
//! `src/main.rs`) with strict linking: a declaration whose target file does
//! not exist links nowhere (such a crate would not compile). Files the tree
//! never reaches are orphans.
//!
//! [`ModuleTree::for_files`] builds an excerpt tree over an explicit file
//! list (one `moves` side): unlinked files are roots with path `[]`, and a
//! declaration also links by target basename inside the set, because move
//! excerpts are flat (`parent.rs` beside `child.rs`) rather than laid out
//! as a crate. Every listed file is indexed.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use syn::spanned::Spanned;
use syn::visit::Visit;

use p11scope_archcheck::{ArchError, RefusalKind, clean_path, macro_mentions_mod, read_source};

/// One tree node's logical module path, effective publicity and directory
/// ownership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileNode {
    /// Full logical path (`[]` for the crate root or an excerpt root).
    pub path: Vec<String>,
    /// Effective publicity through the declaration chain.
    pub public: bool,
    /// True when loaded through `#[path]`: plain children resolve beside
    /// the file (`mod.rs`-like ownership) rather than under a stem
    /// directory.
    pub by_path: bool,
}

/// One enclosing inline module frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackFrame {
    /// Module name.
    pub name: String,
    /// Unrestricted `pub` (effective publicity chains on this).
    pub vis_pub: bool,
}

/// File → logical module path index. Keys are walked paths ([`for_crate`])
/// or listed relative paths ([`for_files`]).
///
/// [`for_crate`]: ModuleTree::for_crate
/// [`for_files`]: ModuleTree::for_files
#[derive(Debug, Clone, Default)]
pub struct ModuleTree {
    nodes: HashMap<PathBuf, FileNode>,
    /// Every known module path: file modules plus inline modules (file and
    /// block scope), for terminal-module resolution.
    modules: HashSet<Vec<String>>,
    root: Option<PathBuf>,
}

impl ModuleTree {
    /// The node for `file`, if the tree reaches it.
    pub fn get(&self, file: &Path) -> Option<&FileNode> {
        self.nodes.get(file)
    }

    /// The crate root file, if the tree is rooted.
    pub fn root(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    /// True when `path` is a known module (file or inline).
    pub fn contains_module(&self, path: &[String]) -> bool {
        self.modules.contains(path)
    }

    /// An indexed file at logical `path`, if any. First wins when two files
    /// share a path (the same file included twice).
    pub fn file_at(&self, path: &[String]) -> Option<&PathBuf> {
        // Deterministic order: `HashMap` iteration is not.
        let mut hits: Vec<&PathBuf> = self
            .nodes
            .iter()
            .filter(|(_, node)| node.path == path)
            .map(|(file, _)| file)
            .collect();
        hits.sort();
        hits.into_iter().next()
    }

    /// Build the rooted tree for the crate under `src`. `Ok` with no root
    /// when neither `src/lib.rs` nor `src/main.rs` exists; consumers then
    /// fall back (layers) or refuse (api).
    pub fn for_crate(src: &Path) -> Result<Self, ArchError> {
        let mut tree = Self::default();
        let root = if src.join("lib.rs").is_file() {
            src.join("lib.rs")
        } else if src.join("main.rs").is_file() {
            src.join("main.rs")
        } else {
            return Ok(tree);
        };
        tree.root = Some(root.clone());
        let mut nodes = HashMap::new();
        let mut modules = HashSet::new();
        index_strict(&root, Vec::new(), true, false, &mut nodes, &mut modules)?;
        tree.nodes = nodes;
        tree.modules = modules;
        Ok(tree)
    }

    /// Build an excerpt tree over `files` (relative paths resolved against
    /// `root`). Every file is indexed; files no declaration targets are
    /// roots. Besides strict targets, declarations link by target basename
    /// inside the set (flat excerpts). Publicity is always true; `moves`
    /// ignores it.
    pub fn for_files(root: &Path, files: &[PathBuf]) -> Result<Self, ArchError> {
        let joined: Vec<PathBuf> = files.iter().map(|file| root.join(file)).collect();
        let set: HashSet<PathBuf> = joined.iter().cloned().collect();
        // Phase 1: scan every file (refusals surface here) and find roots.
        let mut scanned: HashMap<PathBuf, ScannedFile> = HashMap::new();
        let mut targeted: HashSet<PathBuf> = HashSet::new();
        for file in &joined {
            let found = scan_file(file)?;
            for decl in &found.decls {
                // Ownership is not known until phase 2; link under both so
                // no edge is missed when finding roots.
                for by_path in [false, true] {
                    if let Some(target) = link_excerpt(file, by_path, &set, decl) {
                        targeted.insert(target);
                    }
                }
            }
            scanned.insert(file.clone(), found);
        }
        // Phase 2: depth-first from the roots; leftovers (cycles) are roots.
        let mut nodes: HashMap<PathBuf, FileNode> = HashMap::new();
        let mut modules: HashSet<Vec<String>> = HashSet::new();
        let mut order: Vec<PathBuf> = joined.clone();
        order.sort();
        for file in &order {
            if !targeted.contains(file) {
                index_excerpt(
                    file,
                    Vec::new(),
                    false,
                    &scanned,
                    &set,
                    &mut nodes,
                    &mut modules,
                )?;
            }
        }
        for file in &order {
            if !nodes.contains_key(file) {
                index_excerpt(
                    file,
                    Vec::new(),
                    false,
                    &scanned,
                    &set,
                    &mut nodes,
                    &mut modules,
                )?;
            }
        }
        // Remap file keys back to listed relative paths.
        let mut tree = Self::default();
        for file in files {
            let node = nodes.remove(&root.join(file)).unwrap_or(FileNode {
                path: Vec::new(),
                public: true,
                by_path: false,
            });
            tree.nodes.insert(file.clone(), node);
        }
        tree.modules = modules;
        Ok(tree)
    }
}

/// Directory holding a file's out-of-line children: the parent directory
/// for `mod.rs`/`lib.rs`/`main.rs` and for files loaded through `#[path]`,
/// else the sibling directory named for the file stem.
pub fn children_dir(file: &Path) -> PathBuf {
    children_dir_owned(file, false)
}

fn children_dir_owned(file: &Path, by_path: bool) -> PathBuf {
    let parent = file.parent().unwrap_or(file).to_path_buf();
    if by_path {
        return parent;
    }
    match file.file_stem().and_then(|stem| stem.to_str()) {
        Some("mod" | "lib" | "main") => parent,
        Some(stem) => parent.join(stem),
        None => parent,
    }
}

/// Candidate target files for one `mod` declaration, in probe order: a
/// single `#[path]` target, or `name.rs` then `name/mod.rs` for a plain
/// declaration. `stack` is the enclosing inline-module frames.
pub fn decl_candidates(
    containing: &Path,
    stack: &[StackFrame],
    name: &str,
    path_attr: Option<&str>,
) -> Vec<PathBuf> {
    decl_candidates_owned(containing, false, stack, name, path_attr)
}

fn decl_candidates_owned(
    containing: &Path,
    by_path: bool,
    stack: &[StackFrame],
    name: &str,
    path_attr: Option<&str>,
) -> Vec<PathBuf> {
    if let Some(mapped) = path_attr {
        if stack.is_empty() {
            // Non-inline `#[path]`: relative to the containing file's own
            // directory, with no file-stem segment.
            let dir = containing.parent().unwrap_or(containing);
            return vec![clean_path(&dir.join(mapped))];
        }
        let mut base = children_dir_owned(containing, by_path);
        for frame in stack {
            base = base.join(&frame.name);
        }
        return vec![clean_path(&base.join(mapped))];
    }
    let mut base = children_dir_owned(containing, by_path);
    for frame in stack {
        base = base.join(&frame.name);
    }
    vec![
        base.join(format!("{name}.rs")),
        base.join(name).join("mod.rs"),
    ]
}

/// One declaration-form `mod` item found by the scanner.
struct RawDecl {
    name: String,
    /// Enclosing inline modules (empty at file top level).
    stack: Vec<StackFrame>,
    /// Unrestricted `pub` (effective publicity chains on this).
    vis_pub: bool,
    path_attr: Option<String>,
}

/// One inline module found by the scanner, pathed relative to its file.
struct InlineDecl {
    stack: Vec<StackFrame>,
    name: String,
}

/// One scanned file: its declarations plus its inline modules.
struct ScannedFile {
    decls: Vec<RawDecl>,
    inlines: Vec<InlineDecl>,
}

fn unsupported(file: &Path, line: usize, kind: RefusalKind) -> ArchError {
    ArchError::Unsupported {
        file: file.display().to_string(),
        line,
        kind,
    }
}

fn oracle_kind(kind: &str) -> RefusalKind {
    RefusalKind::Oracle(kind.to_owned())
}

/// The single `#[path]` string value, refusing malformed uses: a `#[path]`
/// on an inline module, a non-string or empty value, or a duplicated
/// attribute.
fn strict_path_attr(
    file: &Path,
    item: &syn::ItemMod,
    inline: bool,
    line: usize,
) -> Result<Option<String>, ArchError> {
    let mut found = None;
    for attr in &item.attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        if inline {
            return Err(unsupported(
                file,
                line,
                oracle_kind("#[path] on an inline module"),
            ));
        }
        if found.is_some() {
            return Err(unsupported(
                file,
                line,
                oracle_kind("duplicated #[path] attribute"),
            ));
        }
        let value = match &attr.meta {
            syn::Meta::NameValue(named) => match &named.value {
                syn::Expr::Lit(literal) => match &literal.lit {
                    syn::Lit::Str(text) => Some(text.value()),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        };
        let Some(value) = value else {
            return Err(unsupported(
                file,
                line,
                oracle_kind("non-string #[path] value"),
            ));
        };
        if value.is_empty() {
            return Err(unsupported(file, line, oracle_kind("empty #[path] value")));
        }
        found = Some(value);
    }
    Ok(found)
}

/// Parse `file` and collect its `mod` items (top level and inline-nested),
/// refusing unmodeled shapes.
fn scan_file(file: &Path) -> Result<ScannedFile, ArchError> {
    let text = read_source(file)?;
    let parsed = syn::parse_file(&text)
        .map_err(|error| ArchError::parse(file.display().to_string(), error))?;
    BlockModCheck::refuse_misplaced(file, &parsed)?;
    let mut scanned = ScannedFile {
        decls: Vec::new(),
        inlines: Vec::new(),
    };
    scan_items(file, &parsed.items, &mut Vec::new(), &mut scanned)?;
    Ok(scanned)
}

fn scan_items(
    file: &Path,
    items: &[syn::Item],
    stack: &mut Vec<StackFrame>,
    out: &mut ScannedFile,
) -> Result<(), ArchError> {
    for item in items {
        match item {
            syn::Item::Macro(item_macro) => {
                if macro_mentions_mod(&item_macro.mac.tokens) {
                    return Err(unsupported(
                        file,
                        item_macro.span().start().line,
                        oracle_kind("macro-generated module"),
                    ));
                }
            }
            syn::Item::Mod(item_mod) => {
                let name = item_mod.ident.to_string();
                let line = item_mod.span().start().line;
                let vis_pub = matches!(item_mod.vis, syn::Visibility::Public(_));
                if let Some((_, content)) = &item_mod.content {
                    // A `#[path]` here is refused inside `strict_path_attr`.
                    strict_path_attr(file, item_mod, true, line)?;
                    out.inlines.push(InlineDecl {
                        stack: stack.clone(),
                        name: name.clone(),
                    });
                    stack.push(StackFrame { name, vis_pub });
                    scan_items(file, content, stack, out)?;
                    stack.pop();
                    continue;
                }
                let path_attr = strict_path_attr(file, item_mod, false, line)?;
                out.decls.push(RawDecl {
                    name,
                    stack: stack.clone(),
                    vis_pub,
                    path_attr,
                });
            }
            _ => {}
        }
    }
    Ok(())
}

/// Refuses declaration-form modules outside module scope (inside a block):
/// the tree cannot own their files.
struct BlockModCheck<'a> {
    file: &'a Path,
    depth: usize,
    error: Option<ArchError>,
}

impl<'a> BlockModCheck<'a> {
    fn refuse_misplaced(file: &'a Path, parsed: &'a syn::File) -> Result<(), ArchError> {
        let mut check = Self {
            file,
            depth: 0,
            error: None,
        };
        check.visit_file(parsed);
        match check.error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl<'ast> Visit<'ast> for BlockModCheck<'_> {
    fn visit_block(&mut self, node: &'ast syn::Block) {
        self.depth += 1;
        syn::visit::visit_block(self, node);
        self.depth -= 1;
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if node.content.is_none() && self.depth > 0 && self.error.is_none() {
            self.error = Some(unsupported(
                self.file,
                node.span().start().line,
                oracle_kind("module declaration outside module scope"),
            ));
        }
        syn::visit::visit_item_mod(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // Macro-generated modules are invisible to the resolver at any
        // depth, including inside function bodies.
        if self.error.is_none() && macro_mentions_mod(&node.tokens) {
            self.error = Some(unsupported(
                self.file,
                node.span().start().line,
                oracle_kind("macro-generated module"),
            ));
        }
        syn::visit::visit_macro(self, node);
    }
}

/// Strict crate link: the first candidate that exists on disk.
fn link_strict(containing: &Path, by_path: bool, decl: &RawDecl) -> Option<PathBuf> {
    decl_candidates_owned(
        containing,
        by_path,
        &decl.stack,
        &decl.name,
        decl.path_attr.as_deref(),
    )
    .into_iter()
    .find(|candidate| candidate.is_file())
}

/// Excerpt link: a strict candidate inside `set`, else a set member whose
/// file name matches the target basename.
fn link_excerpt(
    containing: &Path,
    by_path: bool,
    set: &HashSet<PathBuf>,
    decl: &RawDecl,
) -> Option<PathBuf> {
    for candidate in decl_candidates_owned(
        containing,
        by_path,
        &decl.stack,
        &decl.name,
        decl.path_attr.as_deref(),
    ) {
        if set.contains(&candidate) {
            return Some(candidate);
        }
    }
    let wanted = match decl.path_attr.as_deref() {
        Some(mapped) => Path::new(mapped)
            .file_name()
            .map(|stem| stem.to_string_lossy().into_owned()),
        None => Some(format!("{}.rs", decl.name)),
    };
    let wanted = wanted?;
    let mut hits: Vec<&PathBuf> = set
        .iter()
        .filter(|file| {
            file.file_name()
                .is_some_and(|stem| stem.to_string_lossy() == wanted)
        })
        .collect();
    hits.sort();
    hits.into_iter().next().cloned()
}

fn index_strict(
    file: &Path,
    path: Vec<String>,
    public: bool,
    by_path: bool,
    nodes: &mut HashMap<PathBuf, FileNode>,
    modules: &mut HashSet<Vec<String>>,
) -> Result<(), ArchError> {
    if nodes.contains_key(file) {
        return Ok(());
    }
    nodes.insert(
        file.to_path_buf(),
        FileNode {
            path: path.clone(),
            public,
            by_path,
        },
    );
    modules.insert(path.clone());
    let scanned = scan_file(file)?;
    for inline in &scanned.inlines {
        let mut inline_path = path.clone();
        inline_path.extend(inline.stack.iter().map(|frame| frame.name.clone()));
        inline_path.push(inline.name.clone());
        modules.insert(inline_path);
    }
    for decl in &scanned.decls {
        let Some(target) = link_strict(file, by_path, decl) else {
            continue;
        };
        let mut child = path.clone();
        child.extend(decl.stack.iter().map(|frame| frame.name.clone()));
        child.push(decl.name.clone());
        let public = public && decl.vis_pub && decl.stack.iter().all(|frame| frame.vis_pub);
        index_strict(
            &target,
            child,
            public,
            decl.path_attr.is_some(),
            nodes,
            modules,
        )?;
    }
    Ok(())
}

fn index_excerpt(
    file: &Path,
    path: Vec<String>,
    by_path: bool,
    scanned: &HashMap<PathBuf, ScannedFile>,
    set: &HashSet<PathBuf>,
    nodes: &mut HashMap<PathBuf, FileNode>,
    modules: &mut HashSet<Vec<String>>,
) -> Result<(), ArchError> {
    if nodes.contains_key(file) {
        return Ok(());
    }
    nodes.insert(
        file.to_path_buf(),
        FileNode {
            path: path.clone(),
            public: true,
            by_path,
        },
    );
    modules.insert(path.clone());
    let empty = ScannedFile {
        decls: Vec::new(),
        inlines: Vec::new(),
    };
    let found = scanned.get(file).unwrap_or(&empty);
    for inline in &found.inlines {
        let mut inline_path = path.clone();
        inline_path.extend(inline.stack.iter().map(|frame| frame.name.clone()));
        inline_path.push(inline.name.clone());
        modules.insert(inline_path);
    }
    for decl in &found.decls {
        let Some(target) = link_excerpt(file, by_path, set, decl) else {
            continue;
        };
        let mut child = path.clone();
        child.extend(decl.stack.iter().map(|frame| frame.name.clone()));
        child.push(decl.name.clone());
        index_excerpt(
            &target,
            child,
            decl.path_attr.is_some(),
            scanned,
            set,
            nodes,
            modules,
        )?;
    }
    Ok(())
}
