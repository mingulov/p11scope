// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared Rust module-tree resolution for [`moves`](crate::moves),
//! [`layers`](crate::layers) and [`api`](crate::api).
//!
//! One resolver, three consumers. Declaration-to-file rules (Rust Reference,
//! modules and the `path` attribute):
//!
//! * Plain `mod name;` under base directory `dir`: `dir/name.rs`, else
//!   `dir/name/mod.rs`. The base is [`children_dir`] of the containing file,
//!   extended by enclosing inline modules.
//! * `#[path = "p"] mod name;` directly in a file (not inside an inline
//!   module): the containing file's own directory joined with `p`. Note this
//!   differs from the plain rule for non-`mod.rs` files: `#[path]` never
//!   inserts the file-stem directory.
//! * `#[path = "p"]` inside inline modules: the extended base joined with
//!   `p`. A `#[path]` *on* an inline module itself is ignored for directory
//!   purposes (exotic; grandchildren resolve under the default base).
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

use crate::{ArchError, clean_path, path_attr_value, read_source};

/// One tree node: the logical module path of a file and its effective
/// publicity (every `mod` on the chain from the root is unrestricted `pub`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileNode {
    /// Full logical path (`[]` for the crate root or an excerpt root).
    pub path: Vec<String>,
    /// Effective publicity through the declaration chain.
    pub public: bool,
}

/// File → logical module path index. Keys are walked paths ([`for_crate`])
/// or listed relative paths ([`for_files`]).
///
/// [`for_crate`]: ModuleTree::for_crate
/// [`for_files`]: ModuleTree::for_files
#[derive(Debug, Clone, Default)]
pub struct ModuleTree {
    nodes: HashMap<PathBuf, FileNode>,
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
        index_strict(&root, Vec::new(), true, &mut nodes)?;
        tree.nodes = nodes;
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
        // Phase 1: link every declaration to find the roots.
        let mut decls: HashMap<PathBuf, Vec<RawDecl>> = HashMap::new();
        let mut targeted: HashSet<PathBuf> = HashSet::new();
        for file in &joined {
            let found = scan_file(file)?;
            for decl in &found {
                if let Some(target) = link_excerpt(file, &set, decl) {
                    targeted.insert(target);
                }
            }
            decls.insert(file.clone(), found);
        }
        // Phase 2: depth-first from the roots; leftovers (cycles) are roots.
        let mut nodes: HashMap<PathBuf, FileNode> = HashMap::new();
        let mut order: Vec<PathBuf> = joined.clone();
        order.sort();
        for file in &order {
            if !targeted.contains(file) {
                index_excerpt(file, Vec::new(), &decls, &set, &mut nodes)?;
            }
        }
        for file in &order {
            if !nodes.contains_key(file) {
                index_excerpt(file, Vec::new(), &decls, &set, &mut nodes)?;
            }
        }
        // Remap keys back to listed relative paths.
        let mut tree = Self::default();
        for file in files {
            let node = nodes.remove(&root.join(file)).unwrap_or(FileNode {
                path: Vec::new(),
                public: true,
            });
            tree.nodes.insert(file.clone(), node);
        }
        Ok(tree)
    }
}

/// Directory holding a file's out-of-line children: the parent directory
/// for `mod.rs`/`lib.rs`/`main.rs`, else the sibling directory named for
/// the file stem.
pub fn children_dir(file: &Path) -> PathBuf {
    let parent = file.parent().unwrap_or(file).to_path_buf();
    match file.file_stem().and_then(|stem| stem.to_str()) {
        Some("mod" | "lib" | "main") => parent,
        Some(stem) => parent.join(stem),
        None => parent,
    }
}

/// Candidate target files for one `mod` declaration, in probe order: a
/// single `#[path]` target, or `name.rs` then `name/mod.rs` for a plain
/// declaration. `stack` is the enclosing inline-module path.
pub fn decl_candidates(
    containing: &Path,
    stack: &[String],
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
        let mut base = children_dir(containing);
        for segment in stack {
            base = base.join(segment);
        }
        return vec![clean_path(&base.join(mapped))];
    }
    let mut base = children_dir(containing);
    for segment in stack {
        base = base.join(segment);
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
    stack: Vec<String>,
    /// Unrestricted `pub` (effective publicity chains on this).
    vis_pub: bool,
    path_attr: Option<String>,
}

/// Parse `file` and collect its `mod` items (top level and inline-nested).
fn scan_file(file: &Path) -> Result<Vec<RawDecl>, ArchError> {
    let text = read_source(file)?;
    let parsed = syn::parse_file(&text).map_err(|error| ArchError::Parse {
        file: file.display().to_string(),
        message: error.to_string(),
    })?;
    let mut out = Vec::new();
    scan_items(&parsed.items, &mut Vec::new(), &mut out);
    Ok(out)
}

fn scan_items(items: &[syn::Item], stack: &mut Vec<String>, out: &mut Vec<RawDecl>) {
    for item in items {
        let syn::Item::Mod(item_mod) = item else {
            continue;
        };
        let name = item_mod.ident.to_string();
        let vis_pub = matches!(item_mod.vis, syn::Visibility::Public(_));
        if let Some((_, content)) = &item_mod.content {
            stack.push(name);
            scan_items(content, stack, out);
            stack.pop();
            continue;
        }
        out.push(RawDecl {
            name,
            stack: stack.clone(),
            vis_pub,
            path_attr: path_attr_value(&item_mod.attrs),
        });
    }
}

/// Strict crate link: the first candidate that exists on disk.
fn link_strict(containing: &Path, decl: &RawDecl) -> Option<PathBuf> {
    decl_candidates(
        containing,
        &decl.stack,
        &decl.name,
        decl.path_attr.as_deref(),
    )
    .into_iter()
    .find(|candidate| candidate.is_file())
}

/// Excerpt link: a strict candidate inside `set`, else a set member whose
/// file name matches the target basename.
fn link_excerpt(containing: &Path, set: &HashSet<PathBuf>, decl: &RawDecl) -> Option<PathBuf> {
    for candidate in decl_candidates(
        containing,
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
    nodes: &mut HashMap<PathBuf, FileNode>,
) -> Result<(), ArchError> {
    if nodes.contains_key(file) {
        return Ok(());
    }
    nodes.insert(
        file.to_path_buf(),
        FileNode {
            path: path.clone(),
            public,
        },
    );
    for decl in scan_file(file)? {
        let Some(target) = link_strict(file, &decl) else {
            continue;
        };
        let mut child = path.clone();
        child.extend(decl.stack.iter().cloned());
        child.push(decl.name);
        index_strict(&target, child, public && decl.vis_pub, nodes)?;
    }
    Ok(())
}

fn index_excerpt(
    file: &Path,
    path: Vec<String>,
    decls: &HashMap<PathBuf, Vec<RawDecl>>,
    set: &HashSet<PathBuf>,
    nodes: &mut HashMap<PathBuf, FileNode>,
) -> Result<(), ArchError> {
    if nodes.contains_key(file) {
        return Ok(());
    }
    nodes.insert(
        file.to_path_buf(),
        FileNode {
            path: path.clone(),
            public: true,
        },
    );
    let empty = Vec::new();
    for decl in decls.get(file).unwrap_or(&empty) {
        let Some(target) = link_excerpt(file, set, decl) else {
            continue;
        };
        let mut child = path.clone();
        child.extend(decl.stack.iter().cloned());
        child.push(decl.name.clone());
        index_excerpt(&target, child, decls, set, nodes)?;
    }
    Ok(())
}
