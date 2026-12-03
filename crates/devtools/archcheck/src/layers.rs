// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Upward layer edges per module pair, for the `layers.toml` ratchet.
//!
//! [`upward_edges`] walks every `*.rs` file under `src`, reads every `use`
//! item and every `crate::`-, `self::`- or `super::`-rooted path,
//! attributes each to its top-level module pair, and reports the pairs
//! whose target layer is higher than the source layer. Layer order is the
//! order of the `layers` array in the table (lowest first).
//!
//! `self::` and `super::…` paths resolve against the visitor's logical
//! module stack (the file's module plus enclosing inline `mod` blocks), so
//! a deeply nested child naming a higher layer through a `super::` chain
//! still counts. Paths that escape the crate root or nest keywords past
//! the leading run cannot compile and are skipped, never misattributed.
//! Bare first segments (`foo::bar`) name extern crates, scoped imports or
//! locals in edition 2018+: a cross-module reference without a `use` does
//! not compile, and the matching `use` is counted instead.
//!
//! File layout decides the module, except for `#[path]` module
//! declarations: every declaration-form `#[path = "…"] mod name;` is read
//! (from the crate root first, then from every file), and the target file
//! — or, for a `…/mod.rs` target, the whole target directory — is
//! attributed to the declaring module's top level (a new top level for
//! root declarations). Only declaration-form paths are followed; a module
//! reached through three nested `#[path]` hops falls back to file layout.
//!
//! A `crate::`/`super::`/`self::` path inside a macro invocation is still
//! counted: macro token streams are scanned for those runs (a `quote!`
//! template counts too; recall beats precision here as in `sites`). One
//! deliberate limit remains: a single-segment `crate::name` reference is
//! counted only when `name` is a known module, otherwise it is assumed to
//! be a crate-root item and skipped.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::{ArchError, clean_path, module_path_for, path_attr_value, read_source, walk_rs_files};

/// Schema id written by the `layers` CLI output.
pub const SCHEMA: &str = "p11scope-archcheck-layers/1";

/// Expected schema id of the input layer table.
pub const TABLE_SCHEMA: &str = "p11scope-layers/1";

/// The checked-in module-to-layer table (`architecture/layers.toml`).
///
/// ```toml
/// schema = "p11scope-layers/1"
/// layers = ["model", "observer", "commands"]
///
/// [modules]
/// discovery = "observer"
/// attach = "observer"
/// inspect_system = "commands"
/// ```
///
/// Module keys may be full paths (`discovery::engine`); lookup uses the
/// longest matching prefix, so a child module inherits its parent's layer
/// unless it has its own row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerTable {
    /// Schema id; must be `p11scope-layers/1`.
    pub schema: String,
    /// Layer names, lowest first.
    pub layers: Vec<String>,
    /// Module path (or top-level module) to layer name.
    pub modules: HashMap<String, String>,
}

/// One upward edge group: `count` occurrences from `from_module` to
/// `to_module`, with one `file:line` sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    /// Top-level source module.
    pub from_module: String,
    /// Top-level target module.
    pub to_module: String,
    /// Layer of the source module.
    pub from_layer: String,
    /// Layer of the target module.
    pub to_layer: String,
    /// Number of `use`/path occurrences for this pair.
    pub count: usize,
    /// One `file:line` sample of the edge, relative to the walked root.
    pub sample: String,
}

/// Parse a layer table from TOML text.
pub fn parse_table(text: &str) -> Result<LayerTable, ArchError> {
    let table: LayerTable = toml::from_str(text).map_err(|error| ArchError::Schema {
        file: "<layers table>".to_owned(),
        message: format!("invalid layer table: {error}"),
    })?;
    check_table(&table).map_err(|message| ArchError::Schema {
        file: "<layers table>".to_owned(),
        message,
    })?;
    Ok(table)
}

/// Read and parse the layer table at `path`.
pub fn load_table(path: &Path) -> Result<LayerTable, ArchError> {
    let text = read_source(path)?;
    parse_table(&text).map_err(|error| match error {
        ArchError::Schema { message, .. } => ArchError::Schema {
            file: path.display().to_string(),
            message,
        },
        other => other,
    })
}

fn check_table(table: &LayerTable) -> Result<(), String> {
    if table.schema != TABLE_SCHEMA {
        return Err(format!(
            "expected schema {TABLE_SCHEMA:?}, found {:?}",
            table.schema
        ));
    }
    if table.layers.is_empty() {
        return Err("the layer list is empty".to_owned());
    }
    let mut seen = BTreeSet::new();
    for layer in &table.layers {
        if !seen.insert(layer) {
            return Err(format!("duplicate layer {layer:?}"));
        }
    }
    for (module, layer) in &table.modules {
        if !table.layers.iter().any(|known| known == layer) {
            return Err(format!("module {module:?} names unknown layer {layer:?}"));
        }
    }
    Ok(())
}

/// Report every upward edge group found under `src`.
///
/// Every top-level module with a parsed file, and every edge target, must
/// resolve through the table; otherwise the unknown modules are an
/// [`ArchError::UnknownModule`] error, so a new module cannot silently
/// fall out of the ratchet.
pub fn upward_edges(src: &Path, table: &LayerTable) -> Result<Vec<Edge>, ArchError> {
    let rank: HashMap<&str, usize> = table
        .layers
        .iter()
        .enumerate()
        .map(|(index, layer)| (layer.as_str(), index))
        .collect();
    let files = walk_rs_files(src)?;
    let path_map = path_overrides(src, &files)?;
    let mut groups: BTreeMap<(String, String, String, String), EdgeAccum> = BTreeMap::new();
    let mut unknown: BTreeSet<String> = BTreeSet::new();
    for file in &files {
        let text = read_source(file)?;
        let parsed = syn::parse_file(&text).map_err(|error| ArchError::Parse {
            file: file.display().to_string(),
            message: error.to_string(),
        })?;
        let module = match path_map.top_for(file) {
            Some(top) => top,
            None => module_path_for(src, file),
        };
        let Some(from_top) = module.split("::").next().filter(|top| !top.is_empty()) else {
            // The crate root itself has no layer to climb from.
            continue;
        };
        let from_layer = match resolve(&module, table) {
            Some(layer) => layer,
            None => {
                unknown.insert(from_top.to_owned());
                continue;
            }
        };
        let sample_base = file.strip_prefix(src).unwrap_or(file).display().to_string();
        let mut visitor = EdgeVisitor {
            edges: Vec::new(),
            sample_base,
            stack: path_map.full_segments(src, file),
        };
        visitor.visit_file(&parsed);
        for (segments, line) in visitor.edges {
            let Some(target) = target_module(&segments, table) else {
                continue;
            };
            let to_top = target.split("::").next().filter(|top| !top.is_empty());
            let (Some(to_top), Some(to_layer)) = (to_top, resolve(&target, table)) else {
                unknown.insert(segments[0].clone());
                continue;
            };
            if to_top == from_top {
                continue;
            }
            let from_rank = rank.get(from_layer.as_str()).copied().unwrap_or(0);
            let to_rank = rank.get(to_layer.as_str()).copied().unwrap_or(0);
            if to_rank <= from_rank {
                continue;
            }
            let key = (
                from_top.to_owned(),
                to_top.to_owned(),
                from_layer.clone(),
                to_layer.clone(),
            );
            groups
                .entry(key)
                .and_modify(|accum: &mut EdgeAccum| accum.count += 1)
                .or_insert(EdgeAccum {
                    count: 1,
                    sample: line,
                });
        }
    }
    if !unknown.is_empty() {
        return Err(ArchError::UnknownModule {
            modules: unknown.into_iter().collect(),
        });
    }
    Ok(groups
        .into_iter()
        .map(
            |((from_module, to_module, from_layer, to_layer), accum)| Edge {
                from_module,
                to_module,
                from_layer,
                to_layer,
                count: accum.count,
                sample: accum.sample,
            },
        )
        .collect())
}

struct EdgeAccum {
    count: usize,
    sample: String,
}

/// Longest-prefix layer lookup on a full `::` module path.
fn resolve(module: &str, table: &LayerTable) -> Option<String> {
    let mut path = module;
    loop {
        if let Some(layer) = table.modules.get(path) {
            return Some(layer.clone());
        }
        match path.rsplit_once("::") {
            Some((parent, _)) => path = parent,
            None => return None,
        }
    }
}

/// Target module of a `crate::`-rooted reference: all but the last segment
/// (the item), except a single segment, which is the module itself when it
/// is a known module and a crate-root item (skipped) otherwise.
fn target_module(segments: &[String], table: &LayerTable) -> Option<String> {
    if segments.is_empty() {
        return None;
    }
    if segments.len() == 1 {
        return if table.modules.contains_key(&segments[0]) {
            Some(segments[0].clone())
        } else {
            None
        };
    }
    Some(segments[..segments.len() - 1].join("::"))
}

struct EdgeVisitor {
    /// (crate-relative segments, `file:line` sample).
    edges: Vec<(Vec<String>, String)>,
    sample_base: String,
    /// Logical module stack: the file's module plus enclosing inline
    /// `mod` blocks, for `self::`/`super::` resolution.
    stack: Vec<String>,
}

impl EdgeVisitor {
    fn record(&mut self, segments: Vec<String>, line: usize) {
        let sample = format!("{}:{line}", self.sample_base);
        self.edges.push((segments, sample));
    }
}

/// Resolve a `crate::`/`self::`/`super::…` segment list against `stack` to
/// crate-relative segments. `None` when the path escapes the crate root or
/// nests keywords past the leading run (invalid code; skipped, never
/// misattributed).
fn resolve_absolute(stack: &[String], segments: &[String]) -> Option<Vec<String>> {
    let (mut base, index) = match segments.first().map(String::as_str) {
        Some("crate") => (Vec::new(), 1),
        Some("self") => (stack.to_vec(), 1),
        Some("super") => {
            let mut base = stack.to_vec();
            let mut index = 0;
            while segments
                .get(index)
                .is_some_and(|segment| segment == "super")
            {
                base.pop()?;
                index += 1;
            }
            (base, index)
        }
        _ => return None,
    };
    let rest = &segments[index..];
    for (position, segment) in rest.iter().enumerate() {
        let last = position + 1 == rest.len();
        if segment == "super" || segment == "crate" || (segment == "self" && !last) {
            return None;
        }
    }
    base.extend_from_slice(rest);
    Some(base)
}

impl<'ast> Visit<'ast> for EdgeVisitor {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        // Only `crate::`/`self::`/`super::`-rooted imports are intra-crate
        // edges; anything else names an extern crate.
        let line = item.span().start().line;
        let mut leaves: Vec<Vec<String>> = Vec::new();
        collect_leaves(&item.tree, &mut Vec::new(), &mut leaves);
        for leaf in leaves {
            let Some(first) = leaf.first() else {
                continue;
            };
            if first != "crate" && first != "self" && first != "super" {
                continue;
            }
            let Some(absolute) = resolve_absolute(&self.stack, &leaf) else {
                continue;
            };
            if absolute.is_empty() {
                continue;
            }
            self.record(absolute, line);
        }
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if node.content.is_some() {
            self.stack.push(node.ident.to_string());
            syn::visit::visit_item_mod(self, node);
            self.stack.pop();
        }
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if path.leading_colon.is_none()
            && let Some(first) = path.segments.first()
            && (first.ident == "crate" || first.ident == "self" || first.ident == "super")
        {
            let segments: Vec<String> = path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            if let Some(absolute) = resolve_absolute(&self.stack, &segments)
                && !absolute.is_empty()
            {
                self.record(absolute, path.span().start().line);
            }
        }
        syn::visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        scan_macro_paths(
            &node.tokens,
            &self.sample_base,
            &self.stack,
            &mut self.edges,
        );
        syn::visit::visit_macro(self, node);
    }
}

/// Find `crate :: …`, `super :: …` and `self :: …` runs in macro tokens
/// (recursing into groups), resolved against `stack`. `pub(crate)` and
/// `extern crate` never match: both lack the `::` after `crate`.
fn scan_macro_paths(
    tokens: &proc_macro2::TokenStream,
    sample_base: &str,
    stack: &[String],
    edges: &mut Vec<(Vec<String>, String)>,
) {
    let tokens: Vec<_> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < tokens.len() {
        match &tokens[index] {
            proc_macro2::TokenTree::Group(group) => {
                scan_macro_paths(&group.stream(), sample_base, stack, edges);
                index += 1;
            }
            proc_macro2::TokenTree::Ident(keyword)
                if keyword == "crate" || keyword == "super" || keyword == "self" =>
            {
                let line = keyword.span().start().line;
                let mut run = vec![keyword.to_string()];
                let mut cursor = index + 1;
                while is_double_colon(&tokens, cursor) {
                    if let Some(proc_macro2::TokenTree::Ident(segment)) = tokens.get(cursor + 2) {
                        run.push(segment.to_string());
                        cursor += 3;
                    } else {
                        break;
                    }
                }
                // A lone keyword without `::` is not a path.
                if run.len() > 1
                    && let Some(absolute) = resolve_absolute(stack, &run)
                    && !absolute.is_empty()
                {
                    edges.push((absolute, format!("{sample_base}:{line}")));
                }
                index = cursor.max(index + 1);
            }
            _ => {
                index += 1;
            }
        }
    }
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

/// Every leaf import path under `tree` (idents only, leading keyword
/// kept for the caller to resolve).
fn collect_leaves(tree: &syn::UseTree, prefix: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match tree {
        syn::UseTree::Path(path) => {
            prefix.push(path.ident.to_string());
            collect_leaves(&path.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Name(name) => {
            prefix.push(name.ident.to_string());
            out.push(prefix.clone());
            prefix.pop();
        }
        syn::UseTree::Rename(rename) => {
            prefix.push(rename.ident.to_string());
            out.push(prefix.clone());
            prefix.pop();
        }
        syn::UseTree::Glob(_) => {
            out.push(prefix.clone());
        }
        syn::UseTree::Group(group) => {
            for tree in &group.items {
                collect_leaves(tree, prefix, out);
            }
        }
    }
}

/// `#[path]` overrides: exact target files and target directories (for
/// `…/mod.rs` targets), each mapped to the declaring module's top level.
#[derive(Debug, Default)]
struct PathMap {
    files: HashMap<PathBuf, String>,
    dirs: Vec<(PathBuf, String)>,
}

impl PathMap {
    /// The override top for `file`, if any: exact file first, then the
    /// longest matching target directory.
    fn top_for(&self, file: &Path) -> Option<String> {
        if let Some(top) = self.files.get(file) {
            return Some(top.clone());
        }
        self.dir_for(file).map(|(_, top)| top.clone())
    }

    /// The longest matching target directory for `file`, if any.
    fn dir_for(&self, file: &Path) -> Option<(&PathBuf, &String)> {
        let mut best: Option<(&PathBuf, &String)> = None;
        for entry in &self.dirs {
            let inside = file.starts_with(&entry.0);
            let longer = best.is_none_or(|current: (&PathBuf, &String)| {
                entry.0.components().count() > current.0.components().count()
            });
            if inside && longer {
                best = Some((&entry.0, &entry.1));
            }
        }
        best
    }

    /// Full module segments of `file` for `super`/`self` resolution: an
    /// exact `#[path]` target is its declared top; a file under a mapped
    /// `…/mod.rs` directory is the top plus the relative path; every other
    /// file uses file layout. The crate root is the empty stack.
    fn full_segments(&self, src: &Path, file: &Path) -> Vec<String> {
        if let Some(top) = self.files.get(file) {
            return vec![top.clone()];
        }
        if let Some((dir, top)) = self.dir_for(file) {
            let mut segments = vec![top.clone()];
            if let Ok(relative) = file.strip_prefix(dir) {
                let mut parts: Vec<String> = relative
                    .components()
                    .map(|component| component.as_os_str().to_string_lossy().into_owned())
                    .collect();
                if let Some(last) = parts.last_mut()
                    && let Some(stem) = last.strip_suffix(".rs")
                {
                    *last = stem.to_owned();
                }
                if parts.last().is_some_and(|last| last == "mod") {
                    parts.pop();
                }
                segments.extend(parts);
            }
            return segments;
        }
        let layout = module_path_for(src, file);
        if layout.is_empty() {
            Vec::new()
        } else {
            layout.split("::").map(str::to_owned).collect()
        }
    }
}

/// Read every declaration-form `#[path = "…"] mod name;` under `src`: the
/// crate root (`lib.rs`, else `main.rs`) first, then every file whose text
/// mentions `#[path`, with the declarer resolved through the root pass.
fn path_overrides(src: &Path, files: &[PathBuf]) -> Result<PathMap, ArchError> {
    let mut map = PathMap::default();
    for root in ["lib.rs", "main.rs"] {
        let path = src.join(root);
        if path.is_file() {
            collect_path_decls(src, &path, None, &mut map)?;
            break;
        }
    }
    for file in files {
        let is_root = file.parent() == Some(src)
            && file
                .file_name()
                .is_some_and(|name| name == "lib.rs" || name == "main.rs");
        if is_root {
            continue;
        }
        let text = read_source(file)?;
        if !text.contains("#[path") {
            continue;
        }
        let declarer = map
            .top_for(file)
            .or_else(|| top_of(&module_path_for(src, file)));
        collect_path_decls(src, file, declarer.as_deref(), &mut map)?;
    }
    Ok(map)
}

fn top_of(module: &str) -> Option<String> {
    module
        .split("::")
        .next()
        .filter(|top| !top.is_empty())
        .map(str::to_owned)
}

/// Record the `#[path]` declarations of one file. `file_top` is the
/// resolved top of the declaring file, or `None` for the crate root file
/// (whose declarations open new top levels).
fn collect_path_decls(
    src: &Path,
    file: &Path,
    file_top: Option<&str>,
    map: &mut PathMap,
) -> Result<(), ArchError> {
    let text = read_source(file)?;
    if !text.contains("#[path") {
        return Ok(());
    }
    let parsed = syn::parse_file(&text).map_err(|error| ArchError::Parse {
        file: file.display().to_string(),
        message: error.to_string(),
    })?;
    let base = file.parent().unwrap_or(src).to_path_buf();
    let mut visitor = PathDeclVisitor {
        base,
        file_top,
        stack: Vec::new(),
        map,
    };
    visitor.visit_file(&parsed);
    Ok(())
}

struct PathDeclVisitor<'a> {
    base: PathBuf,
    file_top: Option<&'a str>,
    stack: Vec<String>,
    map: &'a mut PathMap,
}

impl<'ast> Visit<'ast> for PathDeclVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if let Some((_, content)) = &node.content {
            self.stack.push(node.ident.to_string());
            for item in content {
                self.visit_item(item);
            }
            self.stack.pop();
            return;
        }
        let Some(path) = path_attr_value(&node.attrs) else {
            return;
        };
        let top = match self.file_top {
            Some(top) => top.to_owned(),
            None => match self.stack.first() {
                Some(inline) => inline.clone(),
                None => node.ident.to_string(),
            },
        };
        let target = clean_path(&self.base.join(&path));
        self.map.files.insert(target.clone(), top.clone());
        if (path == "mod.rs" || path.ends_with("/mod.rs"))
            && let Some(dir) = target.parent()
        {
            self.map.dirs.push((dir.to_path_buf(), top));
        }
    }
}
