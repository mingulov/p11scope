// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Upward layer edges per module pair, for the `layers.toml` ratchet.
//!
//! [`upward_edges`] walks every `*.rs` file under `src`, reads every `use`
//! item and every `crate::`-rooted path, attributes each to its top-level
//! module pair, and reports the pairs whose target layer is higher than the
//! source layer. Layer order is the order of the `layers` array in the
//! table (lowest first).
//!
//! File layout decides the module, except for `#[path]` module
//! declarations: every declaration-form `#[path = "…"] mod name;` is read
//! (from the crate root first, then from every file), and the target file
//! — or, for a `…/mod.rs` target, the whole target directory — is
//! attributed to the declaring module's top level (a new top level for
//! root declarations). Only declaration-form paths are followed; a module
//! reached through three nested `#[path]` hops falls back to file layout.
//!
//! A `crate::` path inside a macro invocation is still counted: macro
//! token streams are scanned for `crate :: …` runs (a `quote!` template
//! counts too; recall beats precision here as in `sites`). One deliberate
//! limit remains: a single-segment `crate::name` reference is counted
//! only when `name` is a known module, otherwise it is assumed to be a
//! crate-root item and skipped.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::{ArchError, module_path_for, read_source, walk_rs_files};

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
    /// (`crate::`-relative segments, `file:line` sample).
    edges: Vec<(Vec<String>, String)>,
    sample_base: String,
}

impl EdgeVisitor {
    fn record(&mut self, segments: Vec<String>, line: usize) {
        let sample = format!("{}:{line}", self.sample_base);
        self.edges.push((segments, sample));
    }
}

impl<'ast> Visit<'ast> for EdgeVisitor {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        // Only `crate::`-rooted imports are intra-crate edges; anything
        // else is external.
        let mut tree = &item.tree;
        if let syn::UseTree::Path(path) = tree
            && path.ident == "crate"
        {
            tree = &path.tree;
        } else {
            return;
        }
        let line = item.span().start().line;
        // Expand leaves: each leaf records the module path (all segments
        // but the imported item).
        let mut leaves: Vec<Vec<String>> = Vec::new();
        collect_leaves(tree, &mut Vec::new(), &mut leaves);
        for mut leaf in leaves {
            if leaf.len() > 1 {
                leaf.pop();
            }
            // A single-segment leaf borrows the singleton rule in
            // `target_module`; an empty leaf (`use crate;`) is skipped.
            if leaf.is_empty() {
                continue;
            }
            self.record(leaf, line);
        }
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if path.leading_colon.is_none()
            && let Some(first) = path.segments.first()
            && first.ident == "crate"
        {
            let segments: Vec<String> = path
                .segments
                .iter()
                .skip(1)
                .map(|segment| segment.ident.to_string())
                .collect();
            if !segments.is_empty() {
                self.record(segments, path.span().start().line);
            }
        }
        syn::visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        scan_crate_paths(&node.tokens, &self.sample_base, &mut self.edges);
        syn::visit::visit_macro(self, node);
    }
}

/// Find `crate :: a :: b …` runs in macro tokens (recursing into groups).
/// `pub(crate)` and `extern crate` never match: both lack the `::` after
/// `crate`.
fn scan_crate_paths(
    tokens: &proc_macro2::TokenStream,
    sample_base: &str,
    edges: &mut Vec<(Vec<String>, String)>,
) {
    let tokens: Vec<_> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < tokens.len() {
        match &tokens[index] {
            proc_macro2::TokenTree::Group(group) => {
                scan_crate_paths(&group.stream(), sample_base, edges);
                index += 1;
            }
            proc_macro2::TokenTree::Ident(krate) if krate == "crate" => {
                let line = krate.span().start().line;
                let mut run = Vec::new();
                let mut cursor = index + 1;
                while is_double_colon(&tokens, cursor) {
                    if let Some(proc_macro2::TokenTree::Ident(segment)) = tokens.get(cursor + 2) {
                        run.push(segment.to_string());
                        cursor += 3;
                    } else {
                        break;
                    }
                }
                if !run.is_empty() {
                    edges.push((run, format!("{sample_base}:{line}")));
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

/// Every leaf import path under `tree` (idents only, `crate` stripped by
/// the caller).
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
        let mut best: Option<&(PathBuf, String)> = None;
        for entry in &self.dirs {
            let inside = file.starts_with(&entry.0);
            let longer = best.is_none_or(|current| {
                entry.0.components().count() > current.0.components().count()
            });
            if inside && longer {
                best = Some(entry);
            }
        }
        best.map(|entry| entry.1.clone())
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

/// The string value of `#[path = "…"]`, if present.
fn path_attr_value(attrs: &[syn::Attribute]) -> Option<String> {
    for attr in attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        if let syn::Meta::NameValue(named) = &attr.meta
            && let syn::Expr::Lit(literal) = &named.value
            && let syn::Lit::Str(text) = &literal.lit
        {
            return Some(text.value());
        }
    }
    None
}

/// Lexically clean a joined path (`.` and `..` resolved, no filesystem
/// access), so `#[path]` values with parent segments still match.
fn clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}
