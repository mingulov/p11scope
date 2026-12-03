// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Move-excerpt staging: flat `--files` lists become RA crates.
//!
//! `moves` compares excerpt sides: flat file lists that are not crates
//! (`parent.rs` beside `child.rs`, linked by a bare `mod child;` that
//! `rustc` would resolve under `parent/`). The recipe handoff model needs
//! logical module paths for these files, so each side is staged as a
//! single in-memory crate and resolved by rust-analyzer:
//!
//! * Edge discovery scans `mod` declarations (strict target, else the
//!   `name.rs` basename inside the set — the recipe rule, not a compiler
//!   rule) and marks `include!` fragments as non-roots.
//! * The staged crate keeps every excerpt file at its listed relative
//!   path (so `include!` and `#[path]` resolve natively), adds one
//!   synthesized root declaring the roots via relative `#[path]`, and
//!   rewrites each discovered edge's declaration to carry a relative
//!   `#[path]` computed from rust-analyzer's own probe base for that
//!   declaration (staged text only; the compared texts are untouched;
//!   rust-analyzer concatenates `#[path]` values, so absolute paths
//!   never resolve).
//! * [`ExcerptTree`] maps excerpt files to their resolved module paths
//!   (several when a file is included as multiple modules) and inverts
//!   the map for the recipe handoff check.
//!
//! Staging is per side; the configuration is the side's own union
//! (`test` plus every `feature = "..."` the side mentions), so an item a
//! side wrote under a gate still participates there. Files unreachable
//! after `cfg` evaluation contribute no items: they are not compiled.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::ra_cfg::{features_in_source, memory_cfg};
use crate::ra_tree::{MemoryFile, STUB_CORE_DISPLAY, display_key, load_memory};
use crate::{ArchError, read_source};

/// One staged excerpt side: the inventory plus the excerpt-oriented maps.
#[derive(Debug, Default)]
pub struct ExcerptTree {
    /// Resolved module paths per listed file (sorted, deduplicated).
    /// Files unreachable after `cfg` evaluation are absent.
    pub homes: BTreeMap<PathBuf, Vec<Vec<String>>>,
    /// First listed file (sorted) at each module path.
    pub file_at: BTreeMap<Vec<String>, PathBuf>,
}

/// Stage `files` (relative to `root`) as one excerpt crate named
/// `display_name` and resolve it.
pub fn stage_excerpt(
    root: &Path,
    files: &[PathBuf],
    display_name: &str,
) -> Result<ExcerptTree, ArchError> {
    let mut ordered: Vec<PathBuf> = files.to_vec();
    ordered.sort();
    for file in &ordered {
        // The synthesized root and the stub core display collide with
        // these relative paths; sharing them would alias staged files.
        if file == Path::new(STAGED_ROOT) || file == Path::new(STUB_CORE_DISPLAY) {
            return Err(ArchError::Usage(format!(
                "excerpt: reserved file name: {}",
                file.display()
            )));
        }
    }
    // Every listed file must parse: the move comparison is defined over
    // parsed items, and rust-analyzer is error-tolerant where `syn` is
    // strict, so validate up front to keep typed parse errors.
    let mut texts: BTreeMap<PathBuf, String> = BTreeMap::new();
    for file in &ordered {
        let disk = root.join(file);
        let text = read_source(&disk)?;
        syn::parse_file(&text).map_err(|error| ArchError::Parse {
            file: disk.display().to_string(),
            message: error.to_string(),
        })?;
        texts.insert(file.clone(), text);
    }
    let edges = discover_edges(&texts);
    let fragments = include_fragments(&texts);
    let mut targeted: BTreeSet<PathBuf> = BTreeSet::new();
    for edge in &edges {
        targeted.insert(edge.target.clone());
    }
    for fragment in &fragments {
        targeted.insert(fragment.clone());
    }
    let roots: Vec<PathBuf> = ordered
        .iter()
        .filter(|file| !targeted.contains(*file))
        .cloned()
        .collect();
    let staged = stage_texts(&ordered, &texts, &roots, &edges)?;
    let mut features = BTreeSet::new();
    for text in texts.values() {
        features.extend(features_in_source(text));
    }
    let cfg = memory_cfg(true, &features);
    let inventory = load_memory(&staged.files, &staged.root, display_name, cfg)?;
    let krate = inventory.crates()[0].krate;
    let homes = inventory.file_item_homes(krate);
    let mut tree = ExcerptTree {
        homes: BTreeMap::new(),
        file_at: BTreeMap::new(),
    };
    for file in &ordered {
        let key = display_key(file);
        if let Some(paths) = homes.get(&PathBuf::from(&key)) {
            tree.homes.insert(file.clone(), paths.clone());
        }
    }
    for (file, paths) in &tree.homes {
        for path in paths {
            tree.file_at
                .entry(path.clone())
                .or_insert_with(|| file.clone());
        }
    }
    Ok(tree)
}

/// One discovered declaration edge: `source` declares a module resolved
/// to `target` (both listed files).
struct Edge {
    source: PathBuf,
    /// Enclosing inline modules (unescaped), outermost first: the
    /// staged fixup probes from below them.
    stack: Vec<String>,
    /// Byte offset of the declaration item in the source text.
    offset: usize,
    /// Existing direct `#[path]` literal range, if any.
    path_literal: Option<(usize, usize)>,
    target: PathBuf,
}

/// Scan every file's module-scope `mod` declarations and resolve each to
/// a listed target: the strict join of the source directory with the
/// `#[path]` value or `name.rs`, else the `name.rs` basename inside the
/// set (the recipe rule for flat excerpts). Raw identifiers resolve by
/// their unescaped name.
fn discover_edges(texts: &BTreeMap<PathBuf, String>) -> Vec<Edge> {
    let mut edges = Vec::new();
    for (rel, text) in texts {
        let Ok(parsed) = syn::parse_file(text) else {
            continue;
        };
        let lines = line_starts(text);
        let mut stack = Vec::new();
        collect_decls(&parsed.items, rel, &lines, &mut stack, texts, &mut edges);
    }
    edges.sort_by(|a, b| {
        a.source
            .cmp(&b.source)
            .then_with(|| a.offset.cmp(&b.offset))
    });
    edges
}

/// Module-scope declarations, recursing into inline modules (never into
/// blocks: a block declaration is native rust-analyzer behavior, and the
/// old fail-closed refusal for it is gone).
fn collect_decls(
    items: &[syn::Item],
    rel: &Path,
    lines: &[usize],
    stack: &mut Vec<String>,
    texts: &BTreeMap<PathBuf, String>,
    edges: &mut Vec<Edge>,
) {
    for item in items {
        match item {
            syn::Item::Mod(decl) => {
                let name = unescaped(&decl.ident.to_string());
                if let Some((_, content)) = &decl.content {
                    stack.push(name);
                    collect_decls(content, rel, lines, stack, texts, edges);
                    stack.pop();
                    continue;
                }
                let path_attr = direct_path_value(decl);
                if let Some(target) = resolve_decl_target(rel, &name, path_attr.as_deref(), texts) {
                    // Insert before the `mod` keyword (after any outer
                    // attributes): both positions attach the fixup to the
                    // declaration.
                    let start = decl.mod_token.span.start();
                    let offset = span_offset(lines, start.line, start.column);
                    let path_literal = path_literal_range(decl, lines);
                    edges.push(Edge {
                        source: rel.to_path_buf(),
                        stack: stack.clone(),
                        offset,
                        path_literal,
                        target,
                    });
                }
            }
            _ => {}
        }
    }
}

/// Strict then basename resolution of one declaration against the listed
/// set. `None` when no listed file matches (a lone declaration, which
/// stays unlinked exactly like the compiler leaves it).
fn resolve_decl_target(
    source: &Path,
    name: &str,
    path_attr: Option<&str>,
    texts: &BTreeMap<PathBuf, String>,
) -> Option<PathBuf> {
    if let Some(mapped) = path_attr {
        let joined = join_rel(source, mapped);
        if texts.contains_key(&joined) {
            return Some(joined);
        }
        if let Some(hit) = basename_hit(texts, mapped) {
            return Some(hit);
        }
        return None;
    }
    let plain = format!("{name}.rs");
    let joined = join_rel(source, &plain);
    if texts.contains_key(&joined) {
        return Some(joined);
    }
    basename_hit(texts, &plain)
}

/// Join `value` onto the source file's directory, lexically cleaned.
fn join_rel(source: &Path, value: &str) -> PathBuf {
    let dir = source.parent().unwrap_or(Path::new(""));
    crate::clean_path(&dir.join(value))
}

/// First listed file (sorted) whose file name is `value`'s file name.
fn basename_hit(texts: &BTreeMap<PathBuf, String>, value: &str) -> Option<PathBuf> {
    let wanted = Path::new(value).file_name()?;
    texts
        .keys()
        .find(|rel| rel.file_name() == Some(wanted))
        .cloned()
}

/// Strip the raw-identifier marker for filesystem lookup (`r#type`
/// lives in `type.rs`); the display name keeps the marker.
fn unescaped(name: &str) -> String {
    name.strip_prefix("r#").unwrap_or(name).to_owned()
}

/// The direct `#[path = "..."]` string value, if exactly one
/// well-formed string literal is present.
fn direct_path_value(decl: &syn::ItemMod) -> Option<String> {
    let mut found = None;
    for attr in &decl.attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        let syn::Meta::NameValue(named) = &attr.meta else {
            continue;
        };
        let syn::Expr::Lit(literal) = &named.value else {
            continue;
        };
        let syn::Lit::Str(text) = &literal.lit else {
            continue;
        };
        if found.is_some() {
            return None;
        }
        found = Some(text.value());
    }
    found
}

/// Byte range of the direct `#[path]` string literal (quotes included),
/// for staged replacement when the value misses but the basename hits.
fn path_literal_range(decl: &syn::ItemMod, lines: &[usize]) -> Option<(usize, usize)> {
    for attr in &decl.attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        let syn::Meta::NameValue(named) = &attr.meta else {
            continue;
        };
        let syn::Expr::Lit(literal) = &named.value else {
            continue;
        };
        let syn::Lit::Str(_) = &literal.lit else {
            continue;
        };
        let start = literal.span().start();
        let end = literal.span().end();
        return Some((
            span_offset(lines, start.line, start.column),
            span_offset(lines, end.line, end.column),
        ));
    }
    None
}

/// Files named by an `include!("...")` literal anywhere in the set.
/// Includes with computed paths (`concat!`) are invisible here;
/// rust-analyzer evaluates them natively in the staged crate, and a
/// file that is both a root and an include target simply gains two
/// homes, which identical sides share.
fn include_fragments(texts: &BTreeMap<PathBuf, String>) -> BTreeSet<PathBuf> {
    struct Visitor<'a> {
        rel: &'a Path,
        texts: &'a BTreeMap<PathBuf, String>,
        found: BTreeSet<PathBuf>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Visitor<'_> {
        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            if node.path.is_ident("include")
                && let Ok(literal) = node.parse_body::<syn::LitStr>()
            {
                let joined = join_rel(self.rel, &literal.value());
                if self.texts.contains_key(&joined) {
                    self.found.insert(joined);
                } else if let Some(hit) = basename_hit(self.texts, &literal.value()) {
                    self.found.insert(hit);
                }
            }
            syn::visit::visit_macro(self, node);
        }
    }
    let mut found = BTreeSet::new();
    for (rel, text) in texts {
        let Ok(parsed) = syn::parse_file(text) else {
            continue;
        };
        let mut visitor = Visitor {
            rel,
            texts,
            found: BTreeSet::new(),
        };
        visitor.visit_file(&parsed);
        found.extend(visitor.found);
    }
    found
}

/// Staged crate texts plus the root path.
struct Staged {
    files: Vec<MemoryFile>,
    root: String,
}

/// The synthesized root file name (not a valid excerpt relative path,
/// so it can never collide with a listed file).
const STAGED_ROOT: &str = "__archcheck_root.rs";

/// Build the staged texts: every excerpt file (fixup-rewritten when it
/// carries resolved edges) plus the synthesized root declaring the
/// roots. Fixups apply back to front so byte offsets stay valid.
///
/// Fixup values are relative to rust-analyzer's probe base for the
/// declaration: the containing file's directory at file top level, or
/// the ownership directory extended by the inline stack below it.
/// Files loaded through `#[path]` in the staged crate (every root and
/// every edge target) own children from their own directory,
/// `mod.rs`-like; the rest follow the file-stem rule.
fn stage_texts(
    ordered: &[PathBuf],
    texts: &BTreeMap<PathBuf, String>,
    roots: &[PathBuf],
    edges: &[Edge],
) -> Result<Staged, ArchError> {
    let mut staged: BTreeMap<PathBuf, String> = texts.clone();
    let mut keys: BTreeMap<&PathBuf, String> = BTreeMap::new();
    for rel in ordered {
        keys.insert(rel, display_key(rel));
    }
    let mut path_loaded: BTreeSet<String> = BTreeSet::new();
    for rel in roots {
        path_loaded.insert(display_key(rel));
    }
    for edge in edges {
        path_loaded.insert(display_key(&edge.target));
    }
    let mut by_source: BTreeMap<&PathBuf, Vec<&Edge>> = BTreeMap::new();
    for edge in edges {
        by_source.entry(&edge.source).or_default().push(edge);
    }
    for (source, mut file_edges) in by_source {
        file_edges.sort_by_key(|edge| std::cmp::Reverse(edge.offset));
        let text = staged.get_mut(source).ok_or_else(|| {
            ArchError::Usage(format!(
                "excerpt: edge source vanished: {}",
                source.display()
            ))
        })?;
        for edge in file_edges {
            let fixed = fixup_value(edge, &keys, &path_loaded);
            if let Some((start, end)) = edge.path_literal {
                text.replace_range(start..end, &format!("\"{fixed}\""));
            } else {
                text.insert_str(edge.offset, &format!("#[path = \"{fixed}\"]\n"));
            }
        }
    }
    let mut files: Vec<MemoryFile> = ordered
        .iter()
        .map(|rel| MemoryFile {
            path: display_key(rel),
            text: staged.get(rel).cloned().unwrap_or_default(),
        })
        .collect();
    let mut root_text = String::new();
    for (index, rel) in roots.iter().enumerate() {
        // The synthesized root sits at the top of the virtual tree, so
        // the target key itself is already relative to its directory.
        root_text.push_str(&format!(
            "#[path = \"{}\"]\nmod {}_{};\n",
            display_key(rel),
            sanitize_module_stem(rel),
            index,
        ));
    }
    files.push(MemoryFile {
        path: STAGED_ROOT.to_owned(),
        text: root_text,
    });
    Ok(Staged {
        files,
        root: STAGED_ROOT.to_owned(),
    })
}

/// The staged `#[path]` value for one edge: the target key relative to
/// rust-analyzer's probe base for the declaration.
fn fixup_value(
    edge: &Edge,
    keys: &BTreeMap<&PathBuf, String>,
    path_loaded: &BTreeSet<String>,
) -> String {
    let source = &keys[&edge.source];
    let target = &keys[&edge.target];
    let mut base = if edge.stack.is_empty() {
        parent_key(source)
    } else {
        ownership_base(source, path_loaded.contains(source))
    };
    for frame in &edge.stack {
        base = join_key(&base, frame);
    }
    relative_key(&base, target)
}

/// Parent directory key (`""` at the top).
fn parent_key(key: &str) -> String {
    key.rsplit_once('/')
        .map_or_else(String::new, |(parent, _)| parent.to_owned())
}

/// File name of a key.
fn file_name_of(key: &str) -> &str {
    key.rsplit('/').next().unwrap_or(key)
}

/// File stem of a key.
fn stem_of(key: &str) -> &str {
    let name = file_name_of(key);
    name.strip_suffix(".rs").unwrap_or(name)
}

/// Join one segment onto a directory key.
fn join_key(dir: &str, segment: &str) -> String {
    if dir.is_empty() {
        segment.to_owned()
    } else {
        format!("{dir}/{segment}")
    }
}

/// Ownership directory of a staged file: its own directory when it was
/// loaded through `#[path]` or is `mod`/`lib`/`main`-like, else the
/// sibling directory named for its stem. Mirrors rust-analyzer's
/// `root_dir_owner` rule; files linked natively through `cfg_attr`
/// paths compute the stem rule (such files never carry nested
/// declarations in real excerpts).
fn ownership_base(key: &str, path_loaded: bool) -> String {
    let parent = parent_key(key);
    if path_loaded || matches!(stem_of(key), "mod" | "lib" | "main") {
        parent
    } else {
        join_key(&parent, stem_of(key))
    }
}

/// Lexical relative path from directory key `from_dir` to file key
/// `to`: leading `..` segments plus the descent, exactly the form
/// rust-analyzer's virtual-path join resolves.
fn relative_key(from_dir: &str, to: &str) -> String {
    let from: Vec<&str> = if from_dir.is_empty() {
        Vec::new()
    } else {
        from_dir.split('/').collect()
    };
    let to: Vec<&str> = to.split('/').collect();
    let mut common = 0;
    while common < from.len() && common < to.len() && from[common] == to[common] {
        common += 1;
    }
    let mut out = vec![".."; from.len() - common];
    out.extend_from_slice(&to[common..]);
    out.join("/")
}

/// A valid module stem for a root declaration: the file stem with
/// non-identifier characters replaced (the numeric suffix in
/// [`stage_texts`] keeps keywords and collisions unambiguous).
fn sanitize_module_stem(rel: &Path) -> String {
    let stem = rel
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "root".to_owned());
    let mut out: String = stem
        .chars()
        .map(|cell| {
            if cell.is_ascii_alphanumeric() || cell == '_' {
                cell
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.chars().next().is_some_and(|cell| cell.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

/// Byte offset of every line start in `text`.
fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (index, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(index + 1);
        }
    }
    starts
}

/// Byte offset of a span start: 1-based `line`, 0-based byte `column`
/// (`proc_macro2` columns count bytes, so multibyte text before the
/// site still positions the insertion exactly).
fn span_offset(lines: &[usize], line: usize, column: usize) -> usize {
    lines.get(line.saturating_sub(1)).copied().unwrap_or(0) + column
}
