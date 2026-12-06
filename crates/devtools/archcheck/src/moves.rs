// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Move-only verification for wave 1 splits.
//!
//! [`verify`] parses the listed files on both sides with `syn` and compares
//! the multiset of items by canonical token sequence
//! ([`crate::canon_tokens`]). Deny by default: every item's complete token
//! stream (attributes, visibility, header, body, literals), every inline or
//! declared module envelope, every container header (`impl`, `extern`), each
//! item's logical module path and every file's inner attributes must match
//! exactly, except for the enumerated [`AllowedDiff`] allowlist below.
//!
//! Supported constructs: all sixteen `syn::Item` variants compared or
//! allowlisted; outer attributes anywhere; file inner attributes; inline
//! modules with outer and inner attributes; `impl` and `extern` blocks
//! (empty or not). Module structure — `mod` declarations, `#[path]` in
//! any position, `include!`, `cfg`/`cfg_attr`, raw identifiers and
//! macro-generated modules — resolves through rust-analyzer on the
//! staged excerpt crate ([`crate::excerpt`]), exactly as the compiler
//! resolves it. Block-scope file modules stay unlinked (rust-analyzer
//! creates no module for them); their files analyze as their own
//! roots. Only an item kind without an explicit arm refuses with typed
//! [`ArchError::Unsupported`], never a silent skip.
//!
//! Accepted differences (explicit allowlist):
//!
//! * [`AllowedDiff::UseLines`]: `use` items (including the `use super::*;`
//!   a child gains and the `pub(crate) use child::Item;` re-exports the old
//!   parent gains; the latter are additionally counted in
//!   [`MoveReport::reexports_added`]);
//! * [`AllowedDiff::VisToPubSuper`]: a visibility widened from private to
//!   `pub(super)`, counted in [`MoveReport::visibility_widened`]. The plan
//!   allows "at most `pub(in <the split root module>)`", but this function
//!   is not told the split root, so only the mover's safe form (`pub(super)`
//!   from a child) is accepted; `pub(crate)`, `pub(in path)` and `pub` are
//!   rejected until the interface carries the split root.
//! * [`AllowedDiff::RecipeModules`]: bare `mod name;` declarations the recipe
//!   creates (no attributes, private, resolving to a compared file that is
//!   new on the head side), counted in [`MoveReport::mods_created`], and the
//!   logical-path handoff of items from the declaring file into those new
//!   modules. A lone declaration without its body file in the compared set,
//!   a non-bare new declaration, or a move into a pre-existing module is
//!   rejected.
//!
//! Module identity is explicit: items carry their logical module path (file
//! position per [`crate::modtree`] plus the inline-module stack), and every
//! `mod` item contributes an envelope record (attributes, visibility, name,
//! `#[path]`, but not the inline-vs-declaration form). The approved test
//! extraction proves out as an envelope match (`#[cfg(test)] mod tests` on
//! both sides) with identical logical paths. Moving an item between modules
//! it does not create, or editing a module header, is a diff.
//!
//! File inner attributes (`#![…]`, including `//!` module docs) compare per
//! file for files present on both sides. A recipe-created file's inner doc
//! attributes are part of its creation; any other inner attribute on a
//! one-sided file is a diff.
//!
//! Everything else is reported as [`MoveReport::changed`] (same kind and
//! name on both sides, different tokens), [`MoveReport::missing`] (only on
//! the base side) or [`MoveReport::extra`] (only on the head side,
//! including a duplicated item).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;

use crate::excerpt::{ExcerptTree, stage_excerpt};
use crate::{ArchError, canon_item, canon_tokens, read_source};

/// Schema id written by the `moves` CLI output.
pub const SCHEMA: &str = "p11scope-archcheck-moves/2";

/// Accepted differences, explicitly enumerated. Everything else rejects.
/// Each variant names one allowance site in the collector/comparer;
/// `tests/corpus.rs` pins one passing case per variant family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedDiff {
    /// Ignored `use` lines (`Collector::items`, `Item::Use` arm).
    UseLines,
    /// Private → `pub(super)` visibility widening (`compare`, stage 2).
    VisToPubSuper,
    /// Bare recipe-created `mod` declarations, the item handoff into their
    /// new files, and those files' inner doc attributes
    /// (`Collector::mod_item`, `paths_correspond`, `collect_file`).
    RecipeModules,
}

/// The result of comparing one split. Lists carry `"kind name @
/// file:line"` descriptions with the logical module path in brackets when
/// non-root (`changed` carries `"kind name @ base -> head"` plus both
/// paths when they differ), sorted, so two runs of the same comparison
/// print identically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveReport {
    /// Compared items collected on the base side (allowlisted `use` lines,
    /// recipe-created `mod` declarations and new-file doc attributes
    /// excluded).
    pub items_base: usize,
    /// Compared items collected on the head side.
    pub items_head: usize,
    /// Matched items whose file differs between the sides.
    pub moved: usize,
    /// Same kind and name on both sides but different canonical tokens.
    pub changed: Vec<String>,
    /// Items found only on the base side.
    pub missing: Vec<String>,
    /// Items found only on the head side (duplicates land here).
    pub extra: Vec<String>,
    /// Items that matched only after allowing a private-to-`pub(super)`
    /// visibility widening.
    pub visibility_widened: usize,
    /// `pub(crate) use` lines present on the head side but not on the base
    /// side.
    pub reexports_added: usize,
    /// Bare recipe-created `mod` declarations on the head side.
    pub mods_created: usize,
}

impl MoveReport {
    /// True when the comparison found no changed, missing or extra item.
    /// Moved items, allowed visibility widening, recipe-created modules
    /// and added re-exports are the expected shape of a split and do not
    /// fail this check.
    pub fn is_move_only(&self) -> bool {
        self.changed.is_empty() && self.missing.is_empty() && self.extra.is_empty()
    }
}

/// Compare `files` between the `base` and `head` trees.
///
/// Each entry of `files` is resolved against both roots (`base/file` and
/// `head/file`); an absolute entry is used as is. A file that exists on
/// only one side contributes its items to that side (a split child does not
/// exist at base). A file that exists on neither side, or an empty file
/// list, is an [`ArchError::Usage`] error, so a typo in the file list
/// cannot silently verify an empty set. Each side's files are staged as
/// an excerpt crate ([`crate::excerpt`]) whose resolved module paths
/// assign logical paths; files unreachable after `cfg` evaluation
/// contribute no items.
pub fn verify(base: &Path, head: &Path, files: &[PathBuf]) -> Result<MoveReport, ArchError> {
    if files.is_empty() {
        return Err(ArchError::Usage("moves: no files listed".to_owned()));
    }
    // Clean once: edge discovery and staged keys are lexical, while
    // existence probes tolerate spelling. Displays keep the raw
    // spelling for error messages and item descriptions.
    let cleaned: Vec<PathBuf> = files.iter().map(|file| crate::clean_path(file)).collect();
    let mut base_rels = Vec::new();
    let mut head_rels = Vec::new();
    for (raw, file) in files.iter().zip(cleaned.iter()) {
        let base_exists = join(base, file).is_file();
        let head_exists = join(head, file).is_file();
        if !base_exists && !head_exists {
            return Err(ArchError::Usage(format!(
                "moves: {} exists on neither side (base {}, head {})",
                raw.display(),
                base.display(),
                head.display()
            )));
        }
        if base_exists {
            base_rels.push(file.clone());
        }
        if head_exists {
            head_rels.push(file.clone());
        }
    }
    let base_tree = stage_excerpt(base, &base_rels, "excerpt-base")?;
    let head_tree = stage_excerpt(head, &head_rels, "excerpt-head")?;
    let base_set: HashSet<&PathBuf> = base_rels.iter().collect();
    let head_only: HashSet<PathBuf> = head_rels
        .iter()
        .filter(|file| !base_set.contains(file))
        .cloned()
        .collect();
    let mut base_side = Side::default();
    let mut head_side = Side::default();
    for (raw, file) in files.iter().zip(cleaned.iter()) {
        let in_base = base_rels.contains(file);
        let in_head = head_rels.contains(file);
        let rel = raw.display().to_string();
        if in_base {
            collect_file(
                &join(base, file),
                file,
                &rel,
                &base_tree,
                None,
                in_head,
                &mut base_side,
            )?;
        }
        if in_head {
            collect_file(
                &join(head, file),
                file,
                &rel,
                &head_tree,
                Some(&head_only),
                in_base,
                &mut head_side,
            )?;
        }
    }
    Ok(compare(base_side, head_side, &head_tree, &head_only))
}

fn join(root: &Path, file: &Path) -> PathBuf {
    if file.is_absolute() {
        file.to_path_buf()
    } else {
        root.join(file)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Vis {
    Private,
    /// Exactly `pub(super)`: the only accepted widening target.
    Super,
    /// `pub`, `pub(crate)` or `pub(in path)`: rejected widenings.
    Other,
}

/// True for `pub(kind)` with a single-segment `kind` and no `in`.
fn is_pub_kind(restricted: &syn::VisRestricted, kind: &str) -> bool {
    restricted.in_token.is_none()
        && restricted.path.leading_colon.is_none()
        && restricted.path.segments.len() == 1
        && restricted.path.segments[0].ident == kind
}

fn vis_class(vis: &syn::Visibility) -> Vis {
    match vis {
        syn::Visibility::Inherited => Vis::Private,
        syn::Visibility::Public(_) => Vis::Other,
        syn::Visibility::Restricted(restricted) => {
            // `pub(self)` is private. Only `pub(super)` is an accepted
            // widening; `pub(crate)` and `pub(in path)` exceed the split
            // root the mover may widen to.
            if is_pub_kind(restricted, "self") {
                Vis::Private
            } else if is_pub_kind(restricted, "super") {
                Vis::Super
            } else {
                Vis::Other
            }
        }
    }
}

/// Canonical text with any leading visibility stripped: outer
/// attributes are skipped, then one `pub` / `pub(...)` group is
/// dropped. Every bare record derives from this one site (the
/// per-kind arms only supply kind, name and span); malformed input
/// strips nothing, so bare equals norm rather than inventing text.
fn strip_vis(canon: &str) -> String {
    stripped_vis(canon).unwrap_or_else(|| canon.to_owned())
}

fn stripped_vis(canon: &str) -> Option<String> {
    let parts: Vec<&str> = canon.split('\x1f').collect();
    let mut index = 0;
    while parts.get(index).is_some_and(|part| part.starts_with("p:#"))
        && parts.get(index + 1) == Some(&"g<[]")
    {
        index = skip_group(&parts, index + 1)?;
    }
    let attrs = &parts[..index];
    if parts.get(index) == Some(&"i:pub") {
        index += 1;
        if parts.get(index).is_some_and(|part| part.starts_with("g<")) {
            index = skip_group(&parts, index)?;
        }
    }
    if index >= parts.len() {
        // Nothing but visibility: malformed, keep it whole.
        return None;
    }
    let mut kept = attrs.to_vec();
    kept.extend_from_slice(&parts[index..]);
    Some(kept.join("\x1f"))
}

/// Index just past the group opening at `open`, balanced over nested
/// groups; `None` when the group never closes.
fn skip_group(parts: &[&str], open: usize) -> Option<usize> {
    let mut depth = 0;
    let mut index = open;
    while index < parts.len() {
        if parts[index].starts_with("g<") {
            depth += 1;
        } else if parts[index] == "g>" {
            depth -= 1;
            if depth == 0 {
                return Some(index + 1);
            }
        }
        index += 1;
    }
    None
}

#[derive(Debug)]
struct NormItem {
    kind: String,
    name: String,
    /// Full canonical token sequence, visibility included.
    norm: String,
    /// Canonical token sequence with the visibility stripped.
    bare: String,
    vis: Vis,
    /// Display path (root-joined) for descriptions.
    file: String,
    /// The listed path as given, for base/head file identity.
    rel: String,
    /// Logical module path of the item (file position + inline stack).
    path: Vec<String>,
    /// Logical module path of the containing file.
    file_path: Vec<String>,
    line: usize,
}

impl NormItem {
    fn describe(&self) -> String {
        let mut text = format!("{} {} @ {}:{}", self.kind, self.name, self.file, self.line);
        if !self.path.is_empty() {
            text.push_str(&format!(" [in {}]", self.path.join("::")));
        }
        text
    }
}

/// `(root)`-aware display of a logical path for changed entries.
fn show_path(path: &[String]) -> String {
    if path.is_empty() {
        "(root)".to_owned()
    } else {
        path.join("::")
    }
}

#[derive(Debug, Default)]
struct Side {
    items: Vec<NormItem>,
    /// Canonical `use` texts with multiplicity.
    uses: HashMap<String, usize>,
    /// Canonical `pub(crate) use` texts with multiplicity.
    reexports: HashMap<String, usize>,
    /// Bare recipe-created `mod` declarations (head side only).
    mods_created: usize,
}

/// Collect one file into `side`, once per resolved home module path.
///
/// `rel` is the listed path (tree key); `tree` is this side's staged
/// excerpt tree; `recipe_new` is `Some` on the head side with the
/// head-only rels (the [`AllowedDiff::RecipeModules`] allowlist) and
/// `None` on the base side; `other_side` tells whether the file also
/// exists on the other side (file inner attributes compare only then; a
/// one-sided file contributes only its non-doc inner attributes, which
/// always reject). A file with no home (unreachable after `cfg`
/// evaluation) contributes nothing: it is not compiled.
fn collect_file(
    path: &Path,
    rel: &Path,
    display_rel: &str,
    tree: &ExcerptTree,
    recipe_new: Option<&HashSet<PathBuf>>,
    other_side: bool,
    side: &mut Side,
) -> Result<(), ArchError> {
    let text = read_source(path)?;
    let file = syn::parse_file(&text)
        .map_err(|error| ArchError::parse(path.display().to_string(), error))?;
    let display = path.display().to_string();
    let Some(homes) = tree.homes.get(rel) else {
        return Ok(());
    };
    // A cfg-dead file contributes nothing (its text is not compiled);
    // a malformed live predicate refuses before any comparison.
    match crate::ra_cfg::file_inner_active(&file, &tree.cfg) {
        Ok(false) => return Ok(()),
        Err(line) => {
            return Err(ArchError::Unsupported {
                file: display,
                line,
                kind: crate::RefusalKind::InvalidCfg,
            });
        }
        Ok(true) => {}
    }
    if let Err(line) = crate::ra_cfg::validate_file_cfg(&file, &tree.cfg) {
        return Err(ArchError::Unsupported {
            file: display,
            line,
            kind: crate::RefusalKind::InvalidCfg,
        });
    }
    for file_path in homes.clone() {
        let mut collector = Collector {
            side: &mut *side,
            tree,
            recipe_new,
            file: display.clone(),
            rel: display_rel.to_owned(),
            file_path,
            mod_path: Vec::new(),
            verbatim: 0,
        };
        collector.inner_attrs(&file.attrs, other_side);
        collector.items(&file.items)?;
    }
    Ok(())
}

struct Collector<'a> {
    side: &'a mut Side,
    tree: &'a ExcerptTree,
    /// Head-only rels when this is the head side (recipe allowlist on),
    /// `None` on the base side (no allowlist).
    recipe_new: Option<&'a HashSet<PathBuf>>,
    file: String,
    rel: String,
    /// Logical module path of the containing file.
    file_path: Vec<String>,
    /// Enclosing inline modules within the file.
    mod_path: Vec<String>,
    verbatim: usize,
}

impl Collector<'_> {
    /// Full logical path of items at the current position.
    fn full_path(&self) -> Vec<String> {
        let mut path = self.file_path.clone();
        path.extend(self.mod_path.iter().cloned());
        path
    }

    fn push(
        &mut self,
        kind: &str,
        name: String,
        norm: String,
        bare: String,
        vis: Vis,
        line: usize,
    ) {
        self.side.items.push(NormItem {
            kind: kind.to_owned(),
            name,
            norm,
            bare,
            vis,
            file: self.file.clone(),
            rel: self.rel.clone(),
            path: self.full_path(),
            file_path: self.file_path.clone(),
            line,
        });
    }

    /// One visibility-carrying entry: the bare text always strips
    /// through [`strip_vis`], so every per-kind arm shares the one
    /// stripping decision.
    fn push_stripped(
        &mut self,
        kind: &str,
        name: String,
        norm: String,
        vis: &syn::Visibility,
        line: usize,
    ) {
        let bare = strip_vis(&norm);
        self.push(kind, name, norm, bare, vis_class(vis), line);
    }

    fn verbatim_name(&mut self) -> String {
        let name = format!("verbatim#{}", self.verbatim);
        self.verbatim += 1;
        name
    }

    fn unsupported(&self, kind: crate::RefusalKind, line: usize) -> ArchError {
        ArchError::Unsupported {
            file: self.file.clone(),
            line,
            kind,
        }
    }

    /// Whether `item` is compiled under this side's configuration.
    /// Verbatim items carry no separable attributes and inherit
    /// enclosing activity (their textual comparison is unchanged).
    fn item_live(&self, item: &syn::Item) -> Result<bool, ArchError> {
        let Some(attrs) = item_attrs(item) else {
            return Ok(true);
        };
        crate::ra_cfg::cfg_live(attrs, &self.tree.cfg)
            .map_err(|predicate| self.unsupported(crate::RefusalKind::InvalidCfg, predicate))
    }

    /// Whether an associated item is compiled.
    fn assoc_live(&self, item: &syn::ImplItem) -> Result<bool, ArchError> {
        let Some(attrs) = assoc_attrs(item) else {
            return Ok(true);
        };
        crate::ra_cfg::cfg_live(attrs, &self.tree.cfg)
            .map_err(|predicate| self.unsupported(crate::RefusalKind::InvalidCfg, predicate))
    }

    /// Whether a foreign item is compiled.
    fn foreign_live(&self, item: &syn::ForeignItem) -> Result<bool, ArchError> {
        let Some(attrs) = foreign_attrs(item) else {
            return Ok(true);
        };
        crate::ra_cfg::cfg_live(attrs, &self.tree.cfg)
            .map_err(|predicate| self.unsupported(crate::RefusalKind::InvalidCfg, predicate))
    }

    /// File inner attributes (`#![…]`) as one `inner` entry named for the
    /// file. Both-sided files compare the complete attribute list (empty
    /// matches empty); one-sided files contribute only non-doc attributes,
    /// which always reject — a recipe-created file may carry module docs,
    /// nothing else.
    fn inner_attrs(&mut self, attrs: &[syn::Attribute], other_side: bool) {
        let mut kept: Vec<&syn::Attribute> = Vec::new();
        for attr in attrs {
            if other_side || !crate::attr_path_is(attr.path(), "doc") {
                kept.push(attr);
            }
        }
        if kept.is_empty() && !other_side {
            return;
        }
        let mut tokens = proc_macro2::TokenStream::new();
        for attr in kept {
            attr.to_tokens(&mut tokens);
        }
        let norm = canon_tokens(&tokens);
        // The entry sits at the file itself, not inside any inline module.
        let saved = std::mem::take(&mut self.mod_path);
        self.push(
            "inner",
            self.rel.clone(),
            norm.clone(),
            norm,
            Vis::Private,
            0,
        );
        self.mod_path = saved;
    }

    /// One `mod` envelope entry plus, for inline blocks, the body items
    /// under the extended path. The envelope is the declaration shape
    /// with the body removed (outer and inner attributes, visibility,
    /// name, `#[path]`), so an inline module and its extracted
    /// declaration prove each other. Only a bare head-side declaration
    /// for a recipe-created file is allowlisted
    /// ([`AllowedDiff::RecipeModules]).
    fn mod_item(&mut self, item: &syn::ItemMod) -> Result<(), ArchError> {
        let name = item.ident.to_string();
        let mut envelope_path = self.full_path();
        envelope_path.push(name.clone());
        // Explicit token construction (formless by design): outer and
        // inner attributes in order, then visibility, `mod` and the
        // name. Inner attributes compare here rather than refusing;
        // moving them between the inline braces and an extracted
        // file top is a difference (the recipe allowlist question for
        // extracted inner attributes stays open; see the crate README).
        let mut tokens = proc_macro2::TokenStream::new();
        for attr in &item.attrs {
            attr.to_tokens(&mut tokens);
        }
        item.vis.to_tokens(&mut tokens);
        item.mod_token.to_tokens(&mut tokens);
        item.ident.to_tokens(&mut tokens);
        let norm = canon_tokens(&tokens);
        let line = item.span().start().line;
        let bare_decl = item.content.is_none()
            && item.attrs.is_empty()
            && matches!(item.vis, syn::Visibility::Inherited);
        if bare_decl
            && let Some(new) = self.recipe_new
            && let Some(target) = self.tree.file_at.get(&envelope_path)
            && new.contains(target)
        {
            self.side.mods_created += 1;
        } else {
            let saved = std::mem::take(&mut self.mod_path);
            let display = envelope_path.join("::");
            self.push("mod", display, norm.clone(), norm, Vis::Private, line);
            self.mod_path = saved;
        }
        if let Some((_, content)) = &item.content {
            self.mod_path.push(name);
            self.items(content)?;
            self.mod_path.pop();
        }
        Ok(())
    }

    fn items(&mut self, items: &[syn::Item]) -> Result<(), ArchError> {
        for item in items {
            // cfg-gated items are not compiled: only live items
            // compare. A predicate that cannot be proved fails the
            // whole comparison rather than inventing inventory.
            if !self.item_live(item)? {
                continue;
            }
            match item {
                syn::Item::Use(item_use) => {
                    // Allowlist: `AllowedDiff::UseLines`.
                    let norm = canon_item(item_use);
                    *self.side.uses.entry(norm.clone()).or_insert(0) += 1;
                    if is_pub_crate_use(item_use) {
                        *self.side.reexports.entry(norm).or_insert(0) += 1;
                    }
                }
                syn::Item::Mod(item_mod) => self.mod_item(item_mod)?,
                syn::Item::Fn(item_fn) => {
                    self.push_stripped(
                        "fn",
                        item_fn.sig.ident.to_string(),
                        canon_item(item_fn),
                        &item_fn.vis,
                        item_fn.span().start().line,
                    );
                }
                syn::Item::Struct(item) => {
                    self.push_stripped(
                        "struct",
                        item.ident.to_string(),
                        canon_item(item),
                        &item.vis,
                        item.span().start().line,
                    );
                }
                syn::Item::Enum(item) => {
                    self.push_stripped(
                        "enum",
                        item.ident.to_string(),
                        canon_item(item),
                        &item.vis,
                        item.span().start().line,
                    );
                }
                syn::Item::Union(item) => {
                    self.push_stripped(
                        "union",
                        item.ident.to_string(),
                        canon_item(item),
                        &item.vis,
                        item.span().start().line,
                    );
                }
                syn::Item::Const(item) => {
                    self.push_stripped(
                        "const",
                        item.ident.to_string(),
                        canon_item(item),
                        &item.vis,
                        item.span().start().line,
                    );
                }
                syn::Item::Static(item) => {
                    self.push_stripped(
                        "static",
                        item.ident.to_string(),
                        canon_item(item),
                        &item.vis,
                        item.span().start().line,
                    );
                }
                syn::Item::Type(item) => {
                    self.push_stripped(
                        "type",
                        item.ident.to_string(),
                        canon_item(item),
                        &item.vis,
                        item.span().start().line,
                    );
                }
                syn::Item::Trait(item) => {
                    self.push_stripped(
                        "trait",
                        item.ident.to_string(),
                        canon_item(item),
                        &item.vis,
                        item.span().start().line,
                    );
                }
                syn::Item::TraitAlias(item) => {
                    self.push_stripped(
                        "trait-alias",
                        item.ident.to_string(),
                        canon_item(item),
                        &item.vis,
                        item.span().start().line,
                    );
                }
                syn::Item::Impl(item) => self.impl_block(item)?,
                syn::Item::ForeignMod(item) => self.foreign_block(item)?,
                syn::Item::Macro(item) => {
                    let name = item
                        .ident
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| format!("{}!", path_text(&item.mac.path)));
                    let norm = canon_item(item);
                    let line = item.span().start().line;
                    self.push("macro", name, norm.clone(), norm, Vis::Private, line);
                }
                syn::Item::ExternCrate(item) => {
                    let name = item
                        .rename
                        .as_ref()
                        .map(|(_, renamed)| renamed.to_string())
                        .unwrap_or_else(|| item.ident.to_string());
                    self.push_stripped(
                        "extern-crate",
                        name,
                        canon_item(item),
                        &item.vis,
                        item.span().start().line,
                    );
                }
                syn::Item::Verbatim(tokens) => {
                    let norm = canon_tokens(tokens);
                    let name = self.verbatim_name();
                    // Verbatim carries no span; use line 0 so a description
                    // never claims a false position.
                    self.push("verbatim", name, norm.clone(), norm, Vis::Private, 0);
                }
                _ => {
                    // `syn::Item` is `#[non_exhaustive]`: future variants
                    // refuse rather than compare blindly.
                    let line = item.span().start().line;
                    return Err(self.unsupported(crate::RefusalKind::UnhandledItem, line));
                }
            }
        }
        Ok(())
    }

    /// One entry per associated item, each prefixed with the full impl
    /// header, plus one `impl` entry for an empty block.
    ///
    /// The header is the whole [`syn::ItemImpl`] with its items removed,
    /// canonicalized token-wise, so outer attributes, `default`, `unsafe`,
    /// generics, trait polarity and path, self type and the `where` clause
    /// all prove out. A split keeps each method's header identical on both
    /// sides; only the methods move. Empty blocks (notably marker trait
    /// impls) have no associated item to carry the header, so the block
    /// itself is the entry: deleting one is a missing item.
    fn impl_block(&mut self, item: &syn::ItemImpl) -> Result<(), ArchError> {
        let mut headless = item.clone();
        headless.items = Vec::new();
        let header = canon_item(&headless);
        if item.items.is_empty() {
            self.push(
                "impl",
                impl_block_name(item),
                header.clone(),
                header,
                Vis::Private,
                item.span().start().line,
            );
            return Ok(());
        }
        let owner = ty_simple_name(&item.self_ty);
        for associated in &item.items {
            if !self.assoc_live(associated)? {
                continue;
            }
            match associated {
                syn::ImplItem::Fn(method) => {
                    let norm = canon_item(method);
                    let name = format!("{owner}::{}", method.sig.ident);
                    let line = method.span().start().line;
                    self.push(
                        "method",
                        name,
                        format!("{header} {norm}"),
                        format!("{header} {}", strip_vis(&norm)),
                        vis_class(&method.vis),
                        line,
                    );
                }
                syn::ImplItem::Const(associated) => {
                    let norm = canon_item(associated);
                    let name = format!("{owner}::{}", associated.ident);
                    let line = associated.span().start().line;
                    self.push(
                        "assoc-const",
                        name,
                        format!("{header} {norm}"),
                        format!("{header} {}", strip_vis(&norm)),
                        vis_class(&associated.vis),
                        line,
                    );
                }
                syn::ImplItem::Type(associated) => {
                    let norm = format!("{header} {}", canon_item(associated));
                    let name = format!("{owner}::{}", associated.ident);
                    let line = associated.span().start().line;
                    self.push("assoc-type", name, norm.clone(), norm, Vis::Private, line);
                }
                syn::ImplItem::Macro(associated) => {
                    let norm = format!("{header} {}", canon_item(associated));
                    let name = format!("{owner}::{}!", path_text(&associated.mac.path));
                    let line = associated.span().start().line;
                    self.push("assoc-macro", name, norm.clone(), norm, Vis::Private, line);
                }
                syn::ImplItem::Verbatim(tokens) => {
                    let norm = format!("{header} {}", canon_tokens(tokens));
                    let name = format!("{owner}::{}", self.verbatim_name());
                    self.push("assoc-verbatim", name, norm.clone(), norm, Vis::Private, 0);
                }
                _ => {
                    let line = associated.span().start().line;
                    return Err(self.unsupported(crate::RefusalKind::UnhandledImplItem, line));
                }
            }
        }
        Ok(())
    }

    /// One entry per foreign item, each prefixed with the full extern
    /// block header (attributes, unsafety, ABI), plus one `extern` entry
    /// for an empty block — the same shape as [`impl_block`](Self::impl_block).
    fn foreign_block(&mut self, item: &syn::ItemForeignMod) -> Result<(), ArchError> {
        let mut headless = item.clone();
        headless.items = Vec::new();
        let header = canon_item(&headless);
        if item.items.is_empty() {
            self.push(
                "extern",
                extern_block_name(item),
                header.clone(),
                header,
                Vis::Private,
                item.span().start().line,
            );
            return Ok(());
        }
        for foreign in &item.items {
            if !self.foreign_live(foreign)? {
                continue;
            }
            self.foreign_item(&header, foreign)?;
        }
        Ok(())
    }

    fn foreign_item(&mut self, header: &str, item: &syn::ForeignItem) -> Result<(), ArchError> {
        match item {
            syn::ForeignItem::Fn(foreign) => {
                let norm = canon_item(foreign);
                let line = foreign.span().start().line;
                self.push(
                    "extern-fn",
                    foreign.sig.ident.to_string(),
                    format!("{header} {norm}"),
                    format!("{header} {}", strip_vis(&norm)),
                    vis_class(&foreign.vis),
                    line,
                );
            }
            syn::ForeignItem::Static(foreign) => {
                let norm = canon_item(foreign);
                let line = foreign.span().start().line;
                self.push(
                    "extern-static",
                    foreign.ident.to_string(),
                    format!("{header} {norm}"),
                    format!("{header} {}", strip_vis(&norm)),
                    vis_class(&foreign.vis),
                    line,
                );
            }
            syn::ForeignItem::Type(foreign) => {
                let norm = canon_item(foreign);
                let line = foreign.span().start().line;
                self.push(
                    "extern-type",
                    foreign.ident.to_string(),
                    format!("{header} {norm}"),
                    format!("{header} {}", strip_vis(&norm)),
                    vis_class(&foreign.vis),
                    line,
                );
            }
            syn::ForeignItem::Macro(foreign) => {
                let norm = format!("{header} {}", canon_item(foreign));
                let line = foreign.span().start().line;
                self.push(
                    "extern-macro",
                    format!("{}!", path_text(&foreign.mac.path)),
                    norm.clone(),
                    norm,
                    Vis::Private,
                    line,
                );
            }
            syn::ForeignItem::Verbatim(tokens) => {
                let norm = format!("{header} {}", canon_tokens(tokens));
                let name = self.verbatim_name();
                self.push("extern-verbatim", name, norm.clone(), norm, Vis::Private, 0);
            }
            _ => {
                let line = item.span().start().line;
                return Err(self.unsupported(crate::RefusalKind::UnhandledForeignItem, line));
            }
        }
        Ok(())
    }
}

/// Display name of an empty extern block: the ABI when written, else bare
/// `extern`. Unsafety and attributes still prove out through the header
/// tokens.
fn extern_block_name(item: &syn::ItemForeignMod) -> String {
    match item.abi.name.as_ref() {
        Some(abi) => format!("extern {}", abi.value()),
        None => "extern".to_owned(),
    }
}

fn is_pub_crate_use(item: &syn::ItemUse) -> bool {
    matches!(
        &item.vis,
        syn::Visibility::Restricted(restricted)
            if restricted.in_token.is_none()
                && restricted.path.leading_colon.is_none()
                && restricted.path.segments.len() == 1
                && restricted.path.segments[0].ident == "crate"
    )
}

/// Outer attributes of an item for cfg gating, or `None` for
/// verbatim items (opaque tokens inherit enclosing activity).
fn item_attrs(item: &syn::Item) -> Option<&[syn::Attribute]> {
    let attrs = match item {
        syn::Item::Const(item) => &item.attrs,
        syn::Item::Enum(item) => &item.attrs,
        syn::Item::ExternCrate(item) => &item.attrs,
        syn::Item::Fn(item) => &item.attrs,
        syn::Item::ForeignMod(item) => &item.attrs,
        syn::Item::Impl(item) => &item.attrs,
        syn::Item::Macro(item) => &item.attrs,
        syn::Item::Mod(item) => &item.attrs,
        syn::Item::Static(item) => &item.attrs,
        syn::Item::Struct(item) => &item.attrs,
        syn::Item::Trait(item) => &item.attrs,
        syn::Item::TraitAlias(item) => &item.attrs,
        syn::Item::Type(item) => &item.attrs,
        syn::Item::Union(item) => &item.attrs,
        syn::Item::Use(item) => &item.attrs,
        syn::Item::Verbatim(_) => return None,
        _ => return None,
    };
    Some(attrs)
}

/// Outer attributes of an associated item, or `None` for verbatim
/// entries (opaque tokens inherit enclosing activity).
fn assoc_attrs(item: &syn::ImplItem) -> Option<&[syn::Attribute]> {
    match item {
        syn::ImplItem::Const(item) => Some(&item.attrs),
        syn::ImplItem::Fn(item) => Some(&item.attrs),
        syn::ImplItem::Type(item) => Some(&item.attrs),
        syn::ImplItem::Macro(item) => Some(&item.attrs),
        syn::ImplItem::Verbatim(_) => None,
        _ => None,
    }
}

/// Outer attributes of a foreign item, or `None` for verbatim
/// entries (opaque tokens inherit enclosing activity).
fn foreign_attrs(item: &syn::ForeignItem) -> Option<&[syn::Attribute]> {
    match item {
        syn::ForeignItem::Fn(item) => Some(&item.attrs),
        syn::ForeignItem::Static(item) => Some(&item.attrs),
        syn::ForeignItem::Type(item) => Some(&item.attrs),
        syn::ForeignItem::Macro(item) => Some(&item.attrs),
        syn::ForeignItem::Verbatim(_) => None,
        _ => None,
    }
}

fn path_text(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

/// Display name of an empty impl block: the trait (with `!` polarity)
/// and self type, or the self type for an inherent block. Generic
/// arguments are dropped here; they still prove out through the header
/// tokens, so two headers for one name compare as changed, not as a match.
fn impl_block_name(item: &syn::ItemImpl) -> String {
    let owner = ty_simple_name(&item.self_ty);
    match &item.trait_ {
        Some((polarity, path, _)) => {
            let negative = if polarity.is_some() { "!" } else { "" };
            format!("{negative}{} for {owner}", path_text(path))
        }
        None => format!("inherent {owner}"),
    }
}

/// The shortest readable name of a self type: the last path segment, or
/// the full canonical type when it is not a plain path.
fn ty_simple_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(typed) if typed.qself.is_none() => typed
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_else(|| canon_item(ty)),
        syn::Type::Reference(reference) => ty_simple_name(&reference.elem),
        _ => canon_item(ty),
    }
}

/// True when the head item's logical path corresponds to the base
/// item's: either identical, or the recipe handoff — the head file path
/// extends the base file path only through modules whose files are new on
/// the head side, with an identical inline stack. A move between
/// pre-existing modules never corresponds.
fn paths_correspond(
    base_item: &NormItem,
    head_item: &NormItem,
    head_tree: &ExcerptTree,
    head_only: &HashSet<PathBuf>,
) -> bool {
    if base_item.path == head_item.path {
        return true;
    }
    let base_stack = &base_item.path[base_item.file_path.len()..];
    let head_stack = &head_item.path[head_item.file_path.len()..];
    if base_stack != head_stack {
        return false;
    }
    if head_item.file_path.len() <= base_item.file_path.len()
        || !head_item.file_path.starts_with(&base_item.file_path)
    {
        return false;
    }
    // Every extra file segment must be a recipe-created module.
    for end in base_item.file_path.len() + 1..=head_item.file_path.len() {
        let prefix = &head_item.file_path[..end];
        let Some(file) = head_tree.file_at.get(prefix) else {
            return false;
        };
        if !head_only.contains(file) {
            return false;
        }
    }
    true
}

fn compare(
    base: Side,
    head: Side,
    head_tree: &ExcerptTree,
    head_only: &HashSet<PathBuf>,
) -> MoveReport {
    let mut base_matched = vec![false; base.items.len()];
    let mut head_matched = vec![false; head.items.len()];
    let mut moved = 0;
    let mut visibility_widened = 0;

    // Stage 1: exact canonical-token matches with corresponding paths,
    // preferring same-file pairs so only genuine cross-file matches count
    // as moved.
    let mut base_by_norm: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, item) in base.items.iter().enumerate() {
        base_by_norm
            .entry(item.norm.as_str())
            .or_default()
            .push(index);
    }
    for (head_index, head_item) in head.items.iter().enumerate() {
        let Some(candidates) = base_by_norm.get_mut(head_item.norm.as_str()) else {
            continue;
        };
        // Same-file pairs first, but only among path-corresponding
        // candidates; the list itself is never filtered, so later head
        // items still see every base index.
        let position = candidates
            .iter()
            .position(|base_index| {
                base.items[*base_index].rel == head_item.rel
                    && paths_correspond(&base.items[*base_index], head_item, head_tree, head_only)
            })
            .or_else(|| {
                candidates.iter().position(|base_index| {
                    paths_correspond(&base.items[*base_index], head_item, head_tree, head_only)
                })
            });
        let Some(position) = position else {
            continue;
        };
        let base_index = candidates.swap_remove(position);
        base_matched[base_index] = true;
        head_matched[head_index] = true;
        if base.items[base_index].rel != head_item.rel {
            moved += 1;
        }
    }

    // Stage 2: visibility-insensitive matches where the widening is
    // private to `pub(super)` and the paths correspond. Allowlist:
    // `AllowedDiff::VisToPubSuper`.
    let mut base_by_bare: HashMap<(&str, &str, &str), Vec<usize>> = HashMap::new();
    for (index, item) in base.items.iter().enumerate() {
        if !base_matched[index] {
            base_by_bare
                .entry((item.kind.as_str(), item.name.as_str(), item.bare.as_str()))
                .or_default()
                .push(index);
        }
    }
    for (head_index, head_item) in head.items.iter().enumerate() {
        if head_matched[head_index] {
            continue;
        }
        let key = (
            head_item.kind.as_str(),
            head_item.name.as_str(),
            head_item.bare.as_str(),
        );
        let Some(candidates) = base_by_bare.get_mut(&key) else {
            continue;
        };
        let Some(position) = candidates.iter().position(|base_index| {
            let before = &base.items[*base_index];
            before.vis == Vis::Private
                && head_item.vis == Vis::Super
                && paths_correspond(before, head_item, head_tree, head_only)
        }) else {
            continue;
        };
        let base_index = candidates.swap_remove(position);
        base_matched[base_index] = true;
        head_matched[head_index] = true;
        visibility_widened += 1;
        if base.items[base_index].rel != head_item.rel {
            moved += 1;
        }
    }

    // Stage 3: same kind and name on both sides means changed; the rest
    // is missing or extra.
    let mut base_by_name: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
    for (index, item) in base.items.iter().enumerate() {
        if !base_matched[index] {
            base_by_name
                .entry((item.kind.as_str(), item.name.as_str()))
                .or_default()
                .push(index);
        }
    }
    let mut changed = Vec::new();
    for (head_index, head_item) in head.items.iter().enumerate() {
        if head_matched[head_index] {
            continue;
        }
        let key = (head_item.kind.as_str(), head_item.name.as_str());
        if let Some(candidates) = base_by_name.get_mut(&key)
            && let Some(base_index) = candidates.pop()
        {
            base_matched[base_index] = true;
            head_matched[head_index] = true;
            let before = &base.items[base_index];
            let mut entry = format!(
                "{} {} @ {}:{} -> {}:{}",
                head_item.kind,
                head_item.name,
                before.file,
                before.line,
                head_item.file,
                head_item.line
            );
            if before.path != head_item.path {
                entry.push_str(&format!(
                    " [{}] -> [{}]",
                    show_path(&before.path),
                    show_path(&head_item.path)
                ));
            }
            changed.push(entry);
        }
    }
    let mut missing: Vec<String> = base
        .items
        .iter()
        .enumerate()
        .filter(|(index, _)| !base_matched[*index])
        .map(|(_, item)| item.describe())
        .collect();
    let mut extra: Vec<String> = head
        .items
        .iter()
        .enumerate()
        .filter(|(index, _)| !head_matched[*index])
        .map(|(_, item)| item.describe())
        .collect();
    changed.sort();
    missing.sort();
    extra.sort();

    let mut reexports_added = 0;
    for (text, head_count) in &head.reexports {
        let base_count = base.reexports.get(text).copied().unwrap_or(0);
        reexports_added += head_count.saturating_sub(base_count);
    }

    MoveReport {
        items_base: base.items.len(),
        items_head: head.items.len(),
        moved,
        changed,
        missing,
        extra,
        visibility_widened,
        reexports_added,
        mods_created: head.mods_created,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(items: Vec<syn::Item>) -> Side {
        let tree = ExcerptTree::default();
        let mut side = Side::default();
        let mut collector = Collector {
            side: &mut side,
            tree: &tree,
            recipe_new: None,
            file: "test.rs".to_owned(),
            rel: "test.rs".to_owned(),
            file_path: Vec::new(),
            mod_path: Vec::new(),
            verbatim: 0,
        };
        collector.items(&items).unwrap();
        side
    }

    /// `strip_vis` agrees with the syn-level strip (clone, force
    /// `Inherited`, canonicalize) on every visibility-carrying shape:
    /// each `pub` form strips, private items pass through, and inner
    /// `pub` tokens (fields) survive.
    #[test]
    fn strip_vis_matches_syn_strip_on_every_shape() {
        fn syn_stripped(item: &syn::Item) -> String {
            match item {
                syn::Item::Fn(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    canon_item(&bare)
                }
                syn::Item::Struct(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    canon_item(&bare)
                }
                syn::Item::Enum(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    canon_item(&bare)
                }
                syn::Item::Union(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    canon_item(&bare)
                }
                syn::Item::Const(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    canon_item(&bare)
                }
                syn::Item::Static(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    canon_item(&bare)
                }
                syn::Item::Type(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    canon_item(&bare)
                }
                syn::Item::Trait(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    canon_item(&bare)
                }
                syn::Item::TraitAlias(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    canon_item(&bare)
                }
                syn::Item::ExternCrate(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    canon_item(&bare)
                }
                _ => panic!("unexpected shape in battery"),
            }
        }
        let battery = [
            "pub fn f() {}",
            "fn f() {}",
            "#[allow(dead_code)] pub(crate) fn f() {}",
            "/// Doc.\npub(super) fn f() {}",
            "pub struct S;",
            "pub struct T { pub x: u8 }",
            "struct U;",
            "pub enum E { A }",
            "pub union U { x: u32 }",
            "pub const C: u32 = 1;",
            "const D: u32 = 1;",
            "pub static S: u32 = 1;",
            "pub type T = u32;",
            "#[allow(dead_code)] pub(in crate::m) type T = u32;",
            "pub trait T {}",
            "pub trait T2 = Clone;",
            "pub extern crate foo;",
            "extern crate bar;",
        ];
        for source in battery {
            let item: syn::Item = syn::parse_str(source).unwrap();
            let norm = canon_item(&item);
            assert_eq!(
                strip_vis(&norm),
                syn_stripped(&item),
                "mismatch for {source:?}"
            );
            if source.contains("pub ") || source.contains("pub(") {
                assert_ne!(strip_vis(&norm), norm, "no strip for {source:?}");
            } else {
                assert_eq!(strip_vis(&norm), norm, "stripped private {source:?}");
            }
        }
        // Associated and foreign items strip the same way (the header
        // prefix is added by the caller, never stripped).
        for source in ["pub fn m(&self) {}", "pub const C: u32 = 1;"] {
            let item: syn::ImplItem = syn::parse_str(source).unwrap();
            let norm = canon_item(&item);
            let bare = strip_vis(&norm);
            assert_ne!(bare, norm, "no strip for {source:?}");
            assert!(!bare.starts_with("i:pub\x1f"), "vis left in {bare:?}");
        }
        for source in [
            "pub fn f();",
            "pub static S: u32;",
            "pub type T;",
            "fn g();",
        ] {
            let item: syn::ForeignItem = syn::parse_str(source).unwrap();
            let norm = canon_item(&item);
            let bare = strip_vis(&norm);
            if source.starts_with("pub ") {
                assert_ne!(bare, norm, "no strip for {source:?}");
            } else {
                assert_eq!(bare, norm, "stripped private {source:?}");
            }
        }
        // Malformed input strips nothing instead of inventing text.
        assert_eq!(strip_vis("i:pub"), "i:pub");
        assert_eq!(strip_vis("p:#a\x1fg<["), "p:#a\x1fg<[");
    }

    /// The three `Verbatim` arms never arise from `parse_file`, so the
    /// integration corpus cannot reach them; they compare token streams
    /// rather than refuse.
    #[test]
    fn verbatim_arms_compare_token_streams() {
        let tokens_a: proc_macro2::TokenStream = "\"a  b\"".parse().unwrap();
        let tokens_b: proc_macro2::TokenStream = "\"a b\"".parse().unwrap();
        let same_a = collect(vec![syn::Item::Verbatim(tokens_a.clone())]);
        let same_b = collect(vec![syn::Item::Verbatim(tokens_a.clone())]);
        assert_eq!(same_a.items.len(), 1);
        assert_eq!(same_a.items[0].kind, "verbatim");
        assert_eq!(same_a.items[0].norm, same_b.items[0].norm);
        let diff = collect(vec![syn::Item::Verbatim(tokens_b.clone())]);
        assert_ne!(same_a.items[0].norm, diff.items[0].norm);

        let assoc = syn::Item::Impl(syn::ItemImpl {
            attrs: Vec::new(),
            defaultness: None,
            unsafety: None,
            impl_token: Default::default(),
            generics: Default::default(),
            trait_: None,
            self_ty: Box::new(syn::parse_str("S").unwrap()),
            brace_token: Default::default(),
            items: vec![syn::ImplItem::Verbatim(tokens_a.clone())],
        });
        let side = collect(vec![assoc]);
        assert_eq!(side.items.len(), 1);
        assert_eq!(side.items[0].kind, "assoc-verbatim");
        let assoc_b = syn::Item::Impl(syn::ItemImpl {
            attrs: Vec::new(),
            defaultness: None,
            unsafety: None,
            impl_token: Default::default(),
            generics: Default::default(),
            trait_: None,
            self_ty: Box::new(syn::parse_str("S").unwrap()),
            brace_token: Default::default(),
            items: vec![syn::ImplItem::Verbatim(tokens_b.clone())],
        });
        let side_b = collect(vec![assoc_b]);
        assert_ne!(side.items[0].norm, side_b.items[0].norm);

        let foreign = syn::Item::ForeignMod(syn::ItemForeignMod {
            attrs: Vec::new(),
            unsafety: None,
            abi: syn::Abi {
                extern_token: Default::default(),
                name: None,
            },
            brace_token: Default::default(),
            items: vec![syn::ForeignItem::Verbatim(tokens_a)],
        });
        let side = collect(vec![foreign]);
        assert_eq!(side.items.len(), 1);
        assert_eq!(side.items[0].kind, "extern-verbatim");
        let foreign_b = syn::Item::ForeignMod(syn::ItemForeignMod {
            attrs: Vec::new(),
            unsafety: None,
            abi: syn::Abi {
                extern_token: Default::default(),
                name: None,
            },
            brace_token: Default::default(),
            items: vec![syn::ForeignItem::Verbatim(tokens_b)],
        });
        let side_b = collect(vec![foreign_b]);
        assert_ne!(side.items[0].norm, side_b.items[0].norm);
    }
}
