// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Move-only verification for wave 1 splits.
//!
//! [`verify`] parses the listed files on both sides with `syn` and compares
//! the multiset of items (functions, methods, types, constants, statics,
//! trait impls, foreign items, macros) by normalised token text.
//!
//! Ignored differences (the plan's comparison rules):
//!
//! * `use` items (including the `use super::*;` a child gains and the
//!   `pub(crate) use child::Item;` re-exports the old parent gains; the
//!   latter are additionally counted in
//!   [`MoveReport::reexports_added`]);
//! * `mod` declarations (`mod child;`, with any attributes); inline `mod`
//!   blocks are flattened so their items are still compared;
//! * a visibility widened from private to a restricted visibility
//!   (`pub(super)`, `pub(crate)` or `pub(in path)`), counted in
//!   [`MoveReport::visibility_widened`]. A widening to `pub` is not
//!   ignored: the plan's rule names "at most `pub(in <the split root
//!   module>)`", and this function is not told the split root, so any
//!   restricted visibility is accepted and a fully public one is rejected.
//!
//! Everything else is reported as [`MoveReport::changed`] (same kind and
//! name on both sides, different tokens), [`MoveReport::missing`] (only on
//! the base side) or [`MoveReport::extra`] (only on the head side,
//! including a duplicated item).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use proc_macro2::TokenStream;
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;

use crate::{ArchError, normalize_ws, read_source};

/// Schema id written by the `moves` CLI output.
pub const SCHEMA: &str = "p11scope-archcheck-moves/1";

/// The result of comparing one split. Lists carry `"kind name @
/// file:line"` descriptions (`changed` carries `"kind name @ base ->
/// head"`), sorted, so two runs of the same comparison print identically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveReport {
    /// Compared items collected on the base side (`use` items and `mod`
    /// declarations excluded).
    pub items_base: usize,
    /// Compared items collected on the head side.
    pub items_head: usize,
    /// Matched items whose file differs between the sides.
    pub moved: usize,
    /// Same kind and name on both sides but different normalised tokens.
    pub changed: Vec<String>,
    /// Items found only on the base side.
    pub missing: Vec<String>,
    /// Items found only on the head side (duplicates land here).
    pub extra: Vec<String>,
    /// Items that matched only after allowing a private-to-restricted
    /// visibility widening.
    pub visibility_widened: usize,
    /// `pub(crate) use` lines present on the head side but not on the base
    /// side.
    pub reexports_added: usize,
}

impl MoveReport {
    /// True when the comparison found no changed, missing or extra item.
    /// Moved items, allowed visibility widening and added re-exports are
    /// the expected shape of a split and do not fail this check.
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
/// cannot silently verify an empty set.
pub fn verify(base: &Path, head: &Path, files: &[PathBuf]) -> Result<MoveReport, ArchError> {
    if files.is_empty() {
        return Err(ArchError::Usage("moves: no files listed".to_owned()));
    }
    let mut base_side = Side::default();
    let mut head_side = Side::default();
    for file in files {
        let base_path = join(base, file);
        let head_path = join(head, file);
        let base_exists = base_path.is_file();
        let head_exists = head_path.is_file();
        if !base_exists && !head_exists {
            return Err(ArchError::Usage(format!(
                "moves: {} exists on neither side (base {}, head {})",
                file.display(),
                base.display(),
                head.display()
            )));
        }
        let rel = file.display().to_string();
        if base_exists {
            collect_file(&base_path, &rel, &mut base_side)?;
        }
        if head_exists {
            collect_file(&head_path, &rel, &mut head_side)?;
        }
    }
    Ok(compare(base_side, head_side))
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
    Restricted,
    Public,
}

fn vis_class(vis: &syn::Visibility) -> Vis {
    match vis {
        syn::Visibility::Inherited => Vis::Private,
        syn::Visibility::Public(_) => Vis::Public,
        syn::Visibility::Restricted(restricted) => {
            // `pub(self)` is private; every other restriction is a
            // genuine widening target.
            let path = &restricted.path;
            if restricted.in_token.is_none()
                && path.leading_colon.is_none()
                && path.segments.len() == 1
                && path.segments[0].ident == "self"
            {
                Vis::Private
            } else {
                Vis::Restricted
            }
        }
    }
}

#[derive(Debug)]
struct NormItem {
    kind: String,
    name: String,
    /// Full normalised token text, visibility included.
    norm: String,
    /// Normalised token text with the visibility stripped.
    bare: String,
    vis: Vis,
    /// Display path (root-joined) for descriptions.
    file: String,
    /// The listed path as given, for base/head file identity.
    rel: String,
    line: usize,
}

impl NormItem {
    fn describe(&self) -> String {
        format!("{} {} @ {}:{}", self.kind, self.name, self.file, self.line)
    }
}

#[derive(Debug, Default)]
struct Side {
    items: Vec<NormItem>,
    /// Normalised `use` texts with multiplicity.
    uses: HashMap<String, usize>,
    /// Normalised `pub(crate) use` texts with multiplicity.
    reexports: HashMap<String, usize>,
}

fn collect_file(path: &Path, rel: &str, side: &mut Side) -> Result<(), ArchError> {
    let text = read_source(path)?;
    let file = syn::parse_file(&text).map_err(|error| ArchError::Parse {
        file: path.display().to_string(),
        message: error.to_string(),
    })?;
    let display = path.display().to_string();
    let mut collector = Collector {
        side,
        file: display,
        rel: rel.to_owned(),
        verbatim: 0,
    };
    collector.items(&file.items);
    Ok(())
}

struct Collector<'a> {
    side: &'a mut Side,
    file: String,
    rel: String,
    verbatim: usize,
}

impl Collector<'_> {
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
            line,
        });
    }

    fn verbatim_name(&mut self) -> String {
        let name = format!("verbatim#{}", self.verbatim);
        self.verbatim += 1;
        name
    }

    fn items(&mut self, items: &[syn::Item]) {
        for item in items {
            match item {
                syn::Item::Use(item_use) => {
                    let norm = normalize_ws(&item_use.to_token_stream().to_string());
                    *self.side.uses.entry(norm.clone()).or_insert(0) += 1;
                    if is_pub_crate_use(item_use) {
                        *self.side.reexports.entry(norm).or_insert(0) += 1;
                    }
                }
                syn::Item::Mod(item_mod) => {
                    // A bare declaration is an ignored difference; an
                    // inline block is flattened so its items compare.
                    if let Some((_, content)) = &item_mod.content {
                        self.items(content);
                    }
                }
                syn::Item::Fn(item_fn) => {
                    let mut bare = item_fn.clone();
                    bare.vis = syn::Visibility::Inherited;
                    self.push(
                        "fn",
                        item_fn.sig.ident.to_string(),
                        normalize_ws(&item_fn.to_token_stream().to_string()),
                        normalize_ws(&bare.to_token_stream().to_string()),
                        vis_class(&item_fn.vis),
                        item_fn.span().start().line,
                    );
                }
                syn::Item::Struct(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    self.push(
                        "struct",
                        item.ident.to_string(),
                        normalize_ws(&item.to_token_stream().to_string()),
                        normalize_ws(&bare.to_token_stream().to_string()),
                        vis_class(&item.vis),
                        item.span().start().line,
                    );
                }
                syn::Item::Enum(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    self.push(
                        "enum",
                        item.ident.to_string(),
                        normalize_ws(&item.to_token_stream().to_string()),
                        normalize_ws(&bare.to_token_stream().to_string()),
                        vis_class(&item.vis),
                        item.span().start().line,
                    );
                }
                syn::Item::Union(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    self.push(
                        "union",
                        item.ident.to_string(),
                        normalize_ws(&item.to_token_stream().to_string()),
                        normalize_ws(&bare.to_token_stream().to_string()),
                        vis_class(&item.vis),
                        item.span().start().line,
                    );
                }
                syn::Item::Const(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    self.push(
                        "const",
                        item.ident.to_string(),
                        normalize_ws(&item.to_token_stream().to_string()),
                        normalize_ws(&bare.to_token_stream().to_string()),
                        vis_class(&item.vis),
                        item.span().start().line,
                    );
                }
                syn::Item::Static(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    self.push(
                        "static",
                        item.ident.to_string(),
                        normalize_ws(&item.to_token_stream().to_string()),
                        normalize_ws(&bare.to_token_stream().to_string()),
                        vis_class(&item.vis),
                        item.span().start().line,
                    );
                }
                syn::Item::Type(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    self.push(
                        "type",
                        item.ident.to_string(),
                        normalize_ws(&item.to_token_stream().to_string()),
                        normalize_ws(&bare.to_token_stream().to_string()),
                        vis_class(&item.vis),
                        item.span().start().line,
                    );
                }
                syn::Item::Trait(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    self.push(
                        "trait",
                        item.ident.to_string(),
                        normalize_ws(&item.to_token_stream().to_string()),
                        normalize_ws(&bare.to_token_stream().to_string()),
                        vis_class(&item.vis),
                        item.span().start().line,
                    );
                }
                syn::Item::TraitAlias(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    self.push(
                        "trait-alias",
                        item.ident.to_string(),
                        normalize_ws(&item.to_token_stream().to_string()),
                        normalize_ws(&bare.to_token_stream().to_string()),
                        vis_class(&item.vis),
                        item.span().start().line,
                    );
                }
                syn::Item::Impl(item) => self.impl_block(item),
                syn::Item::ForeignMod(item) => {
                    for foreign in &item.items {
                        self.foreign_item(foreign);
                    }
                }
                syn::Item::Macro(item) => {
                    let name = item
                        .ident
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| format!("{}!", path_text(&item.mac.path)));
                    let norm = normalize_ws(&item.to_token_stream().to_string());
                    let line = item.span().start().line;
                    self.push("macro", name, norm.clone(), norm, Vis::Private, line);
                }
                syn::Item::ExternCrate(item) => {
                    let mut bare = item.clone();
                    bare.vis = syn::Visibility::Inherited;
                    let name = item
                        .rename
                        .as_ref()
                        .map(|(_, renamed)| renamed.to_string())
                        .unwrap_or_else(|| item.ident.to_string());
                    self.push(
                        "extern-crate",
                        name,
                        normalize_ws(&item.to_token_stream().to_string()),
                        normalize_ws(&bare.to_token_stream().to_string()),
                        vis_class(&item.vis),
                        item.span().start().line,
                    );
                }
                syn::Item::Verbatim(tokens) => {
                    let norm = normalize_ws(&tokens.to_string());
                    let name = self.verbatim_name();
                    // Verbatim carries no span; use line 0 so a description
                    // never claims a false position.
                    self.push("verbatim", name, norm.clone(), norm, Vis::Private, 0);
                }
                _ => {
                    let norm = normalize_ws(&item.to_token_stream().to_string());
                    let name = self.verbatim_name();
                    let line = item.span().start().line;
                    self.push("item", name, norm.clone(), norm, Vis::Private, line);
                }
            }
        }
    }

    /// One entry per associated item, each prefixed with the full impl
    /// header (generics, trait, self type) so a moved method still proves
    /// its header.
    fn impl_block(&mut self, item: &syn::ItemImpl) {
        let owner = ty_simple_name(&item.self_ty);
        let mut header = TokenStream::new();
        item.unsafety.to_tokens(&mut header);
        item.impl_token.to_tokens(&mut header);
        item.generics.to_tokens(&mut header);
        if let Some((_, trait_path, _)) = &item.trait_ {
            trait_path.to_tokens(&mut header);
            syn::token::For::default().to_tokens(&mut header);
        }
        item.self_ty.to_tokens(&mut header);
        let header = normalize_ws(&header.to_string());
        for associated in &item.items {
            match associated {
                syn::ImplItem::Fn(method) => {
                    let mut bare = method.clone();
                    bare.vis = syn::Visibility::Inherited;
                    let name = format!("{owner}::{}", method.sig.ident);
                    let norm = format!(
                        "{header} {}",
                        normalize_ws(&method.to_token_stream().to_string())
                    );
                    let bare_text = format!(
                        "{header} {}",
                        normalize_ws(&bare.to_token_stream().to_string())
                    );
                    let line = method.span().start().line;
                    self.push(
                        "method",
                        name,
                        norm,
                        bare_text,
                        vis_class(&method.vis),
                        line,
                    );
                }
                syn::ImplItem::Const(associated) => {
                    let mut bare = associated.clone();
                    bare.vis = syn::Visibility::Inherited;
                    let name = format!("{owner}::{}", associated.ident);
                    let norm = format!(
                        "{header} {}",
                        normalize_ws(&associated.to_token_stream().to_string())
                    );
                    let bare_text = format!(
                        "{header} {}",
                        normalize_ws(&bare.to_token_stream().to_string())
                    );
                    let line = associated.span().start().line;
                    self.push(
                        "assoc-const",
                        name,
                        norm,
                        bare_text,
                        vis_class(&associated.vis),
                        line,
                    );
                }
                syn::ImplItem::Type(associated) => {
                    let norm = format!(
                        "{header} {}",
                        normalize_ws(&associated.to_token_stream().to_string())
                    );
                    let name = format!("{owner}::{}", associated.ident);
                    let line = associated.span().start().line;
                    self.push("assoc-type", name, norm.clone(), norm, Vis::Private, line);
                }
                syn::ImplItem::Macro(associated) => {
                    let norm = format!(
                        "{header} {}",
                        normalize_ws(&associated.to_token_stream().to_string())
                    );
                    let name = format!("{owner}::{}!", path_text(&associated.mac.path));
                    let line = associated.span().start().line;
                    self.push("assoc-macro", name, norm.clone(), norm, Vis::Private, line);
                }
                _ => {
                    let norm = format!(
                        "{header} {}",
                        normalize_ws(&associated.to_token_stream().to_string())
                    );
                    let name = format!("{owner}::{}", self.verbatim_name());
                    let line = associated.span().start().line;
                    self.push("assoc-item", name, norm.clone(), norm, Vis::Private, line);
                }
            }
        }
    }

    fn foreign_item(&mut self, item: &syn::ForeignItem) {
        match item {
            syn::ForeignItem::Fn(foreign) => {
                let mut bare = foreign.clone();
                bare.vis = syn::Visibility::Inherited;
                let norm = normalize_ws(&foreign.to_token_stream().to_string());
                let bare_text = normalize_ws(&bare.to_token_stream().to_string());
                let line = foreign.span().start().line;
                self.push(
                    "extern-fn",
                    foreign.sig.ident.to_string(),
                    norm,
                    bare_text,
                    vis_class(&foreign.vis),
                    line,
                );
            }
            syn::ForeignItem::Static(foreign) => {
                let mut bare = foreign.clone();
                bare.vis = syn::Visibility::Inherited;
                let norm = normalize_ws(&foreign.to_token_stream().to_string());
                let bare_text = normalize_ws(&bare.to_token_stream().to_string());
                let line = foreign.span().start().line;
                self.push(
                    "extern-static",
                    foreign.ident.to_string(),
                    norm,
                    bare_text,
                    vis_class(&foreign.vis),
                    line,
                );
            }
            syn::ForeignItem::Type(foreign) => {
                let mut bare = foreign.clone();
                bare.vis = syn::Visibility::Inherited;
                let norm = normalize_ws(&foreign.to_token_stream().to_string());
                let bare_text = normalize_ws(&bare.to_token_stream().to_string());
                let line = foreign.span().start().line;
                self.push(
                    "extern-type",
                    foreign.ident.to_string(),
                    norm,
                    bare_text,
                    vis_class(&foreign.vis),
                    line,
                );
            }
            syn::ForeignItem::Macro(foreign) => {
                let norm = normalize_ws(&foreign.to_token_stream().to_string());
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
            _ => {
                let norm = normalize_ws(&item.to_token_stream().to_string());
                let name = self.verbatim_name();
                let line = item.span().start().line;
                self.push("extern-item", name, norm.clone(), norm, Vis::Private, line);
            }
        }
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

fn path_text(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

/// The shortest readable name of a self type: the last path segment, or
/// the full normalised type when it is not a plain path.
fn ty_simple_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(typed) if typed.qself.is_none() => typed
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_else(|| normalize_ws(&ty.to_token_stream().to_string())),
        syn::Type::Reference(reference) => ty_simple_name(&reference.elem),
        _ => normalize_ws(&ty.to_token_stream().to_string()),
    }
}

fn compare(base: Side, head: Side) -> MoveReport {
    let mut base_matched = vec![false; base.items.len()];
    let mut head_matched = vec![false; head.items.len()];
    let mut moved = 0;
    let mut visibility_widened = 0;

    // Stage 1: exact normalised-text matches, preferring same-file pairs
    // so only genuine cross-file matches count as moved.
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
        if candidates.is_empty() {
            continue;
        }
        let position = candidates
            .iter()
            .position(|base_index| base.items[*base_index].rel == head_item.rel)
            .unwrap_or(candidates.len() - 1);
        let base_index = candidates.swap_remove(position);
        base_matched[base_index] = true;
        head_matched[head_index] = true;
        if base.items[base_index].rel != head_item.rel {
            moved += 1;
        }
    }

    // Stage 2: visibility-insensitive matches where the widening is
    // private to restricted.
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
            base.items[*base_index].vis == Vis::Private && head_item.vis == Vis::Restricted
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
            changed.push(format!(
                "{} {} @ {}:{} -> {}:{}",
                head_item.kind,
                head_item.name,
                before.file,
                before.line,
                head_item.file,
                head_item.line
            ));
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
    }
}
