//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! rustfmt-normalised token comparison for moved items (Q3).
//!
//! A pure move across nesting levels reflows: rustfmt joins or splits lines
//! to the new width, and some reflows retokenize (a joined signature drops
//! its trailing comma; a joined match arm gains braces). No token sequence
//! is fmt-stable at both widths, so raw token equality cannot prove such a
//! move. Instead this module proves "same tokens up to rustfmt's own
//! rewrites": the base item's source span is wrapped in the destination
//! nesting, run through the same rustfmt the gates use (edition 2024,
//! repo config), re-parsed, and its canonical tokens are compared with the
//! head item's. rustfmt's rewrites are semantics-preserving by
//! construction, so an accepted pair differs only in formatting; every
//! other difference still reports [`crate::moves::ViolationKind::ChangedTokens`].
//!
//! Two deliberate deviations from the naive sketch, both fail-safe:
//!
//! * No textual dedent. rustfmt's output tokens are input-indent-invariant
//!   (verified: the same span formats byte-identical with and without its
//!   base indent), while a naive dedent corrupts multi-line string literals
//!   whose continuation lines carry content indent. Wrapping the raw span
//!   gives the identical proof with no literal hazard.
//! * Any internal failure (missing spans, rustfmt absent or failing, the
//!   re-parse finding no unique item) returns [`None`], and the caller falls
//!   back to the pre-Q3 verdict. Normalisation only ever turns a violation
//!   into a match when the normalised tokens are exactly equal.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use quote::ToTokens as _;

use crate::canon_item;
use crate::collect::{Container, ItemKind, NormItem};

/// Wrapper module stem: `__mc_wrap_<depth>`.
const WRAP_MOD: &str = "__mc_wrap";
/// Synthetic self type / trait of the innermost member block.
const WRAP_TYPE: &str = "__McWrap";

/// Resolve the rustfmt binary: `$RUSTFMT` when set, else `rustfmt` on `PATH`.
/// Returns [`None`] when no usable binary is found; the caller then skips
/// normalisation and keeps the pre-Q3 verdicts.
pub fn resolve_rustfmt() -> Option<PathBuf> {
    resolve_from(
        std::env::var_os("RUSTFMT"),
        std::env::var_os("PATH").as_deref(),
    )
}

/// [`resolve_rustfmt`] over explicit inputs, so tests never mutate the
/// process environment (parallel tests share it).
fn resolve_from(
    rustfmt: Option<std::ffi::OsString>,
    path: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    if let Some(path) = rustfmt {
        let path = PathBuf::from(path);
        return path.is_file().then_some(path);
    }
    let path_var = path?;
    for dir in std::env::split_paths(path_var) {
        #[cfg(windows)]
        let candidate = dir.join("rustfmt.exe");
        #[cfg(not(windows))]
        let candidate = dir.join("rustfmt");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Format one synthetic snippet through `rustfmt --edition 2024` on stdin.
/// Returns [`None`] when rustfmt cannot be spawned, fails, or emits
/// non-UTF-8 output.
pub fn format_snippet(rustfmt: &Path, snippet: &str) -> Option<String> {
    let mut child = Command::new(rustfmt)
        .arg("--edition")
        .arg("2024")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    {
        let mut stdin = child.stdin.take()?;
        use std::io::Write as _;
        stdin.write_all(snippet.as_bytes()).ok()?;
    }
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// Which block directly holds the item in the synthetic file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holder {
    /// A plain item among `mod` wrappers (or none).
    Mod,
    /// An `impl` member: `struct __McWrap; impl __McWrap { … }`.
    Impl,
    /// A trait member: `trait __McWrap { … }`.
    Trait,
    /// An extern-block member: `extern "C" { … }`.
    Extern,
}

/// The holder a kind needs, or [`None`] for kinds that are never
/// normalised (`mod` envelopes keep [`crate::moves::ViolationKind::ModChanged`];
/// file inner attributes never pair across files).
fn holder_for(kind: ItemKind) -> Option<Holder> {
    match kind {
        ItemKind::Mod | ItemKind::Inner => None,
        ItemKind::Method | ItemKind::AssocConst | ItemKind::AssocType | ItemKind::AssocMacro => {
            Some(Holder::Impl)
        }
        ItemKind::TraitFn | ItemKind::TraitConst | ItemKind::TraitType | ItemKind::TraitMacro => {
            Some(Holder::Trait)
        }
        ItemKind::ExternFn
        | ItemKind::ExternStatic
        | ItemKind::ExternType
        | ItemKind::ExternMacro => Some(Holder::Extern),
        ItemKind::Fn
        | ItemKind::Struct
        | ItemKind::Enum
        | ItemKind::Union
        | ItemKind::Const
        | ItemKind::Static
        | ItemKind::Type
        | ItemKind::Trait
        | ItemKind::TraitAlias
        | ItemKind::Impl
        | ItemKind::Extern
        | ItemKind::Macro
        | ItemKind::ExternCrate
        | ItemKind::Use => Some(Holder::Mod),
    }
}

/// Byte span of 1-based lines `line..=end_line`, or [`None`] when the range
/// is empty or runs past the text.
fn extract_span(text: &str, line: usize, end_line: usize) -> Option<&str> {
    if line == 0 || line > end_line {
        return None;
    }
    let mut start_byte = None;
    let mut end_byte = None;
    let mut byte = 0;
    for (index, chunk) in text.split_inclusive('\n').enumerate() {
        let number = index + 1;
        if number == line {
            start_byte = Some(byte);
        }
        if number == end_line {
            end_byte = Some(byte + chunk.len());
            break;
        }
        byte += chunk.len();
    }
    Some(&text[start_byte?..end_byte?])
}

/// Wrap the raw span in `depth` `mod` wrappers plus the holder block, so the
/// item formats at exactly the destination nesting. `chain` is the head
/// item's envelope chain: its length is the destination depth, and for
/// members its frames must be `mod`s outside the one matching holder frame.
/// Returns [`None`] on any shape mismatch.
fn wrap_span(
    span: &str,
    kind: ItemKind,
    chain: &[crate::collect::EnvelopeFrame],
) -> Option<String> {
    let holder = holder_for(kind)?;
    let member = !matches!(holder, Holder::Mod);
    if member {
        let (last, outer) = chain.split_last()?;
        let holder_ok = matches!(
            (holder, last.container),
            (Holder::Impl, Container::Impl)
                | (Holder::Trait, Container::Trait)
                | (Holder::Extern, Container::Extern)
        );
        if !holder_ok || outer.iter().any(|frame| frame.container != Container::Mod) {
            return None;
        }
    } else if chain.iter().any(|frame| frame.container != Container::Mod) {
        return None;
    }
    let mod_depth = if member { chain.len() - 1 } else { chain.len() };
    let mut out = String::with_capacity(span.len() + 64 * (mod_depth + 1));
    for depth in 0..mod_depth {
        out.push_str(&format!("mod {WRAP_MOD}_{depth} {{\n"));
    }
    match holder {
        Holder::Mod => {}
        Holder::Impl => {
            out.push_str(&format!("struct {WRAP_TYPE};\nimpl {WRAP_TYPE} {{\n"));
        }
        Holder::Trait => {
            out.push_str(&format!("trait {WRAP_TYPE} {{\n"));
        }
        Holder::Extern => {
            out.push_str("extern \"C\" {\n");
        }
    }
    out.push_str(span);
    if !span.ends_with('\n') {
        out.push('\n');
    }
    if member {
        out.push_str("}\n");
    }
    for _ in 0..mod_depth {
        out.push_str("}\n");
    }
    Some(out)
}

/// The member name without its `Owner::` prefix (`Owner::path!` keeps `path!`;
/// plain names pass through).
fn short_name(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// Canonical tokens of the moved item re-read from the formatted synthetic
/// file, mirroring exactly how [`crate::collect`] computes `norm` (full
/// item stream; header-only for empty `trait`/`impl`/`extern` blocks).
/// Returns [`None`] unless exactly one candidate matches.
fn reextract_canon(
    formatted: &str,
    kind: ItemKind,
    name: &str,
    mod_depth: usize,
) -> Option<String> {
    let file = syn::parse_file(formatted).ok()?;
    let mut items = &file.items;
    for depth in 0..mod_depth {
        let expected = format!("{WRAP_MOD}_{depth}");
        let module = items.iter().find_map(|item| match item {
            syn::Item::Mod(module) if module.ident == expected => Some(module),
            _ => None,
        })?;
        items = &module.content.as_ref()?.1;
    }
    match kind {
        ItemKind::Method => find_impl_member(items, short_name(name), Expect::Fn),
        ItemKind::AssocConst => find_impl_member(items, short_name(name), Expect::Const),
        ItemKind::AssocType => find_impl_member(items, short_name(name), Expect::Type),
        ItemKind::AssocMacro => find_impl_member(items, short_name(name), Expect::Macro),
        ItemKind::TraitFn => find_trait_member(items, short_name(name), Expect::Fn),
        ItemKind::TraitConst => find_trait_member(items, short_name(name), Expect::Const),
        ItemKind::TraitType => find_trait_member(items, short_name(name), Expect::Type),
        ItemKind::TraitMacro => find_trait_member(items, short_name(name), Expect::Macro),
        ItemKind::ExternFn => find_foreign_member(items, name, Expect::Fn),
        ItemKind::ExternStatic => find_foreign_member(items, name, Expect::Const),
        ItemKind::ExternType => find_foreign_member(items, name, Expect::Type),
        ItemKind::ExternMacro => find_foreign_member(items, name, Expect::Macro),
        ItemKind::Fn => find_item(items, name, Expect::Fn),
        ItemKind::Struct => find_item(items, name, Expect::Struct),
        ItemKind::Enum => find_item(items, name, Expect::Enum),
        ItemKind::Union => find_item(items, name, Expect::Union),
        ItemKind::Const => find_item(items, name, Expect::Const),
        ItemKind::Static => find_item(items, name, Expect::Static),
        ItemKind::Type => find_item(items, name, Expect::Type),
        ItemKind::Trait => find_item(items, name, Expect::Trait),
        ItemKind::TraitAlias => find_item(items, name, Expect::TraitAlias),
        ItemKind::Impl => find_item(items, name, Expect::Impl),
        ItemKind::Extern => find_item(items, name, Expect::Extern),
        ItemKind::Macro => find_item(items, name, Expect::Macro),
        ItemKind::ExternCrate => find_item(items, name, Expect::ExternCrate),
        ItemKind::Use => find_item(items, name, Expect::Use),
        ItemKind::Mod | ItemKind::Inner => None,
    }
}

/// Which syntactic shape to look for inside the holder block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Fn,
    Struct,
    Enum,
    Union,
    Const,
    Static,
    Type,
    Trait,
    TraitAlias,
    Impl,
    Extern,
    Macro,
    ExternCrate,
    Use,
}

/// The one direct child of the holder matching `name`, canonised exactly
/// like the collector. [`None`] unless exactly one matches.
fn find_item(items: &[syn::Item], name: &str, expect: Expect) -> Option<String> {
    let mut found = None;
    for item in items {
        let canon = match (item, expect) {
            (syn::Item::Fn(found), Expect::Fn) if found.sig.ident == name => canon_item(found),
            (syn::Item::Struct(found), Expect::Struct) if found.ident == name => canon_item(found),
            (syn::Item::Enum(found), Expect::Enum) if found.ident == name => canon_item(found),
            (syn::Item::Union(found), Expect::Union) if found.ident == name => canon_item(found),
            (syn::Item::Const(found), Expect::Const) if found.ident == name => canon_item(found),
            (syn::Item::Static(found), Expect::Static) if found.ident == name => canon_item(found),
            (syn::Item::Type(found), Expect::Type) if found.ident == name => canon_item(found),
            (syn::Item::Trait(found), Expect::Trait) if found.ident == name => {
                let mut headless = found.clone();
                headless.items = Vec::new();
                crate::canon_tokens(&headless.to_token_stream())
            }
            (syn::Item::TraitAlias(found), Expect::TraitAlias) if found.ident == name => {
                canon_item(found)
            }
            (syn::Item::Impl(found), Expect::Impl)
                if crate::collect::impl_block_name(found) == name =>
            {
                let mut headless = found.clone();
                headless.items = Vec::new();
                crate::canon_tokens(&headless.to_token_stream())
            }
            (syn::Item::ForeignMod(found), Expect::Extern)
                if crate::collect::extern_block_name(found) == name =>
            {
                let mut headless = found.clone();
                headless.items = Vec::new();
                crate::canon_tokens(&headless.to_token_stream())
            }
            (syn::Item::Macro(found), Expect::Macro) if macro_name(found) == name => {
                canon_item(found)
            }
            (syn::Item::ExternCrate(found), Expect::ExternCrate)
                if extern_crate_name(found) == name =>
            {
                canon_item(found)
            }
            // `use` items are nameless: the synthetic holder carries exactly
            // one in the well-formed case, and ambiguity refuses below.
            (syn::Item::Use(found), Expect::Use) => canon_item(found),
            _ => continue,
        };
        if found.is_some() {
            return None;
        }
        found = Some(canon);
    }
    found
}

/// Display name of a free macro item, mirroring the collector.
fn macro_name(item: &syn::ItemMacro) -> String {
    item.ident.as_ref().map_or_else(
        || format!("{}!", crate::collect::path_text(&item.mac.path)),
        ToString::to_string,
    )
}

/// Display name of an `extern crate` item, mirroring the collector.
fn extern_crate_name(item: &syn::ItemExternCrate) -> String {
    item.rename.as_ref().map_or_else(
        || item.ident.to_string(),
        |(_, renamed)| renamed.to_string(),
    )
}

/// The one member of the synthetic `impl` block matching `short`, canonised
/// exactly like the collector. [`None`] unless exactly one matches.
fn find_impl_member(items: &[syn::Item], short: &str, expect: Expect) -> Option<String> {
    let blocks: Vec<&syn::ItemImpl> = items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Impl(block) if is_wrap_impl(block) => Some(block),
            _ => None,
        })
        .collect();
    let [block] = blocks.as_slice() else {
        return None;
    };
    let mut found = None;
    for member in &block.items {
        let canon = match (member, expect) {
            (syn::ImplItem::Fn(found), Expect::Fn) if found.sig.ident == short => canon_item(found),
            (syn::ImplItem::Const(found), Expect::Const) if found.ident == short => {
                canon_item(found)
            }
            (syn::ImplItem::Type(found), Expect::Type) if found.ident == short => canon_item(found),
            (syn::ImplItem::Macro(found), Expect::Macro)
                if format!("{}!", crate::collect::path_text(&found.mac.path)) == short =>
            {
                canon_item(found)
            }
            _ => continue,
        };
        if found.is_some() {
            return None;
        }
        found = Some(canon);
    }
    found
}

/// True when the block is the synthetic `impl __McWrap` holder.
fn is_wrap_impl(block: &syn::ItemImpl) -> bool {
    match &*block.self_ty {
        syn::Type::Path(typed) => {
            typed.qself.is_none()
                && typed.path.leading_colon.is_none()
                && typed.path.segments.len() == 1
                && typed.path.segments[0].ident == WRAP_TYPE
        }
        _ => false,
    }
}

/// The one member of the synthetic `trait` block matching `short`, canonised
/// exactly like the collector. [`None`] unless exactly one matches.
fn find_trait_member(items: &[syn::Item], short: &str, expect: Expect) -> Option<String> {
    let blocks: Vec<&syn::ItemTrait> = items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Trait(block) if block.ident == WRAP_TYPE => Some(block),
            _ => None,
        })
        .collect();
    let [block] = blocks.as_slice() else {
        return None;
    };
    let mut found = None;
    for member in &block.items {
        let canon = match (member, expect) {
            (syn::TraitItem::Fn(found), Expect::Fn) if found.sig.ident == short => {
                canon_item(found)
            }
            (syn::TraitItem::Const(found), Expect::Const) if found.ident == short => {
                canon_item(found)
            }
            (syn::TraitItem::Type(found), Expect::Type) if found.ident == short => {
                canon_item(found)
            }
            (syn::TraitItem::Macro(found), Expect::Macro)
                if format!("{}!", crate::collect::path_text(&found.mac.path)) == short =>
            {
                canon_item(found)
            }
            _ => continue,
        };
        if found.is_some() {
            return None;
        }
        found = Some(canon);
    }
    found
}

/// The one member of the synthetic `extern` block matching `name`, canonised
/// exactly like the collector. [`None`] unless exactly one matches.
fn find_foreign_member(items: &[syn::Item], name: &str, expect: Expect) -> Option<String> {
    let blocks: Vec<&syn::ItemForeignMod> = items
        .iter()
        .filter_map(|item| match item {
            syn::Item::ForeignMod(block) => Some(block),
            _ => None,
        })
        .collect();
    let [block] = blocks.as_slice() else {
        return None;
    };
    let mut found = None;
    for member in &block.items {
        let canon = match (member, expect) {
            (syn::ForeignItem::Fn(found), Expect::Fn) if found.sig.ident == name => {
                canon_item(found)
            }
            (syn::ForeignItem::Static(found), Expect::Const) if found.ident == name => {
                canon_item(found)
            }
            (syn::ForeignItem::Type(found), Expect::Type) if found.ident == name => {
                canon_item(found)
            }
            (syn::ForeignItem::Macro(found), Expect::Macro)
                if format!("{}!", crate::collect::path_text(&found.mac.path)) == name =>
            {
                canon_item(found)
            }
            _ => continue,
        };
        if found.is_some() {
            return None;
        }
        found = Some(canon);
    }
    found
}

/// Canonical tokens of the base item as rustfmt would emit it at the head
/// item's nesting: the base span wrapped in the head chain depth, formatted,
/// re-parsed and re-read. [`None`] on any internal failure (the caller keeps
/// the pre-Q3 verdict) and for kinds that are never normalised.
pub fn normalized_canon(
    base_text: &str,
    base_item: &NormItem,
    head_item: &NormItem,
    rustfmt: &Path,
) -> Option<String> {
    if base_item.kind != head_item.kind {
        return None;
    }
    let span = extract_span(base_text, base_item.line, base_item.end_line)?;
    let snippet = wrap_span(span, base_item.kind, &head_item.chain)?;
    let formatted = format_snippet(rustfmt, &snippet)?;
    let member = !matches!(holder_for(base_item.kind)?, Holder::Mod);
    let mod_depth = if member {
        head_item.chain.len() - 1
    } else {
        head_item.chain.len()
    };
    reextract_canon(&formatted, base_item.kind, &base_item.name, mod_depth)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::{EnvelopeFrame, VisDetail};

    fn require_rustfmt() -> PathBuf {
        resolve_rustfmt().expect("fmtnorm tests need rustfmt on PATH (or $RUSTFMT)")
    }

    fn frame(container: Container) -> EnvelopeFrame {
        EnvelopeFrame {
            container,
            name: "holder".to_owned(),
            canon: "canon".to_owned(),
            vis: VisDetail::Private,
        }
    }

    #[test]
    fn resolve_from_prefers_override_and_rejects_missing() {
        let missing = std::ffi::OsString::from("/nonexistent-dir-9f3/rustfmt");
        assert_eq!(resolve_from(Some(missing), None), None);
        assert_eq!(resolve_from(None, None), None);
        let empty = std::ffi::OsString::from("testdata-does-not-exist");
        assert_eq!(resolve_from(None, Some(empty.as_os_str())), None);
        // A found binary round-trips through the override.
        let rustfmt = require_rustfmt();
        assert_eq!(
            resolve_from(Some(rustfmt.clone().into_os_string()), None),
            Some(rustfmt)
        );
    }

    #[test]
    fn format_snippet_round_trips_and_rejects_garbage() {
        let rustfmt = require_rustfmt();
        assert_eq!(
            format_snippet(&rustfmt, "fn f() {\n}\n").as_deref(),
            Some("fn f() {}\n")
        );
        assert_eq!(format_snippet(&rustfmt, "fn broken( {\n"), None);
    }

    #[test]
    fn extract_span_bounds() {
        let text = "aaa\nbbb\nccc\n";
        assert_eq!(extract_span(text, 1, 1), Some("aaa\n"));
        assert_eq!(extract_span(text, 2, 3), Some("bbb\nccc\n"));
        assert_eq!(extract_span(text, 1, 3), Some(text));
        assert_eq!(extract_span(text, 0, 1), None);
        assert_eq!(extract_span(text, 2, 1), None);
        assert_eq!(extract_span(text, 1, 4), None);
        assert_eq!(extract_span(text, 4, 4), None);
        assert_eq!(extract_span("", 1, 1), None);
        assert_eq!(extract_span("aaa\nbbb", 2, 2), Some("bbb"));
    }

    #[test]
    fn wrap_span_shapes_nesting() {
        let span = "fn f() {}\n";
        let none: &[EnvelopeFrame] = &[];
        assert_eq!(wrap_span(span, ItemKind::Fn, none).as_deref(), Some(span));
        let two = [frame(Container::Mod), frame(Container::Mod)];
        let wrapped = wrap_span(span, ItemKind::Fn, &two).expect("two mods");
        assert!(wrapped.starts_with("mod __mc_wrap_0 {\nmod __mc_wrap_1 {\n"));
        assert!(wrapped.ends_with("fn f() {}\n}\n}\n"));
        let method_chain = [frame(Container::Mod), frame(Container::Impl)];
        let wrapped = wrap_span(span, ItemKind::Method, &method_chain).expect("method");
        assert!(wrapped.contains("impl __McWrap {\n"));
        assert!(wrapped.starts_with("mod __mc_wrap_0 {\n"));
        let bare_impl = [frame(Container::Impl)];
        let wrapped = wrap_span(span, ItemKind::Method, &bare_impl).expect("bare impl");
        assert!(!wrapped.contains("mod __mc_wrap"));
        assert!(wrapped.contains("struct __McWrap;\n"));
        // Shape mismatches refuse.
        assert_eq!(wrap_span(span, ItemKind::Method, none), None);
        let wrong = [frame(Container::Mod), frame(Container::Trait)];
        assert_eq!(wrap_span(span, ItemKind::Method, &wrong), None);
        let outer_impl = [frame(Container::Impl), frame(Container::Impl)];
        assert_eq!(wrap_span(span, ItemKind::Method, &outer_impl), None);
        assert_eq!(wrap_span(span, ItemKind::Fn, &method_chain), None);
        assert_eq!(wrap_span(span, ItemKind::Mod, none), None);
        assert_eq!(wrap_span(span, ItemKind::Inner, none), None);
    }

    /// Collect one side and index its items by (kind word, name).
    fn collect_index(rel: &str, text: &str) -> Vec<NormItem> {
        crate::collect::collect_file(rel, text)
            .expect("fixture parses")
            .items
    }

    fn find<'a>(items: &'a [NormItem], kind: ItemKind, name: &str) -> &'a NormItem {
        items
            .iter()
            .find(|item| item.kind == kind && item.name == name)
            .unwrap_or_else(|| panic!("no {kind:?} {name}"))
    }

    #[test]
    fn normalized_canon_accepts_reflow_and_rejects_edit() {
        let rustfmt = require_rustfmt();
        let base = "#[cfg(test)]\nmod tests {\n    fn pair(\n        first_value: u32,\n        second_value_xxxxx: u32,\n        third_value_xxxxxx: u32,\n        fourth: u32,\n    ) -> u32 {\n        first_value + second_value_xxxxx + third_value_xxxxxx + fourth\n    }\n}\n";
        let head = "fn pair(first_value: u32, second_value_xxxxx: u32, third_value_xxxxxx: u32, fourth: u32) -> u32 {\n    first_value + second_value_xxxxx + third_value_xxxxxx + fourth\n}\n";
        let edited = "fn pair(first_value: u32, second_value_xxxxx: u32, third_value_xxxxxx: u32, fourth: u32) -> u32 {\n    first_value + second_value_xxxxx + third_value_xxxxxx + fourth + 1\n}\n";
        let base_items = collect_index("src/base.rs", base);
        let head_items = collect_index("src/head.rs", head);
        let edited_items = collect_index("src/edited.rs", edited);
        let base_fn = find(&base_items, ItemKind::Fn, "pair");
        let head_fn = find(&head_items, ItemKind::Fn, "pair");
        // Raw norms differ (the reflow retokenizes); the behaviour is
        // pinned by the corpus load-bearing test on the real exhibit.
        assert_ne!(base_fn.norm, head_fn.norm);
        let normalised =
            normalized_canon(base, base_fn, head_fn, &rustfmt).expect("reflow normalises");
        assert_eq!(normalised, head_fn.norm);
        // One real token change still mismatches.
        let edited_fn = find(&edited_items, ItemKind::Fn, "pair");
        let normalised_again =
            normalized_canon(base, base_fn, edited_fn, &rustfmt).expect("synthesis works");
        assert_ne!(normalised_again, edited_fn.norm);
        // Kind mismatches and envelopes never normalise.
        let base_mod = find(&base_items, ItemKind::Mod, "tests");
        assert_eq!(normalized_canon(base, base_fn, base_mod, &rustfmt), None);
        assert_eq!(normalized_canon(base, base_mod, base_mod, &rustfmt), None);
    }

    /// Every holder path round-trips an already-canonical member: the
    /// wrapping, formatting and re-extraction preserve its canon.
    #[test]
    fn normalized_canon_round_trips_every_holder() {
        let rustfmt = require_rustfmt();
        let body = r#"struct Fixture;
impl Fixture {
    fn method(&self) -> u32 {
        1
    }
    const ASSOC: u32 = 2;
    type Output = u32;
    helper_macro!();
}
trait Helper {
    fn required(&self) -> u32;
    fn provided(&self) -> u32 {
        3
    }
    const T_ASSOC: u32;
    type T_Output;
    trait_macro!();
}
extern "C" {
    fn foreign(value: u32) -> u32;
    static FOREIGN_STATIC: u32;
    type ForeignType;
    extern_macro!();
}
plain_macro!(1 + 1);
use super::Thing;
"#;
        let base = format!("#[cfg(test)]\nmod tests {{\n{body}}}\n");
        // Indent the body one level for the base side.
        let base: String = base
            .lines()
            .map(|line| {
                if line.is_empty()
                    || line.starts_with("#[cfg")
                    || line == "mod tests {"
                    || line == "}"
                {
                    format!("{line}\n")
                } else {
                    format!("    {line}\n")
                }
            })
            .collect();
        let head = body.to_owned();
        let base_items = collect_index("src/base.rs", &base);
        let head_items = collect_index("src/head.rs", &head);
        let pairs = [
            (ItemKind::Method, "Fixture::method"),
            (ItemKind::AssocConst, "Fixture::ASSOC"),
            (ItemKind::AssocType, "Fixture::Output"),
            (ItemKind::AssocMacro, "Fixture::helper_macro!"),
            (ItemKind::TraitFn, "Helper::required"),
            (ItemKind::TraitFn, "Helper::provided"),
            (ItemKind::TraitConst, "Helper::T_ASSOC"),
            (ItemKind::TraitType, "Helper::T_Output"),
            (ItemKind::TraitMacro, "Helper::trait_macro!"),
            (ItemKind::ExternFn, "foreign"),
            (ItemKind::ExternStatic, "FOREIGN_STATIC"),
            (ItemKind::ExternType, "ForeignType"),
            (ItemKind::ExternMacro, "extern_macro!"),
            (ItemKind::Macro, "plain_macro!"),
            (ItemKind::Use, ""),
            (ItemKind::Struct, "Fixture"),
        ];
        for (kind, name) in pairs {
            let base_item = find(&base_items, kind, name);
            let head_item = find(&head_items, kind, name);
            let normalised = normalized_canon(&base, base_item, head_item, &rustfmt)
                .unwrap_or_else(|| panic!("{kind:?} {name} normalises"));
            assert_eq!(normalised, head_item.norm, "{kind:?} {name} canon");
        }
    }

    #[test]
    fn reextract_rejects_ambiguity_and_missing_names() {
        let rustfmt = require_rustfmt();
        let base = "#[cfg(test)]\nmod tests {\n    fn dup() {}\n    fn dup() {}\n}\n";
        let head = "fn dup() {}\n";
        let base_items = collect_index("src/base.rs", base);
        let head_items = collect_index("src/head.rs", head);
        let head_fn = find(&head_items, ItemKind::Fn, "dup");
        // A span covering both twins is ambiguous.
        let mut wide = find(&base_items, ItemKind::Fn, "dup").clone();
        wide.end_line = 4;
        assert_eq!(normalized_canon(base, &wide, head_fn, &rustfmt), None);
        // An unknown name finds nothing.
        let mut ghost = find(&base_items, ItemKind::Fn, "dup").clone();
        ghost.name = "ghost".to_owned();
        ghost.end_line = 3;
        assert_eq!(normalized_canon(base, &ghost, head_fn, &rustfmt), None);
    }
}
