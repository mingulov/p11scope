//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/cutscan/src/mods.rs

use super::*;

/// Census site key: exact per-occurrence position (round 11 —
/// per-line keys let a dropped same-line call hide).
pub(super) fn site_key(file: &str, line: u32, column: u32) -> (String, u32, u32) {
    (file.to_string(), line, column)
}

/// Non-circular scanner census (round 10 B1 item 5): lex every
/// walked file independently and require every include-family
/// invocation-shaped token triple (`Ident` containing `include`,
/// lone `!`, argument group) to be a recorded site at the same
/// file, line, and column. Per occurrence, not per line (round 11):
/// two invocations on one line are two keys. Independent of the
/// collector traversal (fresh lex, own walk); the only shared input
/// is the source bytes. Comments and string contents can never match
/// (the lexer does not produce idents for them); `!=` never matches
/// (joint bang).
pub fn check_scanner_census(
    source_root: &Path,
    closure: &LenientClosure,
    crate_rel: &str,
) -> Result<(), String> {
    let mut recorded: HashSet<(String, u32, u32)> = HashSet::new();
    for (rel, raw) in &closure.raw {
        recorded.insert(site_key(rel, raw.line, raw.column));
    }
    let mut missing: Vec<String> = Vec::new();
    for (rel, prov) in &closure.files {
        if *prov != FileProvenance::Module && *prov != FileProvenance::Include {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(source_root.join(rel)) else {
            continue;
        };
        let tokens: proc_macro2::TokenStream = text
            .parse()
            .map_err(|error| format!("depcheck {crate_rel}: census cannot lex {rel}: {error}"))?;
        for (line, column) in census_include_lines(&tokens) {
            if !recorded.contains(&site_key(rel, line, column)) {
                missing.push(format!("{rel}:{line}:{column}"));
            }
        }
    }
    missing.sort();
    missing.dedup();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "depcheck {crate_rel}: census gap(s), include use without a recorded site: {}",
            missing.join(", ")
        ))
    }
}

/// Lines of include-family invocation shapes in lexed `tokens`.
pub(super) fn census_include_lines(tokens: &proc_macro2::TokenStream) -> Vec<(u32, u32)> {
    fn walk(stream: &proc_macro2::TokenStream, out: &mut Vec<(u32, u32)>) {
        let trees: Vec<proc_macro2::TokenTree> = stream.clone().into_iter().collect();
        for (index, tree) in trees.iter().enumerate() {
            if let proc_macro2::TokenTree::Group(group) = tree {
                walk(&group.stream(), out);
                continue;
            }
            if let (
                Some(proc_macro2::TokenTree::Ident(name)),
                Some(proc_macro2::TokenTree::Punct(bang)),
                Some(proc_macro2::TokenTree::Group(_)),
            ) = (trees.get(index), trees.get(index + 1), trees.get(index + 2))
                && bang.as_char() == '!'
                && bang.spacing() == proc_macro2::Spacing::Alone
                && name.to_string().contains("include")
            {
                out.push((
                    name.span().start().line as u32,
                    name.span().start().column as u32,
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(tokens, &mut out);
    out
}

/// (Line, column) of include-family `ident!` invocations in
/// `tokens` (recursing into groups; round-10 Devin 1).
pub(super) fn attr_include_lines(tokens: &proc_macro2::TokenStream) -> Vec<(u32, u32)> {
    fn walk(stream: &proc_macro2::TokenStream, out: &mut Vec<(u32, u32)>) {
        let trees: Vec<proc_macro2::TokenTree> = stream.clone().into_iter().collect();
        for (index, tree) in trees.iter().enumerate() {
            if let proc_macro2::TokenTree::Group(group) = tree {
                walk(&group.stream(), out);
                continue;
            }
            if let (
                Some(proc_macro2::TokenTree::Ident(name)),
                Some(proc_macro2::TokenTree::Punct(bang)),
            ) = (trees.get(index), trees.get(index + 1))
                && bang.as_char() == '!'
                && bang.spacing() == proc_macro2::Spacing::Alone
                && name.to_string().contains("include")
            {
                out.push((
                    name.span().start().line as u32,
                    name.span().start().column as u32,
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(tokens, &mut out);
    out
}

/// (Line, column) of a macro invocation's final path ident (round
/// 11: the census matches per occurrence, so multi-segment paths
/// key by the invocation ident both sides can see identically).
pub(super) fn macro_ident_span(node: &syn::Macro) -> (u32, u32) {
    let start = node
        .path
        .segments
        .last()
        .map(|segment| segment.ident.span().start())
        .unwrap_or_else(|| node.span().start());
    (start.line as u32, start.column as u32)
}

/// True when `tokens` (recursing into groups) contain a macro
/// invocation: an identifier followed by a lone `!` (round-9 R3
/// extension). Catches metavariable forwarders (`$mac!(...)`) as
/// well as direct calls; `!=` (joint bang) never matches.
pub(super) fn macro_body_has_invocation(tokens: &proc_macro2::TokenStream) -> bool {
    fn walk(stream: &proc_macro2::TokenStream) -> bool {
        let trees: Vec<proc_macro2::TokenTree> = stream.clone().into_iter().collect();
        for (index, tree) in trees.iter().enumerate() {
            if let proc_macro2::TokenTree::Group(group) = tree {
                if walk(&group.stream()) {
                    return true;
                }
                continue;
            }
            if matches!(tree, proc_macro2::TokenTree::Ident(_))
                && let Some(proc_macro2::TokenTree::Punct(bang)) = trees.get(index + 1)
                && bang.as_char() == '!'
                && bang.spacing() == proc_macro2::Spacing::Alone
            {
                return true;
            }
        }
        false
    }
    walk(tokens)
}

/// True when any identifier in `tokens` (recursing into groups)
/// contains `include` or `concat` (round-8 R3 token net).
pub(super) fn macro_body_mentions_include(tokens: &proc_macro2::TokenStream) -> bool {
    fn walk(stream: &proc_macro2::TokenStream) -> bool {
        stream.clone().into_iter().any(|tree| match tree {
            proc_macro2::TokenTree::Ident(ident) => {
                let name = ident.to_string();
                name.contains("include") || name.contains("concat")
            }
            proc_macro2::TokenTree::Group(group) => walk(&group.stream()),
            _ => false,
        })
    }
    walk(tokens)
}

/// Render the include-naming part of a `use` tree, if any ident in
/// it (segments and renames, through groups) contains `include`
/// (round-8 R2 token net). Globs name nothing and never match.
pub(super) fn use_tree_include_path(tree: &syn::UseTree) -> Option<String> {
    fn idents(tree: &syn::UseTree, out: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(path) => {
                out.push(path.ident.to_string());
                idents(&path.tree, out);
            }
            syn::UseTree::Name(name) => {
                out.push(name.ident.to_string());
            }
            syn::UseTree::Rename(rename) => {
                out.push(rename.ident.to_string());
                out.push(rename.rename.to_string());
            }
            syn::UseTree::Glob(_) => {}
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    idents(item, out);
                }
            }
        }
    }
    let mut found = Vec::new();
    idents(tree, &mut found);
    if found.iter().any(|ident| ident.contains("include")) {
        Some(found.join("::"))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// `#[cfg]` predicate evaluation (depcheck pruning).
// ---------------------------------------------------------------------------
