// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! File-level token scans for fail-closed refusals.
//!
//! These predicates walk a file's whole token stream, including function
//! bodies, doc attributes and nested or opaque macro token streams, where
//! item-level collection cannot see. Each reports the 1-based line of its
//! first hit for refusal messages. Comments and string contents are never
//! tokens, so prose mentioning a construct never matches.

use proc_macro2::{Spacing, TokenTree};

/// The first `#[path …]` attribute shape: `#` (optionally `#!`) plus a
/// bracket group starting with the `path` ident. Spacing is irrelevant at
/// token level. `cfg_attr` and `#[doc …]` never match (different first
/// ident); string contents never match (literals are opaque).
pub fn path_attr_line(tokens: &proc_macro2::TokenStream) -> Option<usize> {
    let flat: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        if let TokenTree::Group(group) = &flat[index] {
            if group.delimiter() == proc_macro2::Delimiter::Bracket
                && attr_opener_at(&flat, index)
                && group_starts_with_ident(&group.stream(), "path")
            {
                return Some(group.span().start().line);
            }
            if let Some(line) = path_attr_line(&group.stream()) {
                return Some(line);
            }
        }
        index += 1;
    }
    None
}

/// True when the group at `index` is an attribute body: `# […]` or
/// `#![…]`.
fn attr_opener_at(flat: &[TokenTree], index: usize) -> bool {
    if index >= 1 && matches!(&flat[index - 1], TokenTree::Punct(mark) if mark.as_char() == '#') {
        return true;
    }
    index >= 2
        && matches!(&flat[index - 2], TokenTree::Punct(mark) if mark.as_char() == '#')
        && matches!(&flat[index - 1], TokenTree::Punct(mark) if mark.as_char() == '!')
}

/// True when a stream's first token is the ident `name`.
fn group_starts_with_ident(stream: &proc_macro2::TokenStream, name: &str) -> bool {
    matches!(
        stream.clone().into_iter().next(),
        Some(TokenTree::Ident(head)) if head == name
    )
}

/// The first `super::*` glob shape: `super` plus `::` plus `*`, where the
/// star may sit inside a brace group at any depth (`super::{*}`,
/// `super::{a::{*}}`). Any spacing counts; comments are invisible at
/// token level. Plain `super::name` paths never match (no star).
pub fn super_glob_line(tokens: &proc_macro2::TokenStream) -> Option<usize> {
    let flat: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        match &flat[index] {
            TokenTree::Ident(head) if head == "super" => {
                if is_double_colon(&flat, index + 1) && star_follows(&flat, index + 3) {
                    return Some(head.span().start().line);
                }
            }
            TokenTree::Group(group) => {
                if let Some(line) = super_glob_line(&group.stream()) {
                    return Some(line);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// True when two colon puncts start at `index`, whatever their spacing.
fn is_double_colon(flat: &[TokenTree], index: usize) -> bool {
    matches!(flat.get(index), Some(TokenTree::Punct(first)) if first.as_char() == ':')
        && matches!(flat.get(index + 1), Some(TokenTree::Punct(second)) if second.as_char() == ':')
}

/// True when a star follows at `index`: literally, or anywhere inside the
/// group there (brace groups nest globs).
fn star_follows(flat: &[TokenTree], index: usize) -> bool {
    match flat.get(index) {
        Some(TokenTree::Punct(star)) if star.as_char() == '*' => true,
        Some(TokenTree::Group(group)) => stream_contains_star(&group.stream()),
        _ => false,
    }
}

/// True when a `*` punct occurs anywhere in a stream.
fn stream_contains_star(stream: &proc_macro2::TokenStream) -> bool {
    for tree in stream.clone() {
        match tree {
            TokenTree::Punct(star) if star.as_char() == '*' => return true,
            TokenTree::Group(group) if stream_contains_star(&group.stream()) => return true,
            _ => {}
        }
    }
    false
}

/// The first `macro_rules!` definition shape: `macro_rules`, `!`, a name
/// and a group, at any depth including function bodies and opaque macro
/// token streams. A bare `macro_rules` ident (a variable or function with
/// that name) is fully modeled and never matches; only the definition
/// shape refuses.
pub fn macro_def_line(tokens: &proc_macro2::TokenStream) -> Option<usize> {
    let flat: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        if let TokenTree::Group(group) = &flat[index] {
            if index >= 3
                && matches!(&flat[index - 3], TokenTree::Ident(head) if head == "macro_rules")
                && matches!(&flat[index - 2], TokenTree::Punct(mark) if mark.as_char() == '!' && mark.spacing() == Spacing::Alone)
                && matches!(&flat[index - 1], TokenTree::Ident(_))
            {
                return Some(group.span().start().line);
            }
            if let Some(line) = macro_def_line(&group.stream()) {
                return Some(line);
            }
        }
        index += 1;
    }
    None
}

/// True when an item's tokens hold a parent-denoting `super`: `super`
/// followed by `::`, or a bare `super` outside the exact `pub ( super )`
/// visibility shape. Method bodies, signatures and nested groups all
/// count; string contents and comments never do.
pub fn item_has_super_path(tokens: &proc_macro2::TokenStream) -> bool {
    let flat: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        match &flat[index] {
            // Any bare `super` outside `pub(super)` (skipped above as a
            // group) denotes the parent module: paths, `use super;`, or a
            // shape this scan does not model. All refuse.
            TokenTree::Ident(head) if head == "super" => {
                return true;
            }
            TokenTree::Group(group)
                if !is_pub_super_group(&flat, index) && item_has_super_path(&group.stream()) =>
            {
                return true;
            }
            _ => {}
        }
        index += 1;
    }
    false
}

/// True when the group at `index` is the `(super)` of a `pub(super)`
/// visibility: `pub` immediately before a parenthesis group whose whole
/// content is the lone `super` ident. Parens tokenize as one group, so the
/// check must look inside the group rather than at sibling puncts.
fn is_pub_super_group(flat: &[TokenTree], index: usize) -> bool {
    let TokenTree::Group(group) = &flat[index] else {
        return false;
    };
    if group.delimiter() != proc_macro2::Delimiter::Parenthesis {
        return false;
    }
    if !matches!(&flat[index.saturating_sub(1)], TokenTree::Ident(head) if head == "pub" && index >= 1)
    {
        return false;
    }
    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
    matches!(inner.as_slice(), [TokenTree::Ident(head)] if head == "super")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(text: &str) -> proc_macro2::TokenStream {
        text.parse().unwrap()
    }

    #[test]
    fn path_attr_shapes() {
        assert_eq!(path_attr_line(&stream("#[path = \"a.rs\"]")), Some(1));
        assert_eq!(path_attr_line(&stream("#[ path = \"a.rs\" ]")), Some(1));
        assert_eq!(path_attr_line(&stream("#![path = \"a.rs\"]")), Some(1));
        assert_eq!(path_attr_line(&stream("#[path]")), Some(1));
        assert_eq!(
            path_attr_line(&stream("mod m { #[path = \"a.rs\"] }")),
            Some(1)
        );
        // Multi-line hits report their own line, not line 1.
        assert_eq!(
            path_attr_line(&stream("fn f() {}\n#[path = \"a.rs\"]\n")),
            Some(2)
        );
        // Other attributes, macro names, bracket lookalikes without `#`,
        // and prose never match.
        assert_eq!(
            path_attr_line(&stream("#[cfg_attr(x, path = \"a.rs\")]")),
            None
        );
        assert_eq!(path_attr_line(&stream("#[doc = \"path\"]")), None);
        assert_eq!(path_attr_line(&stream("path!(x);")), None);
        assert_eq!(path_attr_line(&stream("let x = [path];")), None);
        assert_eq!(path_attr_line(&stream("\"#[path = \\\"a\\\"]\"")), None);
        assert_eq!(path_attr_line(&stream("fn f() {}")), None);
    }

    #[test]
    fn super_glob_shapes() {
        assert_eq!(super_glob_line(&stream("use super::*;")), Some(1));
        assert_eq!(super_glob_line(&stream("pub use super::*;")), Some(1));
        assert_eq!(super_glob_line(&stream("use super :: *;")), Some(1));
        assert_eq!(super_glob_line(&stream("use super::{*};")), Some(1));
        assert_eq!(super_glob_line(&stream("use self::super::*;")), Some(1));
        assert_eq!(super_glob_line(&stream("foo! { use super::*; }")), Some(1));
        assert_eq!(super_glob_line(&stream("use super::{a::{*}};")), Some(1));
        // Multi-line hits report their own line, not line 1.
        assert_eq!(
            super_glob_line(&stream("fn f() {}\nuse super::*;\n")),
            Some(2)
        );
        // Plain paths, groups without stars, non-super globs, missing
        // or single colons, macro metavariables, and prose never match.
        assert_eq!(super_glob_line(&stream("use super::{a};")), None);
        assert_eq!(super_glob_line(&stream("use super::{a, b};")), None);
        assert_eq!(super_glob_line(&stream("use super::{a{b}};")), None);
        assert_eq!(super_glob_line(&stream("use a::*;")), None);
        assert_eq!(super_glob_line(&stream("fn f() { super::a(); }")), None);
        assert_eq!(super_glob_line(&stream("use super;")), None);
        assert_eq!(super_glob_line(&stream("m! { super a * b }")), None);
        assert_eq!(super_glob_line(&stream("m! { super : a * b }")), None);
        assert_eq!(super_glob_line(&stream("m! { super::$x }")), None);
        assert_eq!(super_glob_line(&stream("\"super::*\"")), None);
        assert_eq!(super_glob_line(&stream("fn f() {}")), None);
    }

    #[test]
    fn macro_def_shapes() {
        assert_eq!(
            macro_def_line(&stream("macro_rules! m { () => {}; }")),
            Some(1)
        );
        assert_eq!(
            macro_def_line(&stream("fn f() { macro_rules! m { () => {}; } }")),
            Some(1)
        );
        assert_eq!(
            macro_def_line(&stream("foo! { macro_rules! m { () => {}; } }")),
            Some(1)
        );
        // Multi-line hits report their own line, not line 1.
        assert_eq!(
            macro_def_line(&stream("fn f() {}\nmacro_rules! m { () => {}; }\n")),
            Some(2)
        );
        // Calls, bare idents, near-shapes with a wrong triple, and prose
        // never match.
        assert_eq!(macro_def_line(&stream("m!();")), None);
        assert_eq!(macro_def_line(&stream("let macro_rules = 1;")), None);
        assert_eq!(macro_def_line(&stream("macro_rules!(x);")), None);
        assert_eq!(macro_def_line(&stream("x ! name {}")), None);
        assert_eq!(macro_def_line(&stream("macro_rules x y {}")), None);
        assert_eq!(macro_def_line(&stream("macro_rules ! 42 {}")), None);
        assert_eq!(macro_def_line(&stream("\"macro_rules! m\"")), None);
    }

    #[test]
    fn super_path_shapes() {
        assert!(item_has_super_path(&stream("fn f() { super::a(); }")));
        assert!(item_has_super_path(&stream(
            "fn f() { super::super::a(); }"
        )));
        assert!(item_has_super_path(&stream("use super;")));
        assert!(item_has_super_path(&stream("fn f() { m! { super::a } }")));
        assert!(item_has_super_path(&stream("f(super)")));
        assert!(item_has_super_path(&stream("pub(super, x)")));
        // Visibility, lookalikes and prose never match.
        assert!(!item_has_super_path(&stream("pub(super) fn f() {}")));
        assert!(!item_has_super_path(&stream("fn super_() {}")));
        assert!(!item_has_super_path(&stream("let s = \"super::a\";")));
        assert!(!item_has_super_path(&stream("fn f() {}")));
    }
}
