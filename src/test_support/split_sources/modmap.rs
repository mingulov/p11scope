//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/test_support/split_sources.rs
//! Module-declaration maps for the split-aware reader.

use super::file_text;
use std::collections::HashMap;

/// Join `dir` and a relative `rel` path, normalizing `.` and `..`.
/// Absolute `rel` or escaping above the root panics (fail closed).
fn normalize_join(dir: &str, rel: &str) -> String {
    if rel.starts_with('/') {
        panic!("split_sources: absolute module path {rel:?} unsupported");
    }
    let mut parts: Vec<&str> = Vec::new();
    let joined = format!("{dir}/{rel}");
    for component in joined.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                parts.pop().unwrap_or_else(|| {
                    panic!("split_sources: module path {rel:?} escapes its root")
                });
            }
            normal => parts.push(normal),
        }
    }
    parts.join("/")
}

/// Standard child candidates for plain `mod name;` (no `#[path]`) in
/// `root`: `<base>/name.rs` and `<base>/name/mod.rs`, where `<base>` is
/// the module directory (`.../name` for `.../name.rs`, `...` for
/// `.../mod.rs`).
fn plain_mod_candidates(root: &str, name: &str) -> Vec<String> {
    let (dir, file) = match root.rfind('/') {
        Some(at) => (&root[..at], &root[at + 1..]),
        None => ("", root),
    };
    let base = if file == "mod.rs" {
        dir.to_string()
    } else if let Some(stem) = file.strip_suffix(".rs") {
        if dir.is_empty() {
            stem.to_string()
        } else {
            format!("{dir}/{stem}")
        }
    } else {
        panic!("split_sources: {root}: not a Rust file, cannot resolve mod {name}");
    };
    vec![format!("{base}/{name}.rs"), format!("{base}/{name}/mod.rs")]
}

/// Value of `#[path = "..."]` on a module, if exactly one is present.
/// Several `#[path]` attributes panic (fail closed).
fn mod_path_attr(root: &str, name: &str, attrs: &[syn::Attribute]) -> Option<String> {
    let mut found = None;
    for attr in attrs {
        let syn::Meta::NameValue(named) = &attr.meta else {
            continue;
        };
        if !named.path.is_ident("path") {
            continue;
        }
        let syn::Expr::Lit(literal) = &named.value else {
            panic!("split_sources: {root}: mod {name}: #[path] is not a string");
        };
        let syn::Lit::Str(value) = &literal.lit else {
            panic!("split_sources: {root}: mod {name}: #[path] is not a string");
        };
        if found.is_some() {
            panic!("split_sources: {root}: mod {name}: several #[path] attributes");
        }
        found = Some(value.value());
    }
    found
}

/// True when attributes hold exactly `#[cfg(test)]` and no other
/// `cfg`/`cfg_attr`. Anything else cfg-like panics (fail closed) naming
/// the module, so non-standard test gates cannot silently pass as
/// production children.
fn mod_is_test(root: &str, name: &str, attrs: &[syn::Attribute]) -> bool {
    let mut cfgs = Vec::new();
    for attr in attrs {
        if attr.path().is_ident("cfg") || attr.path().is_ident("cfg_attr") {
            cfgs.push(attr);
        }
    }
    if cfgs.is_empty() {
        return false;
    }
    if cfgs.len() == 1
        && let syn::Meta::List(list) = &cfgs[0].meta
        && list.path.is_ident("cfg")
        && list.tokens.to_string().trim() == "test"
    {
        return true;
    }
    panic!("split_sources: {root}: mod {name}: ambiguous cfg attributes on a module");
}

/// Map every file-backed child module declared in `root` to whether it
/// is a test child: resolved path -> is_test. Inline modules are not
/// children. Conflicting declarations of one path panic.
pub(super) fn child_mod_map(root: &str) -> HashMap<String, bool> {
    let text = file_text(root);
    let ast = syn::parse_file(text)
        .unwrap_or_else(|error| panic!("split_sources: cannot parse {root}: {error}"));
    child_map_from_ast(root, &ast)
}

/// Pure core of `child_mod_map`: classify declarations in a given AST.
/// Test-only callers use this directly with explicit roots (no cache).
pub(super) fn child_map_from_ast(root: &str, ast: &syn::File) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    for item in &ast.items {
        let syn::Item::Mod(module) = item else {
            continue;
        };
        if module.content.is_some() {
            continue;
        }
        let name = module.ident.to_string();
        let is_test = mod_is_test(root, &name, &module.attrs);
        let mut resolved = Vec::new();
        if let Some(path) = mod_path_attr(root, &name, &module.attrs) {
            let dir = match root.rfind('/') {
                Some(at) => &root[..at],
                None => "",
            };
            resolved.push(normalize_join(dir, &path));
        } else {
            resolved.extend(plain_mod_candidates(root, &name));
        }
        for child in resolved {
            match map.get(&child) {
                None => {
                    map.insert(child, is_test);
                }
                Some(previous) if *previous == is_test => {}
                Some(_) => {
                    panic!("split_sources: {root}: conflicting declarations for child {child}")
                }
            }
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mod_candidates_resolve() {
        assert_eq!(
            plain_mod_candidates("src/foo.rs", "bar"),
            vec![
                "src/foo/bar.rs".to_string(),
                "src/foo/bar/mod.rs".to_string()
            ]
        );
        assert_eq!(
            plain_mod_candidates("src/foo/mod.rs", "bar"),
            vec![
                "src/foo/bar.rs".to_string(),
                "src/foo/bar/mod.rs".to_string()
            ]
        );
        assert_eq!(normalize_join("src/a", "b/c.rs"), "src/a/b/c.rs");
        assert_eq!(normalize_join("src/a", "../b.rs"), "src/b.rs");
    }

    #[test]
    #[should_panic(expected = "escapes its root")]
    fn normalize_join_escape_panics() {
        normalize_join("src", "../../outside.rs");
    }
}
