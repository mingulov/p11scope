//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/test_support/split_sources.rs
//! Module-declaration maps for the split-aware reader.

use std::collections::HashSet;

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

/// True when `path` is a crate root, whose plain `mod` children
/// resolve beside it rather than in a stem directory: the fixed
/// root names, immediate children of target directories, and the
/// build script. No custom target paths exist in this tree, so any
/// future one must extend this rule (an unrecognized root fails
/// loud as an unresolvable graph, never silently).
fn is_crate_root(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    if matches!(file, "lib.rs" | "main.rs" | "mod.rs" | "build.rs") {
        return true;
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() >= 2
        && matches!(
            segments[segments.len() - 2],
            "tests" | "examples" | "benches" | "bin"
        )
        && file.ends_with(".rs")
    {
        return true;
    }
    false
}

/// Standard child candidates for plain `mod name;` (no `#[path]`) in
/// `root`: beside the file for crate roots (`<dir>/name.rs` and
/// `<dir>/name/mod.rs`), otherwise `<base>/name.rs` and
/// `<base>/name/mod.rs`, where `<base>` is the module directory
/// (`.../name` for `.../name.rs`, `...` for `.../mod.rs`).
fn plain_mod_candidates(root: &str, name: &str) -> Vec<String> {
    let (dir, file) = match root.rfind('/') {
        Some(at) => (&root[..at], &root[at + 1..]),
        None => ("", root),
    };
    if !file.ends_with(".rs") {
        panic!("split_sources: {root}: not a Rust file, cannot resolve mod {name}");
    }
    let base = if is_crate_root(root) {
        dir.to_string()
    } else {
        let stem = file.strip_suffix(".rs").expect("checked above");
        if dir.is_empty() {
            stem.to_string()
        } else {
            format!("{dir}/{stem}")
        }
    };
    if base.is_empty() {
        return vec![format!("{name}.rs"), format!("{name}/mod.rs")];
    }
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

/// Resolved paths of every file-backed child module declared in `root`,
/// without classifying test gates: for checks that only need the declared
/// set. A module whose gate is not plain `#[cfg(test)]` still panics in
/// the classifying queries below (fail closed, by design).
pub(super) fn child_paths_from_ast(root: &str, ast: &syn::File) -> HashSet<String> {
    let mut paths = HashSet::new();
    for item in &ast.items {
        let syn::Item::Mod(module) = item else {
            continue;
        };
        if module.content.is_some() {
            continue;
        }
        let name = module.ident.to_string();
        if let Some(path) = mod_path_attr(root, &name, &module.attrs) {
            let dir = match root.rfind('/') {
                Some(at) => &root[..at],
                None => "",
            };
            paths.insert(normalize_join(dir, &path));
        } else {
            paths.extend(plain_mod_candidates(root, &name));
        }
    }
    paths
}

/// Classify the one file-backed declaration of `root` that resolves to
/// `child`: `Some(true)` for `#[cfg(test)]`, `Some(false)` for
/// production, `None` when nothing declares it. Only the queried
/// declaration is judged, so a split root keeps exotic gates on
/// siblings no split child claims (a `#[cfg(all(test, ...))]` opt-in
/// module): those never enter the split closure and must not break
/// it. A queried exotic gate still panics, and conflicting
/// declarations for one child still panic (fail closed, as before).
pub(super) fn child_test_flag_from_ast(root: &str, ast: &syn::File, child: &str) -> Option<bool> {
    let mut found = None;
    for item in &ast.items {
        let syn::Item::Mod(module) = item else {
            continue;
        };
        if module.content.is_some() {
            continue;
        }
        let name = module.ident.to_string();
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
        if !resolved.iter().any(|target| target == child) {
            continue;
        }
        let is_test = mod_is_test(root, &name, &module.attrs);
        match found {
            None => {
                found = Some(is_test);
            }
            Some(previous) if previous == is_test => {}
            Some(_) => {
                panic!("split_sources: {root}: conflicting declarations for child {child}")
            }
        }
    }
    found
}

/// One file-backed module declaration: its name, resolved candidate
/// targets, whether a `#[path]` attribute (rather than plain
/// module resolution) produced them, and the raw `#[cfg]`
/// predicates gating it (empty when ungated). Configuration
/// attributes do not affect existence, but the recursive walker
/// records them so the dep-info leg can prune exactly what rustc
/// prunes. `#[cfg_attr]` on a module is refused by the recursive
/// walker (fail closed); this resolver ignores it like before.
pub(super) struct Decl {
    pub(super) name: String,
    pub(super) targets: Vec<String>,
    pub(super) pathed: bool,
    pub(super) cfgs: Vec<proc_macro2::TokenStream>,
}

/// Join `dir` and a `#[path]` value, normalizing `.` and `..`.
/// Absolute values or escapes above the root yield `None` (the
/// typed counterpart to `normalize_join`, which panics for the
/// production path).
fn join_attr_path(dir: &str, rel: &str) -> Option<String> {
    if rel.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    let joined = format!("{dir}/{rel}");
    for component in joined.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            normal => parts.push(normal),
        }
    }
    Some(parts.join("/"))
}

/// Every file-backed child module declared by `text` (claimed to be
/// `root`), without judging configurations: inline modules are not
/// children. A `#[path]` that is non-literal, doubled, or unjoinable
/// yields a typed `UnresolvablePath` instead of panicking.
pub(super) fn declared_children_in(
    root: &str,
    text: &str,
) -> Result<Vec<Decl>, super::ChildGraphError> {
    use super::ChildGraphError;
    let ast = syn::parse_file(text)
        .unwrap_or_else(|error| panic!("split_sources: cannot parse {root}: {error}"));
    let mut decls = Vec::new();
    for item in &ast.items {
        let syn::Item::Mod(module) = item else {
            continue;
        };
        if module.content.is_some() {
            continue;
        }
        let name = module.ident.to_string();
        let mut cfgs = Vec::new();
        for attr in &module.attrs {
            if !attr.path().is_ident("cfg") {
                continue;
            }
            let syn::Meta::List(list) = &attr.meta else {
                panic!("split_sources: {root}: mod {name}: malformed #[cfg]");
            };
            cfgs.push(list.tokens.clone());
        }
        let mut paths = Vec::new();
        for attr in &module.attrs {
            if !attr.path().is_ident("path") {
                continue;
            }
            let syn::Meta::NameValue(named) = &attr.meta else {
                continue;
            };
            if !named.path.is_ident("path") {
                continue;
            }
            let syn::Expr::Lit(literal) = &named.value else {
                return Err(ChildGraphError::UnresolvablePath {
                    parent: root.to_string(),
                    name: name.clone(),
                    target: "non-string #[path]".to_string(),
                });
            };
            let syn::Lit::Str(value) = &literal.lit else {
                return Err(ChildGraphError::UnresolvablePath {
                    parent: root.to_string(),
                    name: name.clone(),
                    target: "non-string #[path]".to_string(),
                });
            };
            paths.push(value.value());
        }
        if paths.len() > 1 {
            return Err(ChildGraphError::UnresolvablePath {
                parent: root.to_string(),
                name: name.clone(),
                target: format!("several #[path] attributes: {paths:?}"),
            });
        }
        if let Some(path) = paths.into_iter().next() {
            let dir = match root.rfind('/') {
                Some(at) => &root[..at],
                None => "",
            };
            match join_attr_path(dir, &path) {
                Some(joined) => decls.push(Decl {
                    name,
                    targets: vec![joined],
                    pathed: true,
                    cfgs,
                }),
                None => {
                    return Err(ChildGraphError::UnresolvablePath {
                        parent: root.to_string(),
                        name,
                        target: path,
                    });
                }
            }
        } else {
            decls.push(Decl {
                name: name.clone(),
                targets: plain_mod_candidates(root, &name),
                pathed: false,
                cfgs,
            });
        }
    }
    Ok(decls)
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
        assert_eq!(
            plain_mod_candidates("tests/x.rs", "support"),
            vec![
                "tests/support.rs".to_string(),
                "tests/support/mod.rs".to_string()
            ]
        );
        assert_eq!(
            plain_mod_candidates("src/lib.rs", "m"),
            vec!["src/m.rs".to_string(), "src/m/mod.rs".to_string()]
        );
        assert_eq!(normalize_join("src/a", "b/c.rs"), "src/a/b/c.rs");
        assert_eq!(normalize_join("src/a", "../b.rs"), "src/b.rs");
    }

    #[test]
    #[should_panic(expected = "escapes its root")]
    fn normalize_join_escape_panics() {
        normalize_join("src", "../../outside.rs");
    }

    #[test]
    fn declared_children_record_cfg_chains() {
        let decls = declared_children_in("src/m/mod.rs", "#[cfg(test)]\nmod child;\nmod plain;\n")
            .expect("decls resolve");
        assert_eq!(decls.len(), 2);
        assert_eq!(decls[0].name, "child");
        assert_eq!(decls[0].cfgs.len(), 1);
        assert!(decls[1].cfgs.is_empty());
    }

    #[test]
    fn declared_children_refuse_unjoinable_path() {
        let err = declared_children_in("src/m.rs", "#[path = \"/abs.rs\"]\nmod evil;\n")
            .err()
            .expect("absolute path refuses");
        assert_eq!(err.code(), "unresolvable_path");
        let err = declared_children_in("src/m.rs", "#[path = \"../../escape.rs\"]\nmod evil;\n")
            .err()
            .expect("escaping path refuses");
        assert_eq!(err.code(), "unresolvable_path");
    }

    #[test]
    fn declared_children_refuse_doubled_and_non_string_path() {
        let err = declared_children_in(
            "src/m.rs",
            "#[path = \"a.rs\"]\n#[path = \"b.rs\"]\nmod evil;\n",
        )
        .err()
        .expect("doubled path refuses");
        assert_eq!(err.code(), "unresolvable_path");
        let err = declared_children_in("src/m.rs", "#[path = 42]\nmod evil;\n")
            .err()
            .expect("non-string path refuses");
        assert_eq!(err.code(), "unresolvable_path");
    }

    #[test]
    #[should_panic(expected = "malformed #[cfg]")]
    fn declared_children_panic_on_malformed_cfg() {
        let _ = declared_children_in("src/m.rs", "#[cfg]\nmod evil;\n");
    }
}
