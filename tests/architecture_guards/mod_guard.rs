//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/architecture_guards.rs
//! Mod-trap guard (R4) for `#[path]`-loaded files.

use super::include_allow::resolve_include;
use super::rust_sources;

/// Every file named by a `#[path = "..."]` attribute in `sources`
/// (resolved repo-relative). Non-literal arguments panic naming the
/// file (fail closed).
fn path_loaded_files(sources: &[(String, String)]) -> std::collections::BTreeSet<String> {
    struct Find<'a> {
        path: &'a str,
        out: Vec<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Find<'_> {
        fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
            if node.path().is_ident("path") {
                let syn::Meta::NameValue(named) = &node.meta else {
                    panic!("{}: unparseable #[path] attribute", self.path);
                };
                let syn::Expr::Lit(literal) = &named.value else {
                    panic!("{}: unparseable #[path] attribute", self.path);
                };
                let syn::Lit::Str(value) = &literal.lit else {
                    panic!("{}: unparseable #[path] attribute", self.path);
                };
                self.out.push(value.value());
            }
            syn::visit::visit_attribute(self, node);
        }
    }
    let mut loaded = std::collections::BTreeSet::new();
    for (path, text) in sources {
        let ast = syn::parse_file(text)
            .unwrap_or_else(|error| panic!("{path}: cannot parse Rust: {error}"));
        let mut find = Find {
            path,
            out: Vec::new(),
        };
        syn::visit::visit_file(&mut find, &ast);
        for target in find.out {
            loaded.insert(resolve_include(path, &target));
        }
    }
    loaded
}

/// Plain file-backed `mod` declarations without `#[path]` in `text`:
/// `(line, name)` pairs. Only the module name's own span locates the
/// line (item spans start at the attributes).
fn plain_mods_in(text: &str) -> Vec<(usize, String)> {
    let out = Vec::new();
    let Ok(ast) = syn::parse_file(text) else {
        return out;
    };
    struct Find {
        out: Vec<(usize, String)>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Find {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if node.content.is_none() && !node.attrs.iter().any(|attr| attr.path().is_ident("path"))
            {
                self.out
                    .push((node.ident.span().start().line, node.ident.to_string()));
            }
            syn::visit::visit_item_mod(self, node);
        }
    }
    let mut find = Find { out: Vec::new() };
    syn::visit::visit_file(&mut find, &ast);
    find.out
}

/// The R4 trap: in a non-`mod.rs` file loaded through `#[path]`, a
/// plain `mod x;` loads beside the file, silently ignoring a
/// `<stem>/x.rs` child of the same name. Every such declaration
/// fails; split children of these files use the `#[path]` form.
/// `mod.rs` files are exempt (their plain mods resolve beside them
/// by definition), as are files outside `sources`.
fn mod_trap_violations(sources: &[(String, String)]) -> Vec<String> {
    let by_path: std::collections::HashMap<&str, &str> = sources
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let loaded = path_loaded_files(sources);
    let mut violations = Vec::new();
    for path in &loaded {
        let Some(text) = by_path.get(path.as_str()) else {
            continue;
        };
        if path.ends_with("/mod.rs") {
            continue;
        }
        let stem = path.strip_suffix(".rs").unwrap_or(path.as_str());
        for (line, name) in plain_mods_in(text) {
            let child = format!("{stem}/{name}.rs");
            if by_path.contains_key(child.as_str()) {
                violations.push(format!(
                    "{path}:{line}: plain `mod {name};` shadows {child} (use #[path])"
                ));
            }
        }
    }
    violations.sort();
    violations
}

#[test]
fn no_plain_mod_shadows_a_stem_child_in_path_loaded_files() {
    let mut sources = rust_sources("src");
    sources.extend(rust_sources("tests"));
    sources.extend(rust_sources("crates"));
    assert_eq!(
        mod_trap_violations(&sources),
        Vec::<String>::new(),
        "plain `mod` in a #[path]-loaded file shadows a stem child (R4)"
    );
}

#[test]
fn mod_trap_guard_detects_planted_traps() {
    let loader = (
        "src/loader.rs".to_string(),
        "#[path = \"loaded.rs\"]\nmod loaded;\n".to_string(),
    );
    let trapped = (
        "src/loaded.rs".to_string(),
        "mod part;\nfn x() {}\n".to_string(),
    );
    let stem = (
        "src/loaded/part.rs".to_string(),
        "fn part() {}\n".to_string(),
    );
    assert_eq!(
        mod_trap_violations(&[loader.clone(), trapped.clone(), stem.clone()]),
        vec![
            "src/loaded.rs:1: plain `mod part;` in #[path]-loaded file (use #[path])"
                .to_string()
        ]
    );
    // An explicit #[path] declaration is the fix, not a trap.
    let pathed = (
        "src/loaded.rs".to_string(),
        "#[path = \"loaded/part.rs\"]\nmod part;\n".to_string(),
    );
    assert!(mod_trap_violations(&[loader.clone(), pathed, stem.clone()]).is_empty());
    // A plain mod with no stem file is still the forbidden shape: the
    // trap is the declaration form, not the file it would shadow.
    let unshadowed = (
        "src/loaded.rs".to_string(),
        "mod other;\nfn x() {}\n".to_string(),
    );
    assert_eq!(
        mod_trap_violations(&[loader.clone(), unshadowed, stem]),
        vec![
            "src/loaded.rs:1: plain `mod other;` in #[path]-loaded file (use #[path])"
                .to_string()
        ]
    );
    // Attributes other than #[path] do not fix the shape either.
    let gated = (
        "src/loaded.rs".to_string(),
        "#[cfg(test)]\nmod part;\nfn x() {}\n".to_string(),
    );
    assert_eq!(
        mod_trap_violations(&[loader, gated]),
        vec![
            "src/loaded.rs:2: plain `mod part;` in #[path]-loaded file (use #[path])"
                .to_string()
        ]
    );
    // `mod.rs` children always resolve beside the file.
    let root_loader = (
        "src/root.rs".to_string(),
        "#[path = \"sub/mod.rs\"]\nmod sub;\n".to_string(),
    );
    let mod_rs = (
        "src/sub/mod.rs".to_string(),
        "mod part;\nfn x() {}\n".to_string(),
    );
    let sub_part = ("src/sub/part.rs".to_string(), "fn part() {}\n".to_string());
    assert!(mod_trap_violations(&[root_loader, mod_rs, sub_part]).is_empty());
}
