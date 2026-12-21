//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/test_support/split_sources.rs

use super::*;

// ---------------------------------------------------------------------------
// Canonical module closures (split-exact readers).
//
// A privacy gate or whole-module guard must scan exactly the Rust module
// tree it scanned before a split, not the header-defined subset. The
// enumerator below derives the recursive file-backed module tree of a
// split module facade from its `mod` declarations (facade first,
// then every transitively declared descendant in pre-order
// declaration order). Derivation is header-independent:
// pre-existing children without `split-from` headers, `#[path]`
// siblings and deeper descendants are members exactly like split
// children. No member list lives here: the full `src` walk forbids
// the isolated test-child names outside their canonical sites, so the
// explicit golden list lives with the gates in the integration tests,
// and the self-check there pins declaration enumeration equal to the
// golden list equal to the files on disk, while the lib dep-info leg
// pins the enumeration against what rustc compiled. Any drift — a
// new child, a removed header, a re-resolved `#[path]` — fails loudly
// instead of silently changing gate coverage.
//
// Scope is the RECURSIVE closure: the facade plus every
// transitively declared file-backed descendant, however deep and
// wherever `#[path]` points (including outside the module
// directory and across crates). Each member carries its gating
// chain so the dep-info leg prunes exactly what rustc prunes.
// ---------------------------------------------------------------------------

/// One member of a recursively enumerated module closure: the
/// repo-relative file plus the `#[cfg]` predicate chain gating it
/// (facade-to-file, empty when unconditionally compiled).
pub(crate) struct ClosureMember {
    pub(crate) file: String,
    pub(crate) chain: Vec<proc_macro2::TokenStream>,
}

/// Maximum module-tree depth below the facade. Real trees are
/// shallow; anything deeper is a pathological chain and fails loud.
pub(super) const MAX_CLOSURE_DEPTH: usize = 32;

/// Refuse module shapes the walker cannot own: `#[cfg_attr]` on a
/// file-backed module (conditional attributes could smuggle a
/// conditional path), `#[path]` on an inline module (re-scoped
/// ownership), and file-backed modules nested inside inline
/// modules (ownership needs the inline path). Absent today;
/// anything new fails loud instead of misresolving.
pub(super) fn refuse_exotic_mod_forms(root: &str, ast: &syn::File) {
    fn visit(root: &str, items: &[syn::Item], inline: bool) {
        for item in items {
            let syn::Item::Mod(module) = item else {
                continue;
            };
            let name = module.ident.to_string();
            if let Some((_, nested)) = &module.content {
                if module.attrs.iter().any(|attr| attr.path().is_ident("path")) {
                    panic!("split_sources: {root}: #[path] on inline mod {name}");
                }
                visit(root, nested, true);
            } else {
                if inline {
                    panic!(
                        "split_sources: {root}: file-backed mod {name} nested in an inline module"
                    );
                }
                if module
                    .attrs
                    .iter()
                    .any(|attr| attr.path().is_ident("cfg_attr"))
                {
                    panic!("split_sources: {root}: mod {name}: #[cfg_attr] on a module");
                }
            }
        }
    }
    visit(root, &ast.items, false);
}

/// The validated recursive file-backed module tree under `facade`
/// at an explicit `root`: the facade first, then every
/// transitively declared child in pre-order declaration order,
/// each with its gating chain. `#[path]` resolves relative to the
/// declaring file exactly as rustc does (including paths leaving
/// the directory); plain children follow the file-stem rule from
/// their own file, so path-loaded files own their children
/// correctly. Fails closed: an unresolvable declaration errors
/// typed, while an ambiguous one, a re-entered file (a module
/// cycle rustc would reject) or an exotic module shape panics
/// naming the site.
pub(crate) fn module_closure_members_at(
    root: &std::path::Path,
    facade: &str,
) -> Result<Vec<ClosureMember>, ChildGraphError> {
    #[allow(clippy::too_many_arguments)]
    fn visit(
        root: &std::path::Path,
        file: &str,
        chain: &[proc_macro2::TokenStream],
        depth: usize,
        seen: &mut std::collections::HashSet<String>,
        out: &mut Vec<ClosureMember>,
    ) -> Result<(), ChildGraphError> {
        if depth > MAX_CLOSURE_DEPTH {
            panic!("split_sources: {file}: module tree deeper than {MAX_CLOSURE_DEPTH}");
        }
        if !seen.insert(file.to_string()) {
            panic!("split_sources: {file}: module cycle re-enters this file");
        }
        let text =
            std::fs::read_to_string(root.join(file)).map_err(|_| ChildGraphError::MissingFile {
                file: file.to_string(),
            })?;
        let ast = syn::parse_file(&text)
            .unwrap_or_else(|error| panic!("split_sources: cannot parse {file}: {error}"));
        refuse_exotic_mod_forms(file, &ast);
        out.push(ClosureMember {
            file: file.to_string(),
            chain: chain.to_vec(),
        });
        for decl in modmap::declared_children_in(file, &text)? {
            let found: Vec<&String> = decl
                .targets
                .iter()
                .filter(|target| root.join(target).is_file())
                .collect();
            let [child] = found.as_slice() else {
                if found.is_empty() {
                    if decl.pathed {
                        return Err(ChildGraphError::UnresolvablePath {
                            parent: file.to_string(),
                            name: decl.name.clone(),
                            target: decl.targets.join(", "),
                        });
                    }
                    return Err(ChildGraphError::MissingDeclaredChild {
                        parent: file.to_string(),
                        name: decl.name.clone(),
                    });
                }
                panic!(
                    "split_sources: {file}: `mod {}` is ambiguous: {}",
                    decl.name,
                    found
                        .iter()
                        .map(|target| target.as_str())
                        .collect::<Vec<_>>()
                        .join(" and ")
                );
            };
            let mut chain = chain.to_vec();
            chain.extend(decl.cfgs.iter().cloned());
            visit(root, child, &chain, depth + 1, seen, out)?;
        }
        Ok(())
    }
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    visit(root, facade, &[], 0, &mut seen, &mut out)?;
    Ok(out)
}

/// The validated recursive file-backed module tree under `facade`
/// as plain files (see [`module_closure_members_at`] for the
/// gating chains): the facade first, then every transitively
/// declared child in pre-order declaration order.
pub(crate) fn module_closure_files_at(
    root: &std::path::Path,
    facade: &str,
) -> Result<Vec<String>, ChildGraphError> {
    Ok(module_closure_members_at(root, facade)?
        .into_iter()
        .map(|member| member.file)
        .collect())
}

/// One cached [`Chunk`] per listed file, in list order.
pub(crate) fn module_chunks(files: &[&str]) -> Vec<Chunk> {
    files
        .iter()
        .map(|file| Chunk {
            file: (*file).to_string(),
            text: file_text(file).to_string(),
        })
        .collect()
}

/// Full text of a split module's recursive closure under the
/// ambient source root: the declaration-enumerated files in
/// pre-order declaration order with the `read` join rule. The
/// integration self-check pins this enumeration equal to the
/// golden member list.
pub(crate) fn read_enumerated(facade: &str) -> String {
    read_enumerated_at(&source_root(), facade)
}

/// [`read_enumerated`] under an explicit `root` (fixture trees;
/// uncached, so parallel tests sharing one process never observe
/// each other's roots through the ambient-root cache or
/// environment).
pub(crate) fn read_enumerated_at(root: &std::path::Path, facade: &str) -> String {
    let files = module_closure_files_at(root, facade)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let chunks: Vec<Chunk> = files
        .iter()
        .map(|file| {
            let text = std::fs::read_to_string(root.join(file))
                .unwrap_or_else(|error| panic!("split_sources: cannot read {file}: {error}"));
            Chunk {
                file: file.clone(),
                text,
            }
        })
        .collect();
    join_chunk_texts(&chunks)
}
