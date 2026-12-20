//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Caller-map integrity, positive side: every doc row that names an
//! app item resolves to exactly one item at the pinned base with a
//! matching token-stream hash. The check logic lives in
//! `support/check.rs` (shared with the negatives target); this file
//! holds only the seven whole-tree assertions.
//!
//! RED-first workflow: rows are drafted with wrong shas (or fences
//! left empty) and the failure output prints resolver-computed
//! actuals, which the author reviews against the p11-refs evidence
//! before pasting.

#[path = "support/check.rs"]
mod check;
#[path = "support/resolve.rs"]
mod resolve;
#[path = "support/roles.rs"]
mod roles;

use check::{
    DEFINING_FILES, EXPECTED_COUNTS, ORACLE_SPANS, collect_hits, count_failures, cover_failures,
    crate_dir, load_rows, mention_failures, mirrors_all_names, mirrors_complete_failures,
    mirrors_top_names, oracle_cuts_present, path_failures, verify_forward,
};
use resolve::{base_file_text, base_rs_files, extract_base_tree, top_level_public, workspace_root};
use roles::{
    crate_defined_paths, crate_ident_union, crate_src_texts, mirrors_role_failures,
    role_copy_failures,
};
use std::collections::BTreeSet;

#[test]
fn rows_resolve_and_match() {
    let (_docs, rows) = load_rows();
    let root = workspace_root();
    let (_resolved, failures) = verify_forward(&root, &rows);
    assert!(
        failures.is_empty(),
        "forward failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn reverse_coverage_closed() {
    let (_docs, rows) = load_rows();
    let root = workspace_root();
    let (resolved, forward) = verify_forward(&root, &rows);
    assert!(
        forward.is_empty(),
        "forward failures:\n{}",
        forward.join("\n")
    );
    let mut names = mirrors_top_names(&rows);
    assert!(!names.is_empty(), "MIRRORS fence holds no names");
    // Private helpers cannot be named cross-file: intersect with the
    // public names of the defining files (any `pub` form counts).
    let mut public = BTreeSet::new();
    for file in DEFINING_FILES {
        let text = base_file_text(&root, file).expect("defining file at base");
        public.extend(top_level_public(&text).expect("defining file parses"));
    }
    names.retain(|name| public.contains(name));
    assert!(!names.is_empty(), "no public MIRRORS names");
    let temp = tempfile::tempdir().expect("tempdir for base tree");
    extract_base_tree(&root, temp.path()).expect("extract base tree");
    let mut files = Vec::new();
    for rel in base_rs_files(&root).expect("base file list") {
        let disk = temp.path().join(&rel);
        let text = std::fs::read_to_string(&disk)
            .unwrap_or_else(|_| panic!("base file unreadable after extract: {rel}"));
        files.push((rel, text));
    }
    assert!(!files.is_empty(), "base tree walk found no files");
    let (hits, mut failures) = collect_hits(&files, &names);
    failures.extend(cover_failures(&rows, &resolved, &hits));
    assert!(
        failures.is_empty(),
        "reverse failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn prose_mentions_covered() {
    let (docs, rows) = load_rows();
    let names = mirrors_all_names(&rows);
    let failures = mention_failures(&docs, &rows, &names);
    assert!(
        failures.is_empty(),
        "mention failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn doc_paths_exist() {
    let (docs, _rows) = load_rows();
    let root = workspace_root();
    let failures = path_failures(&root, &crate_dir(), &docs);
    assert!(
        failures.is_empty(),
        "path failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn oracle_cuts_match_build_table() {
    let build = std::fs::read_to_string(crate_dir().join("oracle/build.rs")).expect("build.rs");
    let missing = oracle_cuts_present(&build, ORACLE_SPANS);
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

#[test]
fn mirrors_complete() {
    let (_docs, rows) = load_rows();
    let root = workspace_root();
    let failures = mirrors_complete_failures(&root, &rows, ORACLE_SPANS);
    assert!(
        failures.is_empty(),
        "completeness failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn mirrors_roles_match_crate() {
    let (_docs, rows) = load_rows();
    let dir = crate_dir();
    let files = crate_src_texts(&dir).expect("crate src texts");
    let defined = crate_defined_paths(&files).expect("crate parses");
    assert!(!defined.is_empty(), "crate defines no items");
    let idents = crate_ident_union(&files).expect("crate idents");
    let failures = mirrors_role_failures(&rows, &defined, &idents);
    assert!(
        failures.is_empty(),
        "role failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn row_roles_consistent() {
    let (_docs, rows) = load_rows();
    let failures = role_copy_failures(&rows);
    assert!(
        failures.is_empty(),
        "role-copy failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn row_counts_pinned() {
    let (_docs, rows) = load_rows();
    let failures = count_failures(&rows, EXPECTED_COUNTS);
    assert!(
        failures.is_empty(),
        "count failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn live_endpoint_acquisition_has_one_engine() {
    use quote::ToTokens;
    use syn::{Expr, Item, Stmt};

    let root = workspace_root();
    let read = |path| {
        let text = std::fs::read_to_string(root.join(path)).expect("live app source");
        syn::parse_file(&text).expect("live app source parses")
    };
    let test_only = |module: &syn::ItemMod| {
        module.attrs.iter().any(|attr| {
            attr.path().is_ident("cfg") && attr.meta.to_token_stream().to_string() == "cfg (test)"
        })
    };
    let metadata = read("src/caller_metadata.rs");
    let acquisition = metadata.items.iter().find_map(|item| match item {
        Item::Mod(m) if m.ident == "acquisition" => Some(m),
        _ => None,
    });
    let acquisition = acquisition.expect("existing application acquisition test module");
    assert!(
        test_only(acquisition) && acquisition.content.is_none(),
        "the old app acquisition path must be test-only"
    );
    let old = read("src/caller_metadata/acquisition.rs");
    assert!(
        old.items.iter().all(|item| matches!(item, Item::Use(_))
            || matches!(item, Item::Mod(m) if m.ident == "tests" && test_only(m))),
        "no production acquisition implementation may remain in the old file"
    );

    let backend = read("src/process/cgroup_context.rs");
    let entry = backend.items.iter().find_map(|item| match item {
        Item::Fn(f) if f.sig.ident == "acquire_retained_cgroup_sample" => Some(f),
        _ => None,
    });
    let Some(Stmt::Expr(Expr::Call(call), None)) = entry
        .expect("live retained endpoint entry")
        .block
        .stmts
        .last()
    else {
        panic!("live backend must return the canonical endpoint result");
    };
    let Expr::Path(path) = call.func.as_ref() else {
        panic!("live backend must name the canonical acquisition function");
    };
    assert_eq!(
        path.to_token_stream().to_string(),
        "scopekit_cgroup :: acquire :: acquire_endpoint_sample"
    );
}

#[test]
fn live_collection_control_has_one_owner() {
    use quote::ToTokens as _;
    use syn::Item;

    let text = std::fs::read_to_string(workspace_root().join("src/scope/inventory_cgroup.rs"))
        .expect("read live app scope source");
    let source = syn::parse_file(&text).expect("live app scope source parses");
    for item in &source.items {
        let ident = match item {
            Item::Enum(item) => &item.ident,
            Item::Struct(item) => &item.ident,
            Item::Type(item) => &item.ident,
            _ => continue,
        };
        assert!(
            ident != "CollectionControl" && ident != "CollectionStop",
            "the app retains a duplicate collection control definition"
        );
    }
    let imports = source
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Use(i) => Some(i.to_token_stream().to_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        imports
            .iter()
            .filter(|i| i.contains("CollectionControl") && i.contains("CollectionStop"))
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["pub (crate) use scopekit_cgroup :: walk :: { CollectionControl , CollectionStop } ;"]
    );
}

#[test]
fn live_candidate_quota_and_work_have_one_owner() {
    use quote::ToTokens as _;
    use syn::Item;

    let text = std::fs::read_to_string(workspace_root().join("src/scope/inventory_cgroup.rs"))
        .expect("read live app scope source");
    let source = syn::parse_file(&text).expect("live app scope source parses");
    for item in &source.items {
        let ident = match item {
            Item::Enum(item) => &item.ident,
            Item::Struct(item) => &item.ident,
            Item::Type(item) => &item.ident,
            _ => continue,
        };
        assert!(
            ident != "CandidateQuota" && ident != "CgroupWork",
            "the app retains a duplicate collection quota or work type: {ident}"
        );
    }
    let imports = source
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Use(i) => Some(i.to_token_stream().to_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        imports
            .iter()
            .filter(|i| i.contains("CandidateQuota") || i.contains("CgroupWork"))
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["pub (crate) use scopekit_cgroup :: walk :: { CandidateQuota , CgroupWork } ;"]
    );
}
