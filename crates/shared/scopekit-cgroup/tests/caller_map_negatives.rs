//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Caller-map negatives: each plants one defect class and asserts the
//! check in `support/check.rs` REDs it. The round sweep weakens each
//! rule in turn; these tests are the killers.

#[path = "support/check.rs"]
mod check;
#[path = "support/resolve.rs"]
mod resolve;
#[path = "support/roles.rs"]
mod roles;

use check::{
    Hit, ORACLE_SPANS, Row, check_attribution, check_row_rules, code_spans, collect_hits,
    count_failures, cover_failures, crate_dir, load_rows, looks_like_repo_path, mention_failures,
    mirrors_complete_failures, mirrors_top_names, oracle_cuts_present, parse_fences, path_failures,
    span_names, tripwire_failures, verify_forward,
};
use resolve::{
    ResolvedFile, ResolvedItem, assert_base_available, base_file_text, is_strict_ancestor,
    resolve_file, resolve_path, workspace_root,
};
use roles::{
    crate_defined_paths, crate_ident_union, defined_key, mirrors_role_failures, role_copy_failures,
};
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// Negatives: each plants one defect class and asserts the check REDs it.
// The round sweep weakens each rule in turn; these tests are the killers.
// ---------------------------------------------------------------------------

fn planted_row(doc: &str, file: &str, path: &str, sha: &str, claims: &[&str]) -> Row {
    Row {
        doc: doc.to_owned(),
        file: file.to_owned(),
        path: path.to_owned(),
        sha: sha.to_owned(),
        claims: claims.iter().map(ToString::to_string).collect(),
        // Planted rows bypass `parse_fences` by design (fence parsing
        // has its own negatives); the empty role skips the MIRRORS
        // kind cross-check downstream.
        role: String::new(),
    }
}

fn planted_mirror_row(file: &str, path: &str, role: &str) -> Row {
    let mut row = planted_row("MIRRORS.md", file, path, ZERO_SHA, &[]);
    row.role = role.to_owned();
    row
}

fn planted_hit(file: &str, path: &str, name: &str, nth: usize) -> Hit {
    Hit {
        file: file.to_owned(),
        path: path.to_owned(),
        name: name.to_owned(),
        nth,
    }
}

fn planted_item(sha: &str, kind: &str, test_context: bool, idents: &[&str]) -> ResolvedItem {
    ResolvedItem {
        sha256: sha.to_owned(),
        idents: idents.iter().map(ToString::to_string).collect(),
        test_context,
        kind: kind.to_owned(),
    }
}

const ZERO_SHA: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn negative_phantom_file() {
    let root = workspace_root();
    let rows = vec![planted_row(
        "CALLERS.md",
        "src/nope.rs",
        "foo",
        ZERO_SHA,
        &["Bar"],
    )];
    let (_resolved, failures) = verify_forward(&root, &rows);
    assert_eq!(failures.len(), 1, "want exactly the phantom: {failures:?}");
    assert!(
        failures[0].contains("phantom file"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_phantom_item() {
    let root = workspace_root();
    let rows = vec![planted_row(
        "MIRRORS.md",
        "src/caller_metadata.rs",
        "NopeMissing",
        ZERO_SHA,
        &[],
    )];
    let (_resolved, failures) = verify_forward(&root, &rows);
    assert_eq!(failures.len(), 1, "want exactly the phantom: {failures:?}");
    assert!(
        failures[0].contains("zero matches"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_ambiguous_item() {
    let parsed =
        resolve_file("#[cfg(a)] fn twin() {}\n#[cfg(b)] fn twin() {}\n").expect("snippet parses");
    let error = resolve_path(&parsed, "twin").expect_err("twins must be ambiguous");
    assert!(error.contains("2 matches"), "wrong error: {error}");
}

#[test]
fn negative_impl_ordinal() {
    let parsed =
        resolve_file("struct T;\nimpl T {\n fn a(&self) {}\n}\nimpl T {\n fn b(&self) {}\n}\n")
            .expect("snippet parses");
    let err = resolve_path(&parsed, "T::impl").expect_err("two impls are ambiguous");
    assert!(err.contains("2 matches"), "wrong error: {err}");
    let first = resolve_path(&parsed, "T::impl[0]").expect("ordinal 0");
    let second = resolve_path(&parsed, "T::impl[1]").expect("ordinal 1");
    assert_ne!(first.sha256, second.sha256);
    let err = resolve_path(&parsed, "T::impl[2]").expect_err("ordinal 2 is out of range");
    assert!(err.contains("out of range"), "wrong error: {err}");
}

#[test]
fn negative_twin_method_ordinal() {
    // Two trait impls each define `from`: the bare path is ambiguous
    // and each twin resolves by file-order ordinal; an ordinal row
    // covers only the twin hit it pins, and only for a claimed name.
    let parsed = resolve_file(
        "struct T;\nstruct A;\nstruct B;\nimpl From<A> for T {\n fn from(_: A) -> Self { T }\n}\nimpl From<B> for T {\n fn from(_: B) -> Self { T }\n}\n",
    )
    .expect("snippet parses");
    let err = resolve_path(&parsed, "T::from").expect_err("twin methods are ambiguous");
    assert!(err.contains("2 matches"), "wrong error: {err}");
    let first = resolve_path(&parsed, "T::from[0]").expect("ordinal 0");
    let second = resolve_path(&parsed, "T::from[1]").expect("ordinal 1");
    assert_ne!(first.sha256, second.sha256);
    let err = resolve_path(&parsed, "T::from[2]").expect_err("ordinal 2 is out of range");
    assert!(err.contains("out of range"), "wrong error: {err}");
    let row = planted_row(
        "CALLERS.md",
        "src/snippet.rs",
        "T::from[0]",
        ZERO_SHA,
        &["A"],
    );
    let mut resolved = BTreeMap::new();
    resolved.insert(
        ("src/snippet.rs".to_owned(), "T::from[0]".to_owned()),
        planted_item(ZERO_SHA, "method", false, &["A"]),
    );
    let own = planted_hit("src/snippet.rs", "T::from", "A", 0);
    assert!(cover_failures(std::slice::from_ref(&row), &resolved, &[own]).is_empty());
    // Same twin, unclaimed name: uncovered.
    let unclaimed = planted_hit("src/snippet.rs", "T::from", "B", 0);
    let cover = cover_failures(std::slice::from_ref(&row), &resolved, &[unclaimed]);
    assert_eq!(cover.len(), 1, "unclaimed name must RED: {cover:?}");
    // Same name, other twin: uncovered — no ordinal row covers every
    // twin use.
    let other = planted_hit("src/snippet.rs", "T::from", "A", 1);
    let cover = cover_failures(&[row], &resolved, &[other]);
    assert_eq!(cover.len(), 1, "other twin must RED: {cover:?}");
}

#[test]
fn negative_cover_requires_claim() {
    // A row at the hit's path that does not claim the hit's name
    // covers nothing: coverage is keyed by (file, path, name).
    let row = planted_row(
        "CALLERS.md",
        "src/x.rs",
        "consumer",
        ZERO_SHA,
        &["CollectionControl"],
    );
    let hit = planted_hit("src/x.rs", "consumer", "CgroupWalkBudget", 0);
    let cover = cover_failures(&[row], &BTreeMap::new(), &[hit]);
    assert_eq!(cover.len(), 1, "unclaimed hit must RED: {cover:?}");
    assert!(
        cover[0].contains("uncovered use"),
        "wrong error: {}",
        cover[0]
    );
}

#[test]
fn negative_wrong_sha() {
    let root = workspace_root();
    let text = base_file_text(&root, "src/caller_metadata.rs").expect("base file");
    let parsed = resolve_file(&text).expect("base parses");
    let item = resolve_path(&parsed, "parse_cgroup_membership").expect("real item");
    let mut bad = item.sha256.clone();
    bad.replace_range(0..1, if bad.starts_with('0') { "1" } else { "0" });
    let row = planted_row(
        "MIRRORS.md",
        "src/caller_metadata.rs",
        "parse_cgroup_membership",
        &bad,
        &[],
    );
    let failures = check_row_rules(&row, item);
    assert_eq!(failures.len(), 1, "want exactly the drift: {failures:?}");
    assert!(
        failures[0].contains("sha drift"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_callers_requires_claim() {
    let row = planted_row("CALLERS.md", "src/x.rs", "user", ZERO_SHA, &[]);
    let item = planted_item(ZERO_SHA, "fn", false, &["Ported"]);
    let failures = check_row_rules(&row, &item);
    assert_eq!(
        failures.len(),
        1,
        "want exactly the claim rule: {failures:?}"
    );
    assert!(
        failures[0].contains("must claim"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_bad_claim() {
    let row = planted_row("MIRRORS.md", "src/x.rs", "user", ZERO_SHA, &["NopeMissing"]);
    let item = planted_item(ZERO_SHA, "fn", false, &["Ported"]);
    let failures = check_row_rules(&row, &item);
    assert_eq!(
        failures.len(),
        1,
        "want exactly the claim rule: {failures:?}"
    );
    assert!(
        failures[0].contains("names no ident"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_nontest_mod_row_covers_exact_only() {
    // Anti-blanket: a production module row attests its own tokens
    // (exact hit covered) but never its descendants (their hit stays
    // uncovered). The mod row is allowed; the blanket is not.
    let row = planted_row("CALLERS.md", "src/x.rs", "helpers", ZERO_SHA, &["Ported"]);
    let item = planted_item(ZERO_SHA, "mod", false, &["Ported"]);
    assert!(check_row_rules(&row, &item).is_empty());
    let mut resolved = BTreeMap::new();
    resolved.insert(("src/x.rs".to_owned(), "helpers".to_owned()), item);
    let own = planted_hit("src/x.rs", "helpers", "Ported", 0);
    assert!(cover_failures(std::slice::from_ref(&row), &resolved, &[own]).is_empty());
    let inner = planted_hit("src/x.rs", "helpers::user", "Ported", 0);
    let cover = cover_failures(&[row], &resolved, &[inner]);
    assert_eq!(cover.len(), 1, "descendant must stay uncovered: {cover:?}");
    assert!(
        cover[0].contains("uncovered use"),
        "wrong error: {}",
        cover[0]
    );
}

#[test]
fn negative_test_mod_row_passes_rules() {
    // Positive control: a test-context module row with a present claim
    // and matching sha is clean.
    let row = planted_row("CALLERS.md", "src/x.rs", "tests", ZERO_SHA, &["Ported"]);
    let item = planted_item(ZERO_SHA, "mod", true, &["Ported"]);
    assert!(check_row_rules(&row, &item).is_empty());
}

#[test]
fn negative_uncovered_hit() {
    let files = vec![(
        "src/snippet.rs".to_owned(),
        "fn user() {\n let control = CollectionControl::new();\n}\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let (hits, failures) = collect_hits(&files, &names);
    assert!(failures.is_empty(), "collect must be clean: {failures:?}");
    assert_eq!(hits.len(), 1, "want the one hit: {hits:?}");
    assert_eq!(hits[0].path, "user");
    let resolved = BTreeMap::new();
    let cover = cover_failures(&[], &resolved, &hits);
    assert_eq!(cover.len(), 1, "want exactly uncovered: {cover:?}");
    assert!(
        cover[0].contains("uncovered use"),
        "wrong error: {}",
        cover[0]
    );
}

#[test]
fn negative_mod_hit_includes_descendants() {
    // A module's token stream contains its children: a name used in a
    // nested fn hits the module too, so module-row claims verify
    // against the union. Guards the merge-on-pop in the resolver.
    let files = vec![(
        "src/snippet.rs".to_owned(),
        "mod tests {\n fn u() {\n let c = CollectionControl::new();\n }\n}\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let (hits, failures) = collect_hits(&files, &names);
    assert!(failures.is_empty(), "collect must be clean: {failures:?}");
    assert_eq!(hits.len(), 2, "want fn + module hits: {hits:?}");
    assert!(hits.iter().any(|h| h.path == "tests::u"));
    assert!(hits.iter().any(|h| h.path == "tests"));
}

#[test]
fn negative_use_import_is_no_hit() {
    let files = vec![(
        "src/snippet.rs".to_owned(),
        "use other::CollectionControl;\nfn user() {}\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let (hits, failures) = collect_hits(&files, &names);
    assert!(failures.is_empty(), "collect must be clean: {failures:?}");
    assert!(hits.is_empty(), "bare use must not hit: {hits:?}");
}

#[test]
fn negative_impl_header_hit_shape() {
    // Documents the pseudo-path: header idents attribute to `Type::impl`
    // and are covered by a parent-type row.
    let files = vec![(
        "src/snippet.rs".to_owned(),
        "struct Local;\nimpl From<CollectionControl> for Local {}\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let (hits, failures) = collect_hits(&files, &names);
    assert!(failures.is_empty(), "collect must be clean: {failures:?}");
    assert_eq!(hits.len(), 1, "want the header hit: {hits:?}");
    assert_eq!(hits[0].path, "Local::impl");
    let row = planted_row("CALLERS.md", "src/snippet.rs", "Local", ZERO_SHA, &[]);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        ("src/snippet.rs".to_owned(), "Local".to_owned()),
        planted_item(ZERO_SHA, "struct", false, &[]),
    );
    assert!(cover_failures(&[row], &resolved, &hits).is_empty());
}

#[test]
fn negative_tripwire_fires_on_gap() {
    let full: BTreeSet<String> = ["a", "b"].into_iter().map(str::to_owned).collect();
    let attributed: BTreeSet<String> = ["a"].into_iter().map(str::to_owned).collect();
    let use_idents = BTreeSet::new();
    assert!(!check_attribution(&full, &attributed, &use_idents));
    let use_idents: BTreeSet<String> = ["b"].into_iter().map(str::to_owned).collect();
    assert!(check_attribution(&full, &attributed, &use_idents));
}

#[test]
fn negative_mention_without_row() {
    let docs = vec![(
        "X.md".to_owned(),
        "uses `CollectionControl` today\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let failures = mention_failures(&docs, &[], &names);
    assert_eq!(failures.len(), 1, "want exactly the mention: {failures:?}");
    assert!(
        failures[0].contains("no fence row"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_mention_covered_by_claim() {
    // Positive control: the name in claims covers the mention.
    let docs = vec![(
        "X.md".to_owned(),
        "uses `CollectionControl` today\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let rows = vec![planted_row(
        "X.md",
        "src/y.rs",
        "user",
        ZERO_SHA,
        &["CollectionControl"],
    )];
    assert!(mention_failures(&docs, &rows, &names).is_empty());
}

#[test]
fn negative_missing_path() {
    let root = workspace_root();
    let docs = vec![("X.md".to_owned(), "see `src/nope.rs` here\n".to_owned())];
    let failures = path_failures(&root, &crate_dir(), &docs);
    assert_eq!(failures.len(), 1, "want exactly the path: {failures:?}");
    assert!(
        failures[0].contains("names nothing"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_line_pin() {
    let root = workspace_root();
    let docs = vec![("X.md".to_owned(), "see `src/x.rs:12` here\n".to_owned())];
    let failures = path_failures(&root, &crate_dir(), &docs);
    assert_eq!(failures.len(), 1, "want exactly the pin: {failures:?}");
    assert!(
        failures[0].contains("line pin"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_ellipsis_path() {
    let root = workspace_root();
    let docs = vec![("X.md".to_owned(), "see `a/.../b.rs` here\n".to_owned())];
    let failures = path_failures(&root, &crate_dir(), &docs);
    assert_eq!(failures.len(), 1, "want exactly the ellipsis: {failures:?}");
    assert!(
        failures[0].contains("unresolvable"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_span_short() {
    // Off-by-one cut breaks the span parse (line 259 closes an item):
    // the cut error names the span.
    let (_docs, rows) = load_rows();
    let root = workspace_root();
    let failures = mirrors_complete_failures(&root, &rows, &[(13, 258), (424, 671)]);
    assert!(
        failures.iter().any(|f| f.contains("span 13-258:")),
        "want the cut error: {failures:?}"
    );
}

#[test]
fn negative_span_dropped() {
    // Spans that parse but do not cover the fence: the comparison
    // (not the cut parser) must RED.
    let (_docs, rows) = load_rows();
    let root = workspace_root();
    let failures = mirrors_complete_failures(&root, &rows, &[(13, 259)]);
    assert_eq!(
        failures.len(),
        1,
        "want exactly the comparison: {failures:?}"
    );
    assert!(
        failures[0].contains("span enumeration differs"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_mirrors_row_missing() {
    // Dropping one MIRRORS row REDs completeness (when rows exist;
    // with an empty fence the span side already mismatches).
    let (_docs, mut rows) = load_rows();
    let root = workspace_root();
    if let Some(at) = rows.iter().position(|r| r.doc == "MIRRORS.md") {
        rows.remove(at);
    }
    let failures = mirrors_complete_failures(&root, &rows, ORACLE_SPANS);
    assert!(!failures.is_empty(), "missing row must RED");
}

#[test]
fn negative_count_mismatch() {
    let failures = count_failures(&[], &[("X.md", 1)]);
    assert_eq!(failures.len(), 1, "want exactly the count: {failures:?}");
}

#[test]
fn negative_malformed_fence_row() {
    let docs = vec![(
        "X.md".to_owned(),
        "```items\nonly-two\tcols\n```\n".to_owned(),
    )];
    let errors = parse_fences(&docs).expect_err("malformed row must RED");
    assert_eq!(errors.len(), 1, "want exactly the format: {errors:?}");
    assert!(
        errors[0].contains("5 tab columns"),
        "wrong error: {}",
        errors[0]
    );
}

#[test]
fn negative_fn_only_suffix() {
    // A struct and a fn may share a name (different namespaces): the
    // bare path is ambiguous and `()` selects the fn.
    let parsed = resolve_file("struct Twin;\nfn Twin() {}\n").expect("snippet parses");
    let err = resolve_path(&parsed, "Twin").expect_err("twin namespaces are ambiguous");
    assert!(err.contains("2 matches"), "wrong error: {err}");
    let only = resolve_path(&parsed, "Twin()").expect("suffix selects the fn");
    assert_eq!(only.kind, "fn");
}

#[test]
fn negative_bad_sha_cell() {
    let docs = vec![(
        "X.md".to_owned(),
        "```items\nsrc/x.rs\tuser\tZZZ\t-\trole\n```\n".to_owned(),
    )];
    let errors = parse_fences(&docs).expect_err("bad sha must RED");
    assert_eq!(errors.len(), 1, "want exactly the sha: {errors:?}");
    assert!(errors[0].contains("bad sha"), "wrong error: {}", errors[0]);
}

#[test]
fn negative_bad_claim_cell() {
    let docs = vec![(
        "X.md".to_owned(),
        format!("```items\nsrc/x.rs\tuser\t{ZERO_SHA}\t9bad\trole\n```\n"),
    )];
    let errors = parse_fences(&docs).expect_err("bad claim must RED");
    assert_eq!(
        errors.len(),
        2,
        "want the cell and empty-list errors: {errors:?}"
    );
    assert!(errors.iter().all(|e| e.contains("bad claim")));
}

#[test]
fn negative_bad_role_cell() {
    let docs = vec![(
        "X.md".to_owned(),
        format!("```items\nsrc/x.rs\tuser\t{ZERO_SHA}\t-\t`code`\n```\n"),
    )];
    let errors = parse_fences(&docs).expect_err("bad role must RED");
    assert_eq!(errors.len(), 1, "want exactly the role: {errors:?}");
    assert!(errors[0].contains("bad role"), "wrong error: {}", errors[0]);
}

#[test]
fn negative_bad_file_cell() {
    let docs = vec![(
        "X.md".to_owned(),
        format!("```items\nsrc/x y.rs\tuser\t{ZERO_SHA}\t-\trole\n```\n"),
    )];
    let errors = parse_fences(&docs).expect_err("bad file must RED");
    assert_eq!(errors.len(), 1, "want exactly the file: {errors:?}");
    assert!(errors[0].contains("bad file"), "wrong error: {}", errors[0]);
}

#[test]
fn negative_bad_item_cell() {
    let docs = vec![(
        "X.md".to_owned(),
        format!("```items\nsrc/x.rs\tmy item\t{ZERO_SHA}\t-\trole\n```\n"),
    )];
    let errors = parse_fences(&docs).expect_err("bad item must RED");
    assert_eq!(errors.len(), 1, "want exactly the item: {errors:?}");
    assert!(errors[0].contains("bad item"), "wrong error: {}", errors[0]);
}

#[test]
fn negative_defining_file_skipped() {
    // Self-uses inside a defining file are ported surface, not
    // consumers: the reverse walk never reports them.
    let files = vec![(
        "src/scope/inventory_cgroup.rs".to_owned(),
        "fn user() {\n let control = CollectionControl::new();\n}\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let (hits, failures) = collect_hits(&files, &names);
    assert!(failures.is_empty(), "collect must be clean: {failures:?}");
    assert!(hits.is_empty(), "defining file must not hit: {hits:?}");
}

#[test]
fn negative_nested_fence() {
    let docs = vec![("X.md".to_owned(), "```items\n```items\n```\n".to_owned())];
    let errors = parse_fences(&docs).expect_err("nested fence must RED");
    assert!(
        errors.iter().any(|e| e.contains("nested")),
        "want nested: {errors:?}"
    );
}

#[test]
fn negative_unterminated_fence() {
    let docs = vec![(
        "X.md".to_owned(),
        "```items\nsrc/x.rs\ta\tb\tc\td\n".to_owned(),
    )];
    let errors = parse_fences(&docs).expect_err("unterminated fence must RED");
    assert!(
        errors.iter().any(|e| e.contains("unterminated")),
        "want open: {errors:?}"
    );
}

#[test]
fn negative_tripwire_wiring_reports_gap() {
    // A planted attribution gap (real tokens, empty attribution) must
    // fire through the wiring, not just the pure predicate.
    let text = "fn user() {\n let control = CollectionControl::new();\n}\n";
    let resolved = ResolvedFile {
        items: BTreeMap::new(),
        use_idents: BTreeSet::new(),
    };
    let failures = tripwire_failures("src/snippet.rs", text, &resolved);
    assert_eq!(failures.len(), 1, "want exactly the tripwire: {failures:?}");
    assert!(
        failures[0].contains("tripwire fired"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_oracle_cut_drifted() {
    let build = "const SPANS: &[(usize, usize)] = &[(13, 259)];\n";
    let missing = oracle_cuts_present(build, ORACLE_SPANS);
    assert_eq!(
        missing.len(),
        1,
        "want exactly the drifted span: {missing:?}"
    );
    assert!(
        missing[0].contains("424-671"),
        "wrong error: {}",
        missing[0]
    );
}

#[test]
fn negative_unclosed_backtick() {
    let docs = vec![(
        "X.md".to_owned(),
        "uses `CollectionControl today\n".to_owned(),
    )];
    let names: BTreeSet<String> = ["CollectionControl".to_owned()].into_iter().collect();
    let failures = mention_failures(&docs, &[], &names);
    assert_eq!(
        failures.len(),
        1,
        "want exactly the unclosed run: {failures:?}"
    );
    assert!(
        failures[0].contains("unclosed"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_unterminated_code_fence() {
    let docs = vec![("X.md".to_owned(), "```sh\necho hi\n".to_owned())];
    let root = workspace_root();
    let failures = path_failures(&root, &crate_dir(), &docs);
    assert_eq!(failures.len(), 1, "want exactly the fence: {failures:?}");
    assert!(
        failures[0].contains("unterminated"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_double_colon_is_not_pin() {
    // Positive control: `Type::assoc` spans are names, never line pins.
    let root = workspace_root();
    let docs = vec![("X.md".to_owned(), "see `Type::assoc` here\n".to_owned())];
    assert!(path_failures(&root, &crate_dir(), &docs).is_empty());
}

#[test]
fn unit_top_level_public_forms() {
    let found = resolve::top_level_public(
        "pub struct A;\npub(crate) struct B;\npub(super) struct C;\nstruct D;\n",
    )
    .expect("snippet parses");
    let names: BTreeSet<String> = ["A", "B", "C"].into_iter().map(str::to_owned).collect();
    assert_eq!(found, names);
}

#[test]
fn unit_strict_ancestor() {
    assert!(is_strict_ancestor("a", "a::b"));
    assert!(is_strict_ancestor("a::b", "a::b::c"));
    assert!(!is_strict_ancestor("a", "a"));
    assert!(!is_strict_ancestor("a::b", "a::bc"));
    assert!(!is_strict_ancestor("a", "ab::c"));
    assert!(!is_strict_ancestor("a::b", "a"));
}

#[test]
fn unit_span_names() {
    assert_eq!(
        span_names("CollectionControl"),
        vec!["CollectionControl".to_owned()]
    );
    assert_eq!(
        span_names("Type::method"),
        vec!["Type".to_owned(), "method".to_owned()]
    );
    assert_eq!(span_names("answer()"), vec!["answer".to_owned()]);
    assert!(span_names("16 KiB").is_empty());
    assert!(span_names("a/b").is_empty());
    assert!(span_names("TODO(81-X6)").is_empty());
}

#[test]
fn unit_code_spans() {
    let text = "a `one` b\n```sh\necho `hidden`\n```\nc `two words` d\n";
    let spans = code_spans("X.md", text).expect("spans");
    assert_eq!(spans, vec!["one".to_owned(), "two words".to_owned()]);
    assert!(code_spans("X.md", "a `oops\n").is_err());
    assert!(code_spans("X.md", "```sh\necho hi\n").is_err());
}

#[test]
fn negative_mirror_role_vocab() {
    let docs = vec![(
        "MIRRORS.md".to_owned(),
        format!("```items\nsrc/x.rs\tuser\t{ZERO_SHA}\t-\tmoved fn\n```\n"),
    )];
    let errors = parse_fences(&docs).expect_err("bad MIRRORS role must RED");
    assert_eq!(errors.len(), 1, "want exactly the role: {errors:?}");
    assert!(
        errors[0].contains("bad role cell"),
        "wrong error: {}",
        errors[0]
    );
}

#[test]
fn negative_mirror_role_shape() {
    // A qualified non-impl path names a variant; `fn` contradicts it.
    let docs = vec![(
        "MIRRORS.md".to_owned(),
        format!("```items\nsrc/x.rs\tEnum::Variant\t{ZERO_SHA}\t-\tported fn\n```\n"),
    )];
    let errors = parse_fences(&docs).expect_err("shape clash must RED");
    assert_eq!(errors.len(), 1, "want exactly the shape: {errors:?}");
    assert!(
        errors[0].contains("contradicts path shape"),
        "wrong error: {}",
        errors[0]
    );
}

#[test]
fn negative_mirror_role_kind() {
    // The sha matches, so only the role/kind clash can RED.
    let row = planted_mirror_row("src/x.rs", "user", "ported fn");
    let item = planted_item(ZERO_SHA, "struct", false, &[]);
    let failures = check_row_rules(&row, &item);
    assert_eq!(failures.len(), 1, "want exactly the kind: {failures:?}");
    assert!(
        failures[0].contains("contradicts resolved item kind"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_role_copy_mismatch() {
    let rows = vec![
        planted_mirror_row("src/x.rs", "user", "ported fn"),
        planted_mirror_row("src/x.rs", "user", "oracle-only fn"),
    ];
    let failures = role_copy_failures(&rows);
    assert_eq!(failures.len(), 1, "want exactly the copy: {failures:?}");
    assert!(
        failures[0].contains("role copies disagree"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_ported_name_absent() {
    let rows = vec![planted_mirror_row("src/x.rs", "Missing", "ported type")];
    let defined = BTreeSet::new();
    let idents = BTreeSet::new();
    let failures = mirrors_role_failures(&rows, &defined, &idents);
    assert_eq!(failures.len(), 1, "want exactly the absence: {failures:?}");
    assert!(
        failures[0].contains("defines no `Missing`"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_oracle_only_name_present() {
    let rows = vec![planted_mirror_row(
        "src/x.rs",
        "KeptBackend",
        "oracle-only type",
    )];
    let defined = BTreeSet::new();
    let idents: BTreeSet<String> = ["KeptBackend".to_owned()].into_iter().collect();
    let failures = mirrors_role_failures(&rows, &defined, &idents);
    assert_eq!(failures.len(), 1, "want exactly the leak: {failures:?}");
    assert!(
        failures[0].contains("crate code names `KeptBackend`"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_crate_src_unparseable() {
    let files = vec![("broken.rs".to_owned(), "fn broken( {\n".to_owned())];
    assert!(crate_defined_paths(&files).is_err());
    assert!(crate_ident_union(&files).is_err());
}

#[test]
fn unit_mirrors_top_names_ported_only() {
    let rows = vec![
        planted_mirror_row("src/a.rs", "Ported", "ported type"),
        planted_mirror_row("src/b.rs", "Kept", "oracle-only type"),
        planted_mirror_row("src/a.rs", "Ported::Variant", "ported variant"),
    ];
    let names = mirrors_top_names(&rows);
    assert_eq!(names, BTreeSet::from(["Ported".to_owned()]));
}

#[test]
fn unit_cfg_test_predicate() {
    let file = resolve_file(
        "#[cfg(test)] fn a() {}\n\
         #[cfg(not(test))] fn b() {}\n\
         #[cfg(feature = \"latest\")] fn c() {}\n\
         #[cfg(all(test, unix))] fn d() {}\n\
         #[cfg(any(test, unix))] fn e() {}\n\
         mod tests { fn f() {} }\n",
    )
    .expect("snippet parses");
    for (name, want) in [
        ("a", true),
        ("b", false),
        ("c", false),
        ("d", true),
        ("e", false),
        ("tests", true),
        ("tests::f", true),
    ] {
        let item = resolve_path(&file, name).expect("resolves");
        assert_eq!(item.test_context, want, "{name}");
    }
}

#[test]
fn unit_defined_key() {
    assert_eq!(defined_key("user"), "user");
    assert_eq!(defined_key("user()"), "user");
    assert_eq!(defined_key("Type::impl[1]"), "Type::impl");
    assert_eq!(defined_key("Enum::Variant"), "Enum::Variant");
}

#[test]
fn negative_mistyped_items_fence() {
    // A mistyped fence header must RED, never silently skip the rows
    // beneath it.
    let docs = vec![(
        "MIRRORS.md".to_owned(),
        format!("```items extra\nsrc/x.rs\tuser\t{ZERO_SHA}\t-\tported fn\n```\n"),
    )];
    let errors = parse_fences(&docs).expect_err("mistyped fence must RED");
    assert_eq!(errors.len(), 1, "want exactly the header: {errors:?}");
    assert!(errors[0].contains("mistyped"), "wrong error: {}", errors[0]);
}

#[test]
fn negative_count_unpinned_doc() {
    // Fence rows in a doc with no EXPECTED_COUNTS pin RED: new docs
    // cannot smuggle rows past the tripwire.
    let rows = vec![planted_row("NEWDOC.md", "src/x.rs", "user", ZERO_SHA, &[])];
    let failures = count_failures(&rows, &[("X.md", 0)]);
    assert_eq!(failures.len(), 1, "want exactly the pin: {failures:?}");
    assert!(
        failures[0].contains("no EXPECTED_COUNTS pin"),
        "wrong error: {}",
        failures[0]
    );
}

#[test]
fn negative_base_unavailable() {
    // Outside a tree holding the pinned base, the gate fails with its
    // loud error instead of resolving against whatever HEAD is.
    let temp = tempfile::tempdir().expect("tempdir");
    let err = assert_base_available(temp.path()).expect_err("bare dir must RED");
    assert!(err.contains("not resolvable"), "wrong error: {err}");
}

#[test]
fn unit_repo_path_shape() {
    // `looks_like_repo_path` admits only repo-relative slash paths;
    // absolute, ephemeral, spaced, and URL spans stay out of scope.
    for (span, want) in [
        ("src/x.rs", true),
        ("crates/shared/scopekit-cgroup", true),
        ("/abs/x.rs", false),
        ("tmp/x", false),
        ("target/y", false),
        ("a b/c", false),
        ("https://x/y", false),
        ("name", false),
    ] {
        assert_eq!(looks_like_repo_path(span), want, "{span}");
    }
}

#[test]
fn unit_code_spans_multiline() {
    // Backtick runs may span lines; an unclosed run still REDs.
    let spans = code_spans("X.md", "a `one\ntwo` b").expect("spans");
    assert_eq!(spans, vec!["one\ntwo".to_owned()]);
}
