// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Excerpt staging tests: exact resolved homes per listed file, proving
//! the staged crate links flat declarations, inline modules and
//! `include!` fragments the way the recipe model needs them.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_archcheck::excerpt::stage_excerpt;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn stage_side(files: &[(&str, &str)]) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("archcheck-stage-{}-{}", std::process::id(), id));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, content) in files {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }
    dir
}

fn homes_of(files: &[(&str, &str)]) -> Vec<(String, Vec<Vec<String>>)> {
    let dir = stage_side(files);
    let rels: Vec<PathBuf> = files.iter().map(|(name, _)| PathBuf::from(name)).collect();
    let tree = stage_excerpt(&dir, &rels, "stage-test").unwrap();
    let mut out: Vec<(String, Vec<Vec<String>>)> = tree
        .homes
        .into_iter()
        .map(|(file, paths)| (file.display().to_string(), paths))
        .collect();
    out.sort();
    out
}

#[test]
fn stage_flat_declaration_links() {
    let homes = homes_of(&[
        (
            "parent.rs",
            "mod child;\n\npub fn top() -> u32 {\n    2\n}\n",
        ),
        ("child.rs", "pub fn helper() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            (
                "child.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "child".to_owned()]]
            ),
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
        ],
        "flat declaration homes"
    );
}

#[test]
fn stage_include_fragments_home_to_including_module() {
    let homes = homes_of(&[
        (
            "parent.rs",
            "mod one {\n    include!(\"one.rs\");\n}\n\nmod two {\n    include!(\"two.rs\");\n}\n",
        ),
        ("one.rs", "pub fn moved() -> u32 {\n    1\n}\n"),
        ("two.rs", "pub fn other() -> u32 {\n    3\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            (
                "one.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "one".to_owned()]],
            ),
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
            (
                "two.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "two".to_owned()]],
            ),
        ],
        "include fragment homes"
    );
}

#[test]
fn stage_single_file_is_its_own_root() {
    let homes = homes_of(&[("parent.rs", "pub fn f() -> u32 {\n    1\n}\n")]);
    assert_eq!(
        homes,
        vec![("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]])],
        "single-file homes"
    );
}

#[test]
fn stage_strict_beats_basename() {
    // `mod x;` in `sub/parent.rs` links the strict neighbor `sub/x.rs`
    // even though `a/x.rs` sorts first and would win a basename-only
    // search; the unlinked file stays its own root.
    let homes = homes_of(&[
        ("sub/parent.rs", "mod x;\n"),
        ("sub/x.rs", "pub fn strict() -> u32 {\n    1\n}\n"),
        ("a/x.rs", "pub fn other() -> u32 {\n    2\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("a/x.rs".to_owned(), vec![vec!["x_0".to_owned()]]),
            (
                "sub/parent.rs".to_owned(),
                vec![vec!["parent_1".to_owned()]],
            ),
            (
                "sub/x.rs".to_owned(),
                vec![vec!["parent_1".to_owned(), "x".to_owned()]],
            ),
        ],
        "strict-before-basename homes"
    );
}

#[test]
fn stage_nested_declaration_links() {
    // A declaration nested in an inline module probes from below the
    // inline stack; the fixup backs out to the listed file.
    let homes = homes_of(&[
        ("parent.rs", "mod outer {\n    mod inner;\n}\n"),
        ("inner.rs", "pub fn deep() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            (
                "inner.rs".to_owned(),
                vec![vec![
                    "parent_0".to_owned(),
                    "outer".to_owned(),
                    "inner".to_owned(),
                ]],
            ),
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
        ],
        "nested-declaration homes"
    );
}

#[test]
fn stage_direct_path_basename_links() {
    // A direct `#[path]` whose strict join misses still links by
    // basename; the staged value is rewritten to the found file.
    let homes = homes_of(&[
        ("parent.rs", "#[path = \"x.rs\"]\nmod m;\n"),
        ("sub/x.rs", "pub fn mapped() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
            (
                "sub/x.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "m".to_owned()]],
            ),
        ],
        "direct-path-basename homes"
    );
}

#[test]
fn stage_windows_gated_include_is_absent() {
    // A file included only under a disabled configuration is not
    // compiled: it has no home (absent, not an empty list).
    let homes = homes_of(&[
        (
            "p.rs",
            "#[cfg(windows)]\ninclude!(\"frag.rs\");\n\npub fn g() -> u32 {\n    1\n}\n",
        ),
        ("frag.rs", "pub fn f() -> u32 {\n    2\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![("p.rs".to_owned(), vec![vec!["p_0".to_owned()]])],
        "gated-include homes"
    );
}

#[test]
fn stage_feature_gated_declaration_links() {
    // Sides enable the union of the features they mention, so a
    // feature-gated declaration still links its file.
    let homes = homes_of(&[
        ("parent.rs", "#[cfg(feature = \"x\")]\nmod child;\n"),
        ("child.rs", "pub fn f() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            (
                "child.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "child".to_owned()]]
            ),
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
        ],
        "feature-gated homes"
    );
}

#[test]
fn stage_test_gated_declaration_links() {
    // Excerpts always enable `cfg(test)`: test-only declarations link
    // like any other.
    let homes = homes_of(&[
        ("parent.rs", "#[cfg(test)]\nmod child;\n"),
        ("child.rs", "pub fn f() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            (
                "child.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "child".to_owned()]]
            ),
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
        ],
        "test-gated homes"
    );
}

#[test]
fn stage_plain_basename_links() {
    // A bare declaration whose strict neighbor is missing still links
    // by basename (the flat-excerpt rule).
    let homes = homes_of(&[
        ("sub/parent.rs", "mod x;\n"),
        ("x.rs", "pub fn top() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            (
                "sub/parent.rs".to_owned(),
                vec![vec!["parent_0".to_owned()]]
            ),
            (
                "x.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "x".to_owned()]]
            ),
        ],
        "plain-basename homes"
    );
}

#[test]
fn stage_missing_path_stays_unlinked() {
    // A `#[path]` naming no listed file links nowhere: the declaration
    // stays lone (no fallthrough to the plain file name) and both
    // files are their own roots.
    let homes = homes_of(&[
        ("parent.rs", "#[path = \"missing.rs\"]\nmod child;\n"),
        ("child.rs", "pub fn helper() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("child.rs".to_owned(), vec![vec!["child_0".to_owned()]]),
            ("parent.rs".to_owned(), vec![vec!["parent_1".to_owned()]]),
        ],
        "missing-path homes"
    );
}

#[test]
fn stage_dots_path_prefers_strict() {
    // `..` in a `#[path]` cleans before the strict join: the top-level
    // file wins over the same-basename file that a basename-only
    // search would find first.
    let homes = homes_of(&[
        ("sub/parent.rs", "#[path = \"../x.rs\"]\nmod m;\n"),
        ("a/x.rs", "pub fn other() -> u32 {\n    1\n}\n"),
        ("x.rs", "pub fn top() -> u32 {\n    2\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("a/x.rs".to_owned(), vec![vec!["x_0".to_owned()]]),
            (
                "sub/parent.rs".to_owned(),
                vec![vec!["parent_1".to_owned()]]
            ),
            (
                "x.rs".to_owned(),
                vec![vec!["parent_1".to_owned(), "m".to_owned()]]
            ),
        ],
        "dots-path homes"
    );
}

#[test]
fn stage_raw_ident_declaration_links() {
    // `mod r#type;` lives in `type.rs`; the home keeps the marker.
    let homes = homes_of(&[
        ("parent.rs", "mod r#type;\n"),
        ("type.rs", "pub fn raw_item() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
            (
                "type.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "r#type".to_owned()]]
            ),
        ],
        "raw-ident homes"
    );
}

#[test]
fn stage_occupied_alias_stays_unlinked() {
    // A backing-out fixup whose probe-path alias is occupied by another
    // listed file keeps the unresolvable value: the target stays
    // unlinked (absent, not mis-homed).
    let homes = homes_of(&[
        ("a.rs", "mod x {\n    mod y;\n}\n"),
        ("y.rs", "pub fn why() -> u32 {\n    1\n}\n"),
        ("x/y.rs", "pub fn ex() -> u32 {\n    2\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("a.rs".to_owned(), vec![vec!["a_0".to_owned()]]),
            ("x/y.rs".to_owned(), vec![vec!["y_1".to_owned()]]),
        ],
        "occupied-alias homes"
    );
}

#[test]
fn stage_two_declarations_link() {
    // Two declarations in one file each link inside an inline stack
    // (where a bare declaration could not resolve natively); probe
    // aliases carry these links, so fixup order is unobservable
    // here (see stage_two_top_level_fixups_apply_back_to_front).
    let homes = homes_of(&[
        ("parent.rs", "mod x {\n    mod a;\n    mod b;\n}\n"),
        ("a.rs", "pub fn af() -> u32 {\n    1\n}\n"),
        ("b.rs", "pub fn bf() -> u32 {\n    2\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            (
                "a.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "x".to_owned(), "a".to_owned()]]
            ),
            (
                "b.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "x".to_owned(), "b".to_owned()]]
            ),
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
        ],
        "two-declaration homes"
    );
}

#[test]
fn stage_same_stem_roots_stay_distinct() {
    // Two roots sharing a file stem (here the keyword `type`) declare
    // distinct root modules: the numeric suffix keeps keywords and
    // collisions unambiguous.
    let homes = homes_of(&[
        ("a/type.rs", "pub fn af() -> u32 {\n    1\n}\n"),
        ("b/type.rs", "pub fn bf() -> u32 {\n    2\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("a/type.rs".to_owned(), vec![vec!["type_0".to_owned()]]),
            ("b/type.rs".to_owned(), vec![vec!["type_1".to_owned()]]),
        ],
        "same-stem homes"
    );
}

#[test]
fn stage_sanitized_stem_roots() {
    // A root whose stem is not an identifier declares a sanitized
    // module (leading digit guarded, other cells blanked).
    let homes = homes_of(&[("9-lives.rs", "pub fn f() -> u32 {\n    1\n}\n")]);
    assert_eq!(
        homes,
        vec![("9-lives.rs".to_owned(), vec![vec!["_9_lives_0".to_owned()]])],
        "sanitized-stem homes"
    );
}

#[test]
fn stage_inline_module_does_not_capture_file() {
    // An inline module never links a same-named listed file: the file
    // stays its own root.
    let homes = homes_of(&[
        (
            "parent.rs",
            "mod child {\n    pub fn inf() -> u32 {\n        1\n    }\n}\n",
        ),
        ("child.rs", "pub fn outf() -> u32 {\n    2\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("child.rs".to_owned(), vec![vec!["child_0".to_owned()]]),
            ("parent.rs".to_owned(), vec![vec!["parent_1".to_owned()]]),
        ],
        "inline-collision homes"
    );
}

#[test]
fn stage_block_declaration_stays_unlinked() {
    // A block-scope declaration is never staged, and rust-analyzer
    // creates no module for it either (even the valid `#[path]` form;
    // bare block modules do not compile at all): the file stays its
    // own root and still compares.
    let homes = homes_of(&[
        (
            "parent.rs",
            "pub fn f() {\n    #[path = \"m.rs\"]\n    mod m;\n}\n",
        ),
        ("m.rs", "pub fn mf() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("m.rs".to_owned(), vec![vec!["m_0".to_owned()]]),
            ("parent.rs".to_owned(), vec![vec!["parent_1".to_owned()]]),
        ],
        "block-declaration homes"
    );
}

#[test]
fn stage_include_str_is_not_a_fragment() {
    // `include_str!` names a string, not a module fragment: the named
    // file stays its own root.
    let homes = homes_of(&[
        (
            "parent.rs",
            "pub fn f() -> &'static str {\n    include_str!(\"sib.rs\")\n}\n",
        ),
        ("sib.rs", "pub fn sf() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
            ("sib.rs".to_owned(), vec![vec!["sib_1".to_owned()]]),
        ],
        "include-str homes"
    );
}

#[test]
fn stage_unresolvable_include_refuses() {
    // An include literal naming a listed file that the staged crate
    // cannot resolve (here a flattened nested path) is a typed
    // refusal, never a root fallback: the staged layout contradicts
    // the listing, so there is no honest home.
    let dir = stage_side(&[
        ("sub/parent.rs", "mod m {\n    include!(\"frag.rs\");\n}\n"),
        ("frag.rs", "pub fn ff() -> u32 {\n    1\n}\n"),
    ]);
    let error = stage_excerpt(
        &dir,
        &[PathBuf::from("sub/parent.rs"), PathBuf::from("frag.rs")],
        "stage-test",
    )
    .unwrap_err();
    assert_unsupported(
        &error,
        p11scope_archcheck::RefusalKind::UnexpandedInclude,
        "sub/parent.rs",
        2,
    );
}

#[test]
fn stage_unlisted_include_stays_lenient() {
    // An include naming an existing but unlisted file is out of the
    // compared scope (a narrow `--files` list), not an omission: the
    // side stages and the listed files home normally.
    let dir = stage_side(&[
        ("parent.rs", "mod m {\n    include!(\"helper.rs\");\n}\n"),
        ("helper.rs", "pub fn helped() -> u32 {\n    1\n}\n"),
    ]);
    let tree = stage_excerpt(&dir, &[PathBuf::from("parent.rs")], "stage-test").unwrap();
    assert_eq!(
        tree.homes.get(&PathBuf::from("parent.rs")),
        Some(&vec![vec!["parent_0".to_owned()]]),
        "narrow-list homes"
    );
}

#[test]
fn stage_missing_include_refuses() {
    // An include literal naming no file anywhere is broken input:
    // typed refusal.
    let dir = stage_side(&[("parent.rs", "mod m {\n    include!(\"nope.rs\");\n}\n")]);
    let error = stage_excerpt(&dir, &[PathBuf::from("parent.rs")], "stage-test").unwrap_err();
    assert_unsupported(
        &error,
        p11scope_archcheck::RefusalKind::UnexpandedInclude,
        "parent.rs",
        2,
    );
}

#[test]
fn stage_qualified_include_refuses() {
    // A qualified include of a listed file still cannot expand (no
    // `std` crate): typed refusal even though the target is listed.
    let dir = stage_side(&[
        ("parent.rs", "mod m {\n    std::include!(\"frag.rs\");\n}\n"),
        ("frag.rs", "pub fn ff() -> u32 {\n    1\n}\n"),
    ]);
    let error = stage_excerpt(
        &dir,
        &[PathBuf::from("parent.rs"), PathBuf::from("frag.rs")],
        "stage-test",
    )
    .unwrap_err();
    assert_unsupported(
        &error,
        p11scope_archcheck::RefusalKind::UnresolvedIncludePath,
        "parent.rs",
        2,
    );
}

/// A refusal is a typed record, not a message: exact variant, kind,
/// file and line.
fn assert_unsupported(
    error: &p11scope_archcheck::ArchError,
    kind: p11scope_archcheck::RefusalKind,
    file: &str,
    line: usize,
) {
    match error {
        p11scope_archcheck::ArchError::Unsupported {
            file: actual_file,
            line: actual_line,
            kind: actual_kind,
        } => {
            assert_eq!(actual_kind, &kind, "wrong refusal kind: {error:?}");
            assert_eq!(actual_file, file, "wrong refusal file: {error:?}");
            assert_eq!(*actual_line, line, "wrong refusal line: {error:?}");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

#[test]
fn stage_empty_file_homes() {
    // A file module homes its file even when the file declares
    // nothing.
    let homes = homes_of(&[("parent.rs", "mod child;\n"), ("child.rs", "")]);
    assert_eq!(
        homes,
        vec![
            (
                "child.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "child".to_owned()]]
            ),
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
        ],
        "empty-file homes"
    );
}

#[test]
fn stage_multibyte_prefix_links() {
    // Declaration offsets count bytes: multibyte text above the
    // declaration still positions the fixup exactly (inside an inline
    // stack, where a bare declaration could not resolve natively).
    let homes = homes_of(&[
        (
            "parent.rs",
            "// caf\u{e9} \u{2603}\nmod x {\n    mod child;\n}\n",
        ),
        ("child.rs", "pub fn f() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            (
                "child.rs".to_owned(),
                vec![vec![
                    "parent_0".to_owned(),
                    "x".to_owned(),
                    "child".to_owned()
                ]]
            ),
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
        ],
        "multibyte-prefix homes"
    );
}

#[test]
fn stage_reserved_name_refuses() {
    // The synthesized root file name can never be a listed file.
    let dir = stage_side(&[("__archcheck_root.rs", "pub fn f() -> u32 {\n    1\n}\n")]);
    let error =
        stage_excerpt(&dir, &[PathBuf::from("__archcheck_root.rs")], "stage-test").unwrap_err();
    match &error {
        p11scope_archcheck::ArchError::Usage(message) => assert_eq!(
            message, "excerpt: reserved file name: __archcheck_root.rs",
            "unexpected usage error: {error:?}"
        ),
        other => panic!("expected Usage, got {other:?}"),
    }
}

#[test]
fn stage_syntax_error_is_typed() {
    // An unparseable excerpt file is a typed parse error naming the
    // file, never error-tolerant guesswork.
    let dir = stage_side(&[("bad.rs", "pub fn broken( {}\n")]);
    let error = stage_excerpt(&dir, &[PathBuf::from("bad.rs")], "stage-test").unwrap_err();
    match &error {
        p11scope_archcheck::ArchError::Parse {
            file,
            line,
            message,
        } => {
            assert_eq!(file, &dir.join("bad.rs").display().to_string(), "{error:?}");
            assert_eq!(*line, 1, "{error:?}");
            assert!(!message.is_empty(), "empty message: {error:?}");
        }
        other => panic!("expected Parse, got {other:?}"),
    }
}

#[test]
fn stage_multiline_top_level_fixup_positions() {
    // A top-level basename rescue below the first item needs exact
    // line starts: the fixup lands on the declaration itself (a
    // misplaced attribute would attach to the item above and the
    // rescue would fail), and the rescued file links.
    let homes = homes_of(&[
        ("parent.rs", "pub fn top() -> u32 {\n    1\n}\nmod child;\n"),
        ("sub/child.rs", "pub fn f() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
            (
                "sub/child.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "child".to_owned()]]
            ),
        ],
        "multiline top-level homes"
    );
}

#[test]
fn stage_two_top_level_fixups_apply_back_to_front() {
    // Two basename-rescued declarations need direct, essential
    // fixups (siblings would link natively, nested decls through
    // aliases): back-to-front application keeps the second offset
    // valid.
    let homes = homes_of(&[
        ("parent.rs", "mod a;\nmod b;\n"),
        ("sub/a.rs", "pub fn af() -> u32 {\n    1\n}\n"),
        ("sub/b.rs", "pub fn bf() -> u32 {\n    2\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
            (
                "sub/a.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "a".to_owned()]]
            ),
            (
                "sub/b.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "b".to_owned()]]
            ),
        ],
        "two top-level homes"
    );
}

#[test]
fn stage_computed_include_stays_own_root() {
    // A computed include path (`concat!`) has no literal, so no
    // fragment mapping exists: the file homes only as its own root.
    // (The api listing still expands it; see
    // `ra_computed_include_expands`.)
    let homes = homes_of(&[
        (
            "parent.rs",
            "mod m {\n    include!(concat!(\"fr\", \"ag.rs\"));\n}\n",
        ),
        ("frag.rs", "pub fn ff() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            ("frag.rs".to_owned(), vec![vec!["frag_0".to_owned()]]),
            ("parent.rs".to_owned(), vec![vec!["parent_1".to_owned()]]),
        ],
        "computed-include homes"
    );
}

#[test]
fn stage_qualified_unlisted_include_stays_lenient() {
    // Narrow-list leniency applies to unresolved calls too: a
    // qualified include of an existing but unlisted file is out of
    // the compared scope, not an omission.
    let dir = stage_side(&[
        (
            "parent.rs",
            "mod m {\n    std::include!(\"helper.rs\");\n}\n",
        ),
        ("helper.rs", "pub fn helped() -> u32 {\n    1\n}\n"),
    ]);
    let tree = stage_excerpt(&dir, &[PathBuf::from("parent.rs")], "stage-test").unwrap();
    assert_eq!(
        tree.homes.get(&PathBuf::from("parent.rs")),
        Some(&vec![vec!["parent_0".to_owned()]]),
        "narrow-list homes"
    );
}

#[test]
fn stage_nested_declaration_in_edge_target_links() {
    // Nested declarations inside an edge *target* link: the target
    // owns its children from its own directory (path-loaded base),
    // not from the stem rule.
    let homes = homes_of(&[
        ("parent.rs", "mod mid;\n"),
        ("mid.rs", "mod inner {\n    mod leaf;\n}\n"),
        ("leaf.rs", "pub fn f() -> u32 {\n    1\n}\n"),
    ]);
    assert_eq!(
        homes,
        vec![
            (
                "leaf.rs".to_owned(),
                vec![vec![
                    "parent_0".to_owned(),
                    "mid".to_owned(),
                    "inner".to_owned(),
                    "leaf".to_owned(),
                ]]
            ),
            (
                "mid.rs".to_owned(),
                vec![vec!["parent_0".to_owned(), "mid".to_owned()]]
            ),
            ("parent.rs".to_owned(), vec![vec!["parent_0".to_owned()]]),
        ],
        "nested-in-target homes"
    );
}
