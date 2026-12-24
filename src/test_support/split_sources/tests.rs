//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/test_support/split_sources.rs

use super::testkit::*;
use super::*;

#[test]
fn production_excludes_tests_out_child() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn production_one() {}\n\nmod production_part;\n\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\n",
    );
    write(
        &dir,
        "src/foo/production_part.rs",
        &child("src/foo.rs", "fn production_two() {}\n"),
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child(
            "src/foo.rs",
            "use super::*;\n\n#[test]\nfn test_only() {}\n",
        ),
    );
    let prod = production_at(dir.path(), "src/foo.rs");
    assert!(prod.contains("fn production_one() {}"), "{prod:?}");
    assert!(prod.contains("fn production_two() {}"), "{prod:?}");
    assert!(!prod.contains("test_only"), "{prod:?}");
    assert!(!prod.contains("use super::*;"), "{prod:?}");
    let full = read_at(dir.path(), "src/foo.rs");
    assert!(full.contains("test_only"), "{full:?}");
}

/// The M1.1b subdir form: a plain `#[cfg(test)] mod tests;`
/// declaration with the body in the stem subdirectory. Production
/// keeps the root's own markers and drops the moved child bytes;
/// the full read keeps both. Converted guards rely on this shape.
#[test]
fn production_excludes_plain_subdir_tests_child() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn production_target() {}\n\n#[cfg(test)]\nmod tests;\n",
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child(
            "src/foo.rs",
            "use super::*;\n\n#[test]\nfn moved_decoy() {}\n",
        ),
    );
    let prod = production_at(dir.path(), "src/foo.rs");
    assert!(prod.contains("fn production_target() {}"), "{prod:?}");
    assert!(!prod.contains("moved_decoy"), "{prod:?}");
    assert!(!prod.contains("mod tests;"), "{prod:?}");
    let full = read_at(dir.path(), "src/foo.rs");
    assert!(full.contains("fn production_target() {}"), "{full:?}");
    assert!(full.contains("moved_decoy"), "{full:?}");
}

#[test]
#[should_panic(expected = "has no module declaration")]
fn production_undeclared_child_panics() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn production_one() {}\n");
    write(
        &dir,
        "src/foo/orphan.rs",
        &child("src/foo.rs", "fn orphan() {}\n"),
    );
    let _ = production_at(dir.path(), "src/foo.rs");
}

#[test]
#[should_panic(expected = "ambiguous cfg")]
fn production_ambiguous_cfg_panics() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "#[cfg(all(test, feature = \"x\"))]\n#[path = \"foo/maybe.rs\"]\nmod maybe;\n",
    );
    write(
        &dir,
        "src/foo/maybe.rs",
        &child("src/foo.rs", "fn maybe() {}\n"),
    );
    let _ = production_at(dir.path(), "src/foo.rs");
}

#[test]
fn production_skips_compound_gated_unclaimed_sibling() {
    // Only the queried declaration is judged: an exotic gate on a
    // module no split child claims (an opt-in proof module
    // shape) must not break the split closure.
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn production_one() {}\n\n#[cfg(all(test, feature = \"x\"))]\nmod gated;\n\nmod part;\n\n#[cfg(test)]\nmod tests;\n",
    );
    write(&dir, "src/foo/gated.rs", "fn gated() {}\n");
    write(
        &dir,
        "src/foo/part.rs",
        &child("src/foo.rs", "fn production_two() {}\n"),
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child("src/foo.rs", "#[test]\nfn t() {}\n"),
    );
    let text = production_at(dir.path(), "src/foo.rs");
    assert!(text.contains("production_one"));
    assert!(text.contains("production_two"));
    assert!(!text.contains("fn t()"));
}

#[test]
fn production_excludes_one_line_mover_child() {
    // The mover's canonical one-line tests-out declaration (plan
    // 3.4): attributes and `mod` on a single line.
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn production_one() {}\n\nmod production_part;\n\n#[cfg(test)] #[path = \"foo/tests.rs\"] mod tests;\n",
    );
    write(
        &dir,
        "src/foo/production_part.rs",
        &child("src/foo.rs", "fn production_two() {}\n"),
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child(
            "src/foo.rs",
            "use super::*;\n\n#[test]\nfn test_only() {}\n",
        ),
    );
    let prod = production_at(dir.path(), "src/foo.rs");
    assert!(prod.contains("fn production_one() {}"), "{prod:?}");
    assert!(prod.contains("fn production_two() {}"), "{prod:?}");
    assert!(!prod.contains("test_only"), "{prod:?}");
    assert!(!prod.contains("use super::*;"), "{prod:?}");
    assert!(!prod.contains("mod tests;"), "{prod:?}");
}

#[test]
fn production_excludes_deep_test_grandchild() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "mod part;\n");
    write(
        &dir,
        "src/foo/part.rs",
        &child(
            "src/foo.rs",
            "fn part() {}\n\n#[cfg(test)]\nmod part_tests;\n",
        ),
    );
    write(
        &dir,
        "src/foo/part/part_tests.rs",
        &child("src/foo/part.rs", "#[test]\nfn deep_test() {}\n"),
    );
    let prod = production_at(dir.path(), "src/foo.rs");
    assert!(prod.contains("fn part() {}"), "{prod:?}");
    assert!(!prod.contains("deep_test"), "{prod:?}");
    assert!(
        read_at(dir.path(), "src/foo.rs").contains("deep_test"),
        "{prod:?}"
    );
}

#[test]
fn real_tree_headers_are_declared() {
    // Every parent header in the real tree names an existing file
    // that its parent declares (vacuous before the first split;
    // guards every split after it).
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let claimed = scan::scan_dir_at(&root, "");
    assert!(!claimed.is_empty(), "the scan found no split children");
    for (file, parent) in claimed {
        let text = read_file_at(&root, &parent);
        let ast = syn::parse_file(&text)
            .unwrap_or_else(|error| panic!("split_sources: cannot parse {parent}: {error}"));
        let declared = modmap::child_paths_from_ast(&parent, &ast);
        assert!(
            declared.contains(&file),
            "split_sources: {file} claims {parent}, which does not declare it"
        );
    }
}

#[test]
fn validate_accepts_a_declared_graph() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "mod part;\nfn root() {}\n");
    write(
        &dir,
        "src/foo/part.rs",
        &child("src/foo.rs", "fn part() {}\n"),
    );
    assert_eq!(
        validate_child_graph_at(dir.path(), "src/foo.rs"),
        Ok(vec![
            "src/foo.rs".to_string(),
            "src/foo/part.rs".to_string(),
        ])
    );
}

#[test]
fn validate_rejects_an_undeclared_header_child() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn root() {}\n");
    write(
        &dir,
        "src/foo/orphan.rs",
        &child("src/foo.rs", "fn orphan() {}\n"),
    );
    assert_eq!(
        validate_child_graph_at(dir.path(), "src/foo.rs"),
        Err(ChildGraphError::UndeclaredHeaderChild {
            parent: "src/foo.rs".to_string(),
            child: "src/foo/orphan.rs".to_string(),
        })
    );
}

#[test]
fn validate_rejects_a_declared_but_missing_child() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "mod missing;\nfn root() {}\n");
    assert_eq!(
        validate_child_graph_at(dir.path(), "src/foo.rs"),
        Err(ChildGraphError::MissingDeclaredChild {
            parent: "src/foo.rs".to_string(),
            name: "missing".to_string(),
        })
    );
}

#[test]
fn validate_rejects_an_unresolvable_path() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "#[path = \"foo/nowhere.rs\"]\nmod lost;\nfn root() {}\n",
    );
    assert_eq!(
        validate_child_graph_at(dir.path(), "src/foo.rs"),
        Err(ChildGraphError::UnresolvablePath {
            parent: "src/foo.rs".to_string(),
            name: "lost".to_string(),
            target: "src/foo/nowhere.rs".to_string(),
        })
    );
}

#[test]
fn validate_rejects_a_doubled_path() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "#[path = \"foo/a.rs\"]\n#[path = \"foo/b.rs\"]\nmod two;\nfn root() {}\n",
    );
    assert!(matches!(
        validate_child_graph_at(dir.path(), "src/foo.rs"),
        Err(ChildGraphError::UnresolvablePath { .. })
    ));
}

#[test]
fn validate_ignores_configurations_for_existence() {
    // An exotic gate still needs its file to exist, and existence
    // is all validation asks: classification stays with production.
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "#[cfg(all(test, feature = \"x\"))]\nmod gated;\nfn root() {}\n",
    );
    write(
        &dir,
        "src/foo/gated.rs",
        &child("src/foo.rs", "fn gated() {}\n"),
    );
    assert!(validate_child_graph_at(dir.path(), "src/foo.rs").is_ok());
}

#[test]
fn validate_reports_a_missing_root() {
    let dir = tempfile::tempdir().expect("fake root");
    assert_eq!(
        validate_child_graph_at(dir.path(), "src/nope.rs"),
        Err(ChildGraphError::MissingFile {
            file: "src/nope.rs".to_string(),
        })
    );
}

/// Adversarial split: `b_part` is declared before `a_part` but
/// sorts after it, so declaration order and path order disagree.
fn ordered_fixture(dir: &tempfile::TempDir) {
    write(
        dir,
        "src/foo.rs",
        "mod b_part;\nmod a_part;\nfn root() {}\n",
    );
    write(
        dir,
        "src/foo/b_part.rs",
        &child("src/foo.rs", "fn first() {}\n"),
    );
    write(
        dir,
        "src/foo/a_part.rs",
        &child("src/foo.rs", "fn second() {}\n"),
    );
}

#[test]
fn declaration_order_follows_mod_declarations() {
    let dir = tempfile::tempdir().expect("fake root");
    ordered_fixture(&dir);
    assert_eq!(
        declaration_order_files_at(dir.path(), "src/foo.rs"),
        Ok(vec![
            "src/foo.rs".to_string(),
            "src/foo/b_part.rs".to_string(),
            "src/foo/a_part.rs".to_string(),
        ])
    );
}

#[test]
fn ordered_text_differs_from_path_text_only_by_order() {
    let dir = tempfile::tempdir().expect("fake root");
    ordered_fixture(&dir);
    let chunks = read_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
    assert_eq!(
        chunks.iter().map(|c| c.file.as_str()).collect::<Vec<_>>(),
        vec!["src/foo.rs", "src/foo/b_part.rs", "src/foo/a_part.rs"]
    );
    let ordered = join_chunk_texts(&chunks);
    assert!(ordered.find("fn first()").unwrap() < ordered.find("fn second()").unwrap());
    let mut ordered_lines: Vec<&str> = ordered.lines().collect();
    ordered_lines.sort_unstable();
    let path_text = read_at(dir.path(), "src/foo.rs");
    let mut path_lines: Vec<&str> = path_text.lines().collect();
    path_lines.sort_unstable();
    assert_eq!(ordered_lines, path_lines);
}

#[test]
fn chunk_lines_address_chunk_text() {
    let dir = tempfile::tempdir().expect("fake root");
    ordered_fixture(&dir);
    let chunks = read_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
    let child = chunks
        .iter()
        .find(|c| c.file == "src/foo/b_part.rs")
        .expect("b_part chunk");
    let numbered: Vec<(usize, &str)> = child.lines().collect();
    assert_eq!(
        numbered[0],
        (1, "//! SPDX-License-Identifier: GPL-3.0-or-later")
    );
    assert!(
        numbered
            .iter()
            .any(|(n, l)| *n == 4 && *l == "fn first() {}")
    );
}

#[test]
fn chunks_agree_with_mirrors_up_to_order() {
    let dir = tempfile::tempdir().expect("fake root");
    ordered_fixture(&dir);
    let mut chunks = read_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
    chunks[1..].sort_by(|a, b| a.file.cmp(&b.file));
    assert_eq!(join_chunk_texts(&chunks), read_at(dir.path(), "src/foo.rs"));
}

#[test]
fn production_chunks_strip_test_children() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "mod part;\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\nfn root() {}\n",
    );
    write(
        &dir,
        "src/foo/part.rs",
        &child("src/foo.rs", "fn part() {}\n"),
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child("src/foo.rs", "#[test]\nfn t() {}\n"),
    );
    let chunks = production_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
    assert_eq!(
        chunks.iter().map(|c| c.file.as_str()).collect::<Vec<_>>(),
        vec!["src/foo.rs", "src/foo/part.rs"]
    );
    assert!(!join_chunk_texts(&chunks).contains("fn t()"));
}

/// A test-gated child with a production-looking grandchild: the
/// grandchild's own declaration is not `#[cfg(test)]`, so only an
/// ancestor walk excludes it.
fn grandchild_fixture(dir: &tempfile::TempDir) {
    write(
        dir,
        "src/foo.rs",
        "mod part;\nfn root() {}\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\n",
    );
    write(
        dir,
        "src/foo/part.rs",
        &child("src/foo.rs", "fn part() {}\n"),
    );
    write(
        dir,
        "src/foo/tests.rs",
        &child("src/foo.rs", "mod helper;\n#[test]\nfn t() {}\n"),
    );
    write(
        dir,
        "src/foo/tests/helper.rs",
        &child("src/foo/tests.rs", "fn deep() {}\n"),
    );
}

#[test]
fn production_chunks_at_excludes_test_grandchild() {
    let dir = tempfile::tempdir().expect("fake root");
    grandchild_fixture(&dir);
    let chunks = production_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
    assert_eq!(
        chunks.iter().map(|c| c.file.as_str()).collect::<Vec<_>>(),
        vec!["src/foo.rs", "src/foo/part.rs"]
    );
    let joined = join_chunk_texts(&chunks);
    assert!(!joined.contains("fn t()"), "{joined:?}");
    assert!(!joined.contains("fn deep()"), "{joined:?}");
}

#[test]
fn production_ordered_at_excludes_test_grandchild() {
    let dir = tempfile::tempdir().expect("fake root");
    grandchild_fixture(&dir);
    let ordered = production_ordered_at(dir.path(), "src/foo.rs");
    assert!(!ordered.contains("fn t()"), "{ordered:?}");
    assert!(!ordered.contains("fn deep()"), "{ordered:?}");
    assert!(ordered.contains("fn part()"), "{ordered:?}");
}

#[test]
#[should_panic(expected = "child graph invalid: undeclared_child:")]
fn production_at_undeclared_child_is_typed() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn root() {}\n");
    write(
        &dir,
        "src/foo/orphan.rs",
        &child("src/foo.rs", "fn orphan() {}\n"),
    );
    let _ = production_at(dir.path(), "src/foo.rs");
}

#[test]
#[should_panic(expected = "child graph invalid: unresolvable_path:")]
fn production_at_unresolvable_path_is_typed() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "#[path = \"foo/nowhere.rs\"]\nmod lost;\nfn root() {}\n",
    );
    let _ = production_at(dir.path(), "src/foo.rs");
}

#[test]
#[should_panic(expected = "child graph invalid: undeclared_child:")]
fn read_at_validates_the_child_graph() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn root() {}\n");
    write(
        &dir,
        "src/foo/orphan.rs",
        &child("src/foo.rs", "fn orphan() {}\n"),
    );
    let _ = read_at(dir.path(), "src/foo.rs");
}

#[test]
#[should_panic(expected = "child graph invalid: undeclared_child:")]
fn item_body_at_validates_the_child_graph() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn root() {}\n");
    write(
        &dir,
        "src/foo/orphan.rs",
        &child("src/foo.rs", "fn orphan() {}\n"),
    );
    let _ = item_body_at(dir.path(), "src/foo.rs", "root");
}

#[test]
fn explicit_root_mirrors_agree_with_cached_wrappers() {
    // The test-only explicit-root mirrors share the reader core
    // with the cached public wrappers: same root, same text.
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    assert_eq!(
        read_at(&root, "src/doctor.rs"),
        read("src/doctor.rs").to_string()
    );
    assert_eq!(
        production_at(&root, "src/doctor.rs"),
        production("src/doctor.rs").to_string()
    );
    assert_eq!(
        item_body_at(&root, "src/doctor.rs", "capability_tier"),
        item_body("src/doctor.rs", "capability_tier").to_string()
    );
}

fn part_line(target: &str) -> String {
    format!("include!(\"{target}\");\n")
}

/// Cutting a file into parts and reading it back is the identity, for
/// parts of the module itself and of an inline module in it.
#[test]
fn parts_read_back_as_the_uncut_file() {
    let uncut = "use super::*;\n\nfn a() {\n    stop();\n    read();\n}\n\nmod inner {\n    fn b() {}\n}\nfn c() {}\n";
    let whole = tempfile::tempdir().expect("fake root");
    write(&whole, "src/foo.rs", uncut);
    let cut = tempfile::tempdir().expect("fake root");
    write(
        &cut,
        "src/foo.rs",
        &format!(
            "use super::*;\n{}\nmod inner {{\n    {}}}\n{}",
            part_line("foo/part_001.rs"),
            part_line("foo/part_002.rs"),
            part_line("foo/part_003.rs"),
        ),
    );
    write(
        &cut,
        "src/foo/part_001.rs",
        "\nfn a() {\n    stop();\n    read();\n}\n",
    );
    write(&cut, "src/foo/part_002.rs", "    fn b() {}\n");
    write(&cut, "src/foo/part_003.rs", "fn c() {}\n");
    assert_eq!(read_at(cut.path(), "src/foo.rs"), uncut);
    assert_eq!(
        items_in_at(cut.path(), "src/foo.rs"),
        items_in_at(whole.path(), "src/foo.rs")
    );
    assert_eq!(
        item_body_at(cut.path(), "src/foo.rs", "fn a"),
        item_body_at(whole.path(), "src/foo.rs", "fn a")
    );
}

/// A test child cut into parts stays out of the production text.
#[test]
fn production_excludes_parts_of_a_test_child() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn shipped() {}\n\n#[cfg(test)]\nmod tests;\n",
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child("src/foo.rs", &part_line("tests/part_001.rs")),
    );
    write(&dir, "src/foo/tests/part_001.rs", "fn planted() {}\n");
    assert!(!production_at(dir.path(), "src/foo.rs").contains("planted"));
    assert!(read_at(dir.path(), "src/foo.rs").contains("fn planted() {}"));
}

#[test]
#[should_panic(expected = "missing part src/foo/part_002.rs")]
fn missing_part_panics() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", &part_line("foo/part_002.rs"));
    read_at(dir.path(), "src/foo.rs");
}

/// Only the generated shape is joined; other includes stay as written.
#[test]
fn only_generated_part_includes_are_joined() {
    for target in ["frag.rs", "part_001.rs", "foo/part_.rs", "foo/part_1a.rs"] {
        assert_eq!(part_include_target(part_line(target).trim()), None);
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", &part_line(target));
        assert_eq!(read_at(dir.path(), "src/foo.rs"), part_line(target));
    }
    assert_eq!(
        part_include_target(part_line("foo/part_012.rs").trim()),
        Some("foo/part_012.rs")
    );
}

/// A split child's path visibility reads as the `pub(super)` it replaced;
/// wider scopes and files that are no split child stay as written.
#[test]
fn split_child_path_visibility_reads_as_super() {
    let dir = tempfile::tempdir().expect("fake root");
    let body = "pub(in crate::a::b) fn moved() {}\npub(crate) fn wide() {}\n";
    write(&dir, "src/foo.rs", &format!("mod part;\n{body}"));
    write(&dir, "src/foo/part.rs", &child("src/foo.rs", body));
    let chunks = read_chunks_at(dir.path(), "src/foo.rs").expect("chunks");
    assert!(chunks[0].text.ends_with(body));
    assert!(
        chunks[1]
            .text
            .ends_with("\npub(super) fn moved() {}\npub(crate) fn wide() {}\n")
    );
}

include!("manual_cut_tests.rs");
