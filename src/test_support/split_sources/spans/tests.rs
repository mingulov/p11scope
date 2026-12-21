//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/test_support/split_sources/spans.rs

use super::super::testkit::*;
use super::*;

#[test]
fn item_paths_parse() {
    assert_eq!(
        parse_item_path("capability_tier"),
        ItemPath::Free {
            kind: None,
            name: "capability_tier".to_string()
        }
    );
    assert_eq!(
        parse_item_path("fn Foo"),
        ItemPath::Free {
            kind: Some("fn".to_string()),
            name: "Foo".to_string()
        }
    );
    assert_eq!(
        parse_item_path("impl Engine"),
        ItemPath::Impl {
            ty: "Engine".to_string()
        }
    );
    assert_eq!(
        parse_item_path("Engine::start"),
        ItemPath::Method {
            ty: "Engine".to_string(),
            method: "start".to_string()
        }
    );
    assert_eq!(
        parse_item_path("Engine :: start"),
        ItemPath::Method {
            ty: "Engine".to_string(),
            method: "start".to_string()
        }
    );
}

#[test]
#[should_panic(expected = "empty item path")]
fn item_path_empty_panics() {
    parse_item_path("   ");
}

#[test]
#[should_panic(expected = "invalid item path")]
fn item_path_multi_colon_panics() {
    parse_item_path("a::b::c");
}

#[test]
#[should_panic(expected = "unknown kind")]
fn item_path_unknown_kind_panics() {
    parse_item_path("use foo");
}

#[test]
#[should_panic(expected = "bad identifier")]
fn item_path_bad_ident_panics() {
    parse_item_path("fn 0bad");
}

#[test]
fn free_item_span_is_exact() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn first() {}\n\n/// Doc for target.\nfn target(x: u8) -> u8 {\n    x\n}\n\nfn last() {}\n",
    );
    let span = item_body_at(dir.path(), "src/foo.rs", "target");
    assert_eq!(
        span,
        "/// Doc for target.\nfn target(x: u8) -> u8 {\n    x\n}"
    );
}

#[test]
fn method_span_excludes_next_method() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "struct Foo;\n\nimpl Foo {\n    fn moved_target(\n        x: u8,\n    ) -> u8 {\n        x\n    }\n\n    fn next_method(&self) {}\n}\n",
    );
    let span = item_body_at(dir.path(), "src/foo.rs", "Foo::moved_target");
    assert_eq!(
        span,
        "fn moved_target(\n        x: u8,\n    ) -> u8 {\n        x\n    }"
    );
    assert!(!span.contains("next_method"));
}

#[test]
fn utf8_before_item_slices_bytes() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "// caf\u{e9} comment with multibyte text\nfn target() {}\n",
    );
    assert_eq!(
        item_body_at(dir.path(), "src/foo.rs", "target"),
        "fn target() {}"
    );
}

#[test]
fn method_in_child_impl_is_found() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "mod part;\n");
    write(
        &dir,
        "src/foo/part.rs",
        &child(
            "src/foo.rs",
            "struct Foo;\n\nimpl Foo {\n    fn moved_target(&self) -> u8 {\n        7\n    }\n}\n",
        ),
    );
    let span = item_body_at(dir.path(), "src/foo.rs", "Foo::moved_target");
    assert_eq!(span, "fn moved_target(&self) -> u8 {\n        7\n    }");
}

#[test]
#[should_panic(expected = "matched 0 times")]
fn item_body_zero_matches_panics() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn kept() {}\n");
    let _ = item_body_at(dir.path(), "src/foo.rs", "missing_item_xyz");
}

#[test]
#[should_panic(expected = "matched 2 times")]
fn item_body_several_matches_panics() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "mod a;\nmod b;\n");
    write(&dir, "src/foo/a.rs", &child("src/foo.rs", "fn dup() {}\n"));
    write(&dir, "src/foo/b.rs", &child("src/foo.rs", "fn dup() {}\n"));
    let _ = item_body_at(dir.path(), "src/foo.rs", "dup");
}

#[test]
fn visible_free_function_span_includes_visibility() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn first() {}\n\npub(crate) fn target(x: u8) -> u8 {\n    x\n}\n",
    );
    assert_eq!(
        item_body_at(dir.path(), "src/foo.rs", "target"),
        "pub(crate) fn target(x: u8) -> u8 {\n    x\n}"
    );
}

#[test]
fn visible_method_span_includes_visibility() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "struct Foo;\n\nimpl Foo {\n    pub fn method(&self) {}\n}\n",
    );
    assert_eq!(
        item_body_at(dir.path(), "src/foo.rs", "Foo::method"),
        "pub fn method(&self) {}"
    );
}

#[test]
fn unsafe_impl_span_includes_unsafety() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "struct Foo;\n\nunsafe impl Send for Foo {}\n",
    );
    assert_eq!(
        item_body_at(dir.path(), "src/foo.rs", "impl Foo"),
        "unsafe impl Send for Foo {}"
    );
}

#[test]
fn visible_non_function_span_includes_visibility() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "pub struct Target;\n");
    assert_eq!(
        item_body_at(dir.path(), "src/foo.rs", "Target"),
        "pub struct Target;"
    );
}

#[test]
fn prefixed_function_span_includes_qualifiers() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "pub(crate) async unsafe fn combo() {}\n",
    );
    assert_eq!(
        item_body_at(dir.path(), "src/foo.rs", "combo"),
        "pub(crate) async unsafe fn combo() {}"
    );
}

#[test]
fn item_inner_returns_block_statements_only() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "/// Doc for target.\nfn target(x: u8) -> u8 {\n    x\n}\n",
    );
    assert_eq!(
        item_inner_at(dir.path(), "src/foo.rs", "target"),
        "\n    x\n"
    );
}

#[test]
fn item_inner_struct_gives_fields() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "struct Target {\n    kept: u8,\n}\n");
    assert_eq!(
        item_inner_at(dir.path(), "src/foo.rs", "struct Target"),
        "\n    kept: u8,\n"
    );
}

#[test]
fn item_inner_const_gives_initializer() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "const LIMIT: u8 = 7;\n");
    assert_eq!(item_inner_at(dir.path(), "src/foo.rs", "const LIMIT"), "7");
}

#[test]
fn item_inner_impl_gives_members() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "struct Foo;\n\nimpl Foo {\n    fn kept(&self) {}\n}\n",
    );
    let inner = item_inner_at(dir.path(), "src/foo.rs", "impl Foo");
    assert!(inner.contains("fn kept(&self) {}"), "{inner:?}");
    assert!(!inner.contains("struct Foo;"), "{inner:?}");
}

#[test]
fn item_inner_in_child_is_found() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "mod part;\n");
    write(
        &dir,
        "src/foo/part.rs",
        &child("src/foo.rs", "fn moved() {\n    7\n}\n"),
    );
    assert_eq!(
        item_inner_at(dir.path(), "src/foo.rs", "moved"),
        "\n    7\n"
    );
}

#[test]
fn item_sig_returns_the_declaration_without_attrs_or_body() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "/// Doc for target.\nfn target(x: u8) -> u8 {\n    x\n}\n",
    );
    assert_eq!(
        item_sig_at(dir.path(), "src/foo.rs", "target"),
        "fn target(x: u8) -> u8 "
    );
}

#[test]
#[should_panic(expected = "item lookup invalid: not_found:")]
fn item_inner_zero_matches_is_typed_not_found() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn kept() {}\n");
    let _ = item_inner_at(dir.path(), "src/foo.rs", "missing_item_xyz");
}

#[test]
#[should_panic(expected = "item lookup invalid: ambiguous:")]
fn item_inner_two_matches_is_typed_ambiguous() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "mod a;\nmod b;\n");
    write(&dir, "src/foo/a.rs", &child("src/foo.rs", "fn dup() {}\n"));
    write(&dir, "src/foo/b.rs", &child("src/foo.rs", "fn dup() {}\n"));
    let _ = item_inner_at(dir.path(), "src/foo.rs", "dup");
}

#[test]
#[should_panic(expected = "item lookup invalid: not_found:")]
fn item_body_zero_matches_is_typed() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "fn kept() {}\n");
    let _ = item_body_at(dir.path(), "src/foo.rs", "missing_item_xyz");
}

#[test]
#[should_panic(expected = "item lookup invalid: ambiguous:")]
fn item_body_two_matches_is_typed() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "mod a;\nmod b;\n");
    write(&dir, "src/foo/a.rs", &child("src/foo.rs", "fn dup() {}\n"));
    write(&dir, "src/foo/b.rs", &child("src/foo.rs", "fn dup() {}\n"));
    let _ = item_body_at(dir.path(), "src/foo.rs", "dup");
}

#[test]
fn item_index_follows_declaration_order() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "mod b_part;\nmod a_part;\nfn root() {}\n",
    );
    write(
        &dir,
        "src/foo/b_part.rs",
        &child("src/foo.rs", "fn bee() {}\n"),
    );
    write(
        &dir,
        "src/foo/a_part.rs",
        &child("src/foo.rs", "fn aye() {}\n"),
    );
    assert_eq!(item_index_at(dir.path(), "src/foo.rs", "root"), 0);
    assert_eq!(item_index_at(dir.path(), "src/foo.rs", "bee"), 1);
    assert_eq!(item_index_at(dir.path(), "src/foo.rs", "aye"), 2);
}

#[test]
#[should_panic(expected = "item lookup invalid: ambiguous:")]
fn item_index_ambiguous_is_typed() {
    let dir = tempfile::tempdir().expect("fake root");
    write(&dir, "src/foo.rs", "mod a;\nmod b;\n");
    write(&dir, "src/foo/a.rs", &child("src/foo.rs", "fn dup() {}\n"));
    write(&dir, "src/foo/b.rs", &child("src/foo.rs", "fn dup() {}\n"));
    let _ = item_index_at(dir.path(), "src/foo.rs", "dup");
}

#[test]
fn items_in_lists_every_item_in_declaration_order() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "mod b_part;\nmod a_part;\nfn root() {}\n",
    );
    write(
        &dir,
        "src/foo/b_part.rs",
        &child("src/foo.rs", "fn bee() {\n    1\n}\n"),
    );
    write(
        &dir,
        "src/foo/a_part.rs",
        &child("src/foo.rs", "fn aye() {}\n"),
    );
    let items = items_in_at(dir.path(), "src/foo.rs");
    let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, vec!["root", "bee", "aye"]);
    assert_eq!(items[0].kind, "fn");
    assert_eq!(items[0].file, "src/foo.rs");
    assert_eq!(items[0].line, 3);
    assert_eq!(items[1].file, "src/foo/b_part.rs");
    assert_eq!(items[1].body, "\n    1\n");
}

#[test]
fn items_in_method_carries_its_type() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "struct Foo;\n\nimpl Foo {\n    fn kept(&self) {}\n}\n",
    );
    let items = items_in_at(dir.path(), "src/foo.rs");
    let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, vec!["Foo", "Foo", "kept"]);
    assert_eq!(items[2].kind, "fn");
    assert_eq!(items[2].ty.as_deref(), Some("Foo"));
    assert_eq!(items[0].ty, None);
}

#[test]
fn production_items_in_excludes_test_subtree() {
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "mod part;\nfn root() {}\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\n",
    );
    write(
        &dir,
        "src/foo/part.rs",
        &child("src/foo.rs", "fn kept() {}\n"),
    );
    write(
        &dir,
        "src/foo/tests.rs",
        &child("src/foo.rs", "mod helper;\n#[test]\nfn gated() {}\n"),
    );
    write(
        &dir,
        "src/foo/tests/helper.rs",
        &child("src/foo/tests.rs", "fn deep() {}\n"),
    );
    let items = production_items_in_at(dir.path(), "src/foo.rs");
    let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, vec!["root", "kept"]);
}

#[test]
fn production_items_in_tolerates_dangling_trailing_docs() {
    // Stripping leaves the test module's own doc comments
    // dangling at the cut; they are not code and must not break
    // enumeration (killed by the real engine.rs production view).
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn root() {}\n\n/// Docs for the cut module.\n/// More docs.\n#[cfg(test)]\nmod tests {\n}\n",
    );
    let items = production_items_in_at(dir.path(), "src/foo.rs");
    let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, vec!["root"]);
}

#[test]
fn production_items_in_keeps_inline_test_items() {
    // Inline `#[test]` fns live in production text (only file-backed
    // test modules are stripped), so per-item iteration sees them
    // exactly like the text search it replaces.
    let dir = tempfile::tempdir().expect("fake root");
    write(
        &dir,
        "src/foo.rs",
        "fn root() {}\n\n#[test]\nfn inline_probe() {}\n",
    );
    let items = production_items_in_at(dir.path(), "src/foo.rs");
    let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, vec!["root", "inline_probe"]);
}

#[test]
fn real_doctor_span() {
    // Exact-span shape on a real file (permanent pin; also asserted
    // by the twin, which additionally records the legacy boundary
    // difference). Uses an explicit manifest root (no env).
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let span = item_body_at(&root, "src/doctor.rs", "capability_tier");
    assert!(
        span.starts_with(
            "pub(super) fn capability_tier(checks: &[Check]) -> CapabilityTierResult {"
        ),
        "unexpected span start: {:?}",
        span.chars().take(80).collect::<String>()
    );
    assert!(span.ends_with('}'));
    assert!(!span.contains("capability_tier_line"));
    assert!(!span.contains("uretprobe"));
}
