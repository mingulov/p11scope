#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Unit tests for `scripts/lib/splitsources.py` (v0.7.3 wave 1, step 1.1a).

Covers the 11-24 plan M1.1a step 1 contract: no recipe returns the file
alone; a recipe with two children returns three texts in order; a
missing child is an error naming it; `item_body` finds an item moved to
a child; `item_body` on a missing item is an error, never an empty
string. Plus a per-target equality check that `read` matches a direct
file read for every Python-swapped source.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources


# Every `src/...rs` target swapped to `splitsources.read` in `scripts/`
# and `tests/python/` by this lane (one subtest each below).
SWAPPED_TARGETS = [
    "src/discovery/engine.rs",
    "src/attach.rs",
    "src/discovery/identity.rs",
    "src/discovery/scan.rs",
    "src/discovery/inventory_coordinator.rs",
    "src/inspect_system.rs",
    "src/output.rs",
    "src/render.rs",
    "src/attach/counter_banks.rs",
    "src/inventory/present.rs",
    "src/run.rs",
    "src/plan.rs",
]


class SplitsourcesTests(unittest.TestCase):
    def setUp(self):
        self._old_root = os.environ.get("P11SCOPE_SOURCE_ROOT")
        splitsources._reset_for_tests()

    def tearDown(self):
        if self._old_root is None:
            os.environ.pop("P11SCOPE_SOURCE_ROOT", None)
        else:
            os.environ["P11SCOPE_SOURCE_ROOT"] = self._old_root
        splitsources._reset_for_tests()

    def _make_root(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "src").mkdir(parents=True)
        (root / "architecture").mkdir(parents=True)
        os.environ["P11SCOPE_SOURCE_ROOT"] = str(root)
        splitsources._reset_for_tests()
        return root

    def _write(self, root, rel, text):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_no_recipe_returns_the_file_alone(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("line one\nline two\n", encoding="utf-8")
        self.assertEqual(splitsources.read("src/foo.rs"), "line one\nline two\n")

    def test_recipe_with_two_children_returns_three_texts_in_order(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("root\n", encoding="utf-8")
        (root / "src/foo_a.rs").write_text("child a\n", encoding="utf-8")
        (root / "src/foo_b.rs").write_text("child b\n", encoding="utf-8")
        (root / "architecture/split-index.tsv").write_text(
            "src/foo.rs\tsrc/foo_a.rs\nsrc/foo.rs\tsrc/foo_b.rs\n", encoding="utf-8"
        )
        splitsources._reset_for_tests()
        self.assertEqual(
            splitsources.read("src/foo.rs"), "root\nchild a\nchild b\n"
        )

    def test_missing_child_is_an_error_naming_it(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("root\n", encoding="utf-8")
        (root / "architecture/split-index.tsv").write_text(
            "src/foo.rs\tsrc/foo_missing.rs\n", encoding="utf-8"
        )
        splitsources._reset_for_tests()
        with self.assertRaises(FileNotFoundError) as ctx:
            splitsources.read("src/foo.rs")
        self.assertIn("src/foo_missing.rs", str(ctx.exception))

    def test_missing_file_names_its_path(self):
        root = self._make_root()
        with self.assertRaises(FileNotFoundError) as ctx:
            splitsources.read("src/no_such_file.rs")
        self.assertIn("src/no_such_file.rs", str(ctx.exception))

    def test_item_body_finds_an_item_moved_to_a_child(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("fn kept() {}\n", encoding="utf-8")
        (root / "src/foo_a.rs").write_text(
            "fn moved_target() {\n    1;\n}\n\nfn next_item() {}\n", encoding="utf-8"
        )
        (root / "architecture/split-index.tsv").write_text(
            "src/foo.rs\tsrc/foo_a.rs\n", encoding="utf-8"
        )
        splitsources._reset_for_tests()
        body = splitsources.item_body("src/foo.rs", "moved_target")
        self.assertIn("1", body)
        self.assertNotIn("next_item", body)

    def test_item_body_on_a_missing_item_is_an_error_never_empty(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("fn kept() {}\n", encoding="utf-8")
        with self.assertRaises(AssertionError) as ctx:
            splitsources.item_body("src/foo.rs", "no_such_item_xyz")
        self.assertIn("0 times", str(ctx.exception))

    def test_item_body_on_several_matches_is_an_error(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("fn dup() {}\nfn dup() {}\n", encoding="utf-8")
        with self.assertRaises(AssertionError) as ctx:
            splitsources.item_body("src/foo.rs", "dup")
        self.assertIn("2 times", str(ctx.exception))

    def test_production_strips_the_test_module(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text(
            "fn prod() {}\n#[cfg(test)]\nmod tests {\nfn t() {}\n}\n",
            encoding="utf-8",
        )
        self.assertEqual(splitsources.production("src/foo.rs"), "fn prod() {}\n")

    def test_production_without_a_test_module_returns_the_file(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("fn prod() {}\n", encoding="utf-8")
        self.assertEqual(splitsources.production("src/foo.rs"), "fn prod() {}\n")

    def test_read_matches_a_direct_read_for_every_swapped_target(self):
        for target in SWAPPED_TARGETS:
            with self.subTest(target=target):
                expected = (ROOT / target).read_text(encoding="utf-8")
                self.assertEqual(splitsources.read(target), expected)

    def test_free_item_span_is_exact(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text(
            "fn first() {}\n\n/// Doc for target.\nfn target(x: u8) -> u8 {\n    x\n}\n\nfn last() {}\n",
            encoding="utf-8",
        )
        self.assertEqual(
            splitsources.item_body("src/foo.rs", "target"),
            "/// Doc for target.\nfn target(x: u8) -> u8 {\n    x\n}",
        )

    def test_method_span_excludes_next_method(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text(
            "struct Foo;\n\nimpl Foo {\n    fn moved_target(\n        x: u8,\n    ) -> u8 {\n        x\n    }\n\n    fn next_method(&self) {}\n}\n",
            encoding="utf-8",
        )
        body = splitsources.item_body("src/foo.rs", "Foo::moved_target")
        self.assertEqual(
            body, "fn moved_target(\n        x: u8,\n    ) -> u8 {\n        x\n    }"
        )
        self.assertNotIn("next_method", body)

    def test_utf8_before_item_slices_bytes(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text(
            "// caf\u00e9 comment with multibyte text\nfn target() {}\n",
            encoding="utf-8",
        )
        self.assertEqual(
            splitsources.item_body("src/foo.rs", "target"), "fn target() {}"
        )

    def test_method_in_child_impl_is_found(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "mod part;\n")
        self._write(
            root,
            "src/foo/part.rs",
            "struct Foo;\n\nimpl Foo {\n    fn moved_target(&self) -> u8 {\n        7\n    }\n}\n",
        )
        self._write(root, "architecture/split-index.tsv", "src/foo.rs\tsrc/foo/part.rs\n")
        splitsources._reset_for_tests()
        self.assertEqual(
            splitsources.item_body("src/foo.rs", "Foo::moved_target"),
            "fn moved_target(&self) -> u8 {\n        7\n    }",
        )

    def test_production_excludes_tests_out_child(self):
        root = self._make_root()
        self._write(
            root,
            "src/foo.rs",
            "fn production_one() {}\n\nmod production_part;\n\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\n",
        )
        self._write(root, "src/foo/production_part.rs", "fn production_two() {}\n")
        self._write(root, "src/foo/tests.rs", "use super::*;\n\n#[test]\nfn test_only() {}\n")
        self._write(
            root,
            "architecture/split-index.tsv",
            "src/foo.rs\tsrc/foo/production_part.rs\nsrc/foo.rs\tsrc/foo/tests.rs\n",
        )
        splitsources._reset_for_tests()
        prod = splitsources.production("src/foo.rs")
        self.assertIn("fn production_one() {}", prod)
        self.assertIn("fn production_two() {}", prod)
        self.assertNotIn("test_only", prod)
        self.assertNotIn("use super::*;", prod)
        self.assertIn("test_only", splitsources.read("src/foo.rs"))

    def test_production_undeclared_child_is_an_error(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "fn production_one() {}\n")
        self._write(root, "src/foo/orphan.rs", "fn orphan() {}\n")
        self._write(root, "architecture/split-index.tsv", "src/foo.rs\tsrc/foo/orphan.rs\n")
        splitsources._reset_for_tests()
        with self.assertRaises(AssertionError) as ctx:
            splitsources.production("src/foo.rs")
        self.assertIn("has no module declaration", str(ctx.exception))

    def test_production_ambiguous_cfg_is_an_error(self):
        root = self._make_root()
        self._write(
            root,
            "src/foo.rs",
            "#[cfg(all(test, feature = \"x\"))]\n#[path = \"foo/maybe.rs\"]\nmod maybe;\n",
        )
        self._write(root, "src/foo/maybe.rs", "fn maybe() {}\n")
        self._write(root, "architecture/split-index.tsv", "src/foo.rs\tsrc/foo/maybe.rs\n")
        splitsources._reset_for_tests()
        with self.assertRaises(AssertionError) as ctx:
            splitsources.production("src/foo.rs")
        self.assertIn("ambiguous cfg", str(ctx.exception))

    def test_malformed_index_line_is_an_error(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("fn production_one() {}\n", encoding="utf-8")
        (root / "architecture/split-index.tsv").write_text("no-tab-here\n", encoding="utf-8")
        splitsources._reset_for_tests()
        with self.assertRaises(AssertionError) as ctx:
            splitsources.read("src/foo.rs")
        self.assertIn("malformed architecture/split-index.tsv", str(ctx.exception))

    def test_read_matches_direct_for_rust_twin_targets(self):
        # Byte-equality parity with the Rust twin read tests on real files.
        targets = [
            "src/discovery/scan.rs",
            "src/attach.rs",
            "src/discovery/engine.rs",
            "src/run.rs",
            "src/semantic_capture.rs",
            "src/discovery/caller_registry/instance_input.rs",
            "src/events.rs",
            "src/discovery/inventory_coordinator/semantics.rs",
            "src/discovery/pause.rs",
            "src/doctor.rs",
            "src/render.rs",
            "src/output.rs",
            "src/semantics_objects/journal.rs",
        ]
        for target in targets:
            with self.subTest(target=target):
                expected = (ROOT / target).read_text(encoding="utf-8")
                self.assertEqual(splitsources.read(target), expected)

    def test_production_matches_legacy_cut_on_real_engine(self):
        source = (ROOT / "src/discovery/engine.rs").read_text(encoding="utf-8")
        old = source.split("pub(crate) mod tests", 1)[0]
        self.assertEqual(splitsources.production("src/discovery/engine.rs"), old)

    def test_item_span_on_real_doctor(self):
        # Same exact-span contract as the Rust `real_doctor_span` test.
        span = splitsources.item_body("src/doctor.rs", "capability_tier")
        self.assertTrue(
            span.startswith("fn capability_tier(checks: &[Check]) -> CapabilityTierResult {"),
            span[:100],
        )
        self.assertTrue(span.endswith("}"))
        self.assertNotIn("capability_tier_line", span)
        self.assertNotIn("uretprobe", span)

    def test_production_excludes_one_line_mover_child(self):
        # The mover's canonical one-line tests-out declaration, answered
        # by the Rust tool (same corpus as the Rust test of that name).
        root = self._make_root()
        self._write(
            root,
            "src/foo.rs",
            "fn production_one() {}\n\nmod production_part;\n\n#[cfg(test)] #[path = \"foo/tests.rs\"] mod tests;\n",
        )
        self._write(root, "src/foo/production_part.rs", "fn production_two() {}\n")
        self._write(root, "src/foo/tests.rs", "use super::*;\n\n#[test]\nfn test_only() {}\n")
        self._write(
            root,
            "architecture/split-index.tsv",
            "src/foo.rs\tsrc/foo/production_part.rs\nsrc/foo.rs\tsrc/foo/tests.rs\n",
        )
        splitsources._reset_for_tests()
        prod = splitsources.production("src/foo.rs")
        self.assertIn("fn production_one() {}", prod)
        self.assertIn("fn production_two() {}", prod)
        self.assertNotIn("test_only", prod)
        self.assertNotIn("use super::*;", prod)
        self.assertNotIn("mod tests;", prod)

    def test_visible_free_function_span_includes_visibility(self):
        root = self._make_root()
        self._write(
            root,
            "src/foo.rs",
            "fn first() {}\n\npub(crate) fn target(x: u8) -> u8 {\n    x\n}\n",
        )
        self.assertEqual(
            splitsources.item_body("src/foo.rs", "target"),
            "pub(crate) fn target(x: u8) -> u8 {\n    x\n}",
        )

    def test_visible_method_span_includes_visibility(self):
        root = self._make_root()
        self._write(
            root, "src/foo.rs",
            "struct Foo;\n\nimpl Foo {\n    pub fn method(&self) {}\n}\n",
        )
        self.assertEqual(
            splitsources.item_body("src/foo.rs", "Foo::method"),
            "pub fn method(&self) {}",
        )

    def test_unsafe_impl_span_includes_unsafety(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "struct Foo;\n\nunsafe impl Send for Foo {}\n")
        self.assertEqual(
            splitsources.item_body("src/foo.rs", "impl Foo"),
            "unsafe impl Send for Foo {}",
        )

    def test_visible_non_function_span_includes_visibility(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "pub struct Target;\n")
        self.assertEqual(
            splitsources.item_body("src/foo.rs", "Target"),
            "pub struct Target;",
        )

    def test_invalid_item_path_is_an_error(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "fn kept() {}\n")
        with self.assertRaises(AssertionError) as ctx:
            splitsources.item_body("src/foo.rs", "a::b::c")
        self.assertIn("invalid item path", str(ctx.exception))

    def test_production_missing_file_names_its_path(self):
        root = self._make_root()
        with self.assertRaises(FileNotFoundError) as ctx:
            splitsources.production("src/no_such_file.rs")
        self.assertIn("src/no_such_file.rs", str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
