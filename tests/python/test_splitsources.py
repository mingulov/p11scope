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
            "fn moved_target(\n    1\n)\n\nfn next_item() {}\n", encoding="utf-8"
        )
        (root / "architecture/split-index.tsv").write_text(
            "src/foo.rs\tsrc/foo_a.rs\n", encoding="utf-8"
        )
        splitsources._reset_for_tests()
        body = splitsources.item_body("src/foo.rs", "fn moved_target(")
        self.assertIn("1", body)
        self.assertNotIn("next_item", body)

    def test_item_body_on_a_missing_item_is_an_error_never_empty(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("fn kept() {}\n", encoding="utf-8")
        with self.assertRaises(AssertionError) as ctx:
            splitsources.item_body("src/foo.rs", "fn no_such_item_xyz(")
        self.assertIn("0 times", str(ctx.exception))

    def test_item_body_on_several_matches_is_an_error(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("fn dup() {}\nfn dup() {}\n", encoding="utf-8")
        with self.assertRaises(AssertionError) as ctx:
            splitsources.item_body("src/foo.rs", "fn dup(")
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
