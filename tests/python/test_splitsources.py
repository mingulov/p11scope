#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Unit tests for `scripts/lib/splitsources.py` (v0.7.3 readers-r1).

Covers the header-rule contract: no header returns the file alone; a
two-child chain returns three texts in path order; a file without a
header is not a child; sibling roots' children are excluded; header
cycles terminate; `item_body` finds an item moved to a child;
`item_body` on a missing item is an error, never an empty string.
`read` is pinned by synthetic-root contract tests (header chains,
cycles, typed child-graph errors) plus the real-file `item_body()`
test (`test_item_span_on_real_doctor`).
"""

import os
import sys
import subprocess
import tempfile
import tomllib
import unittest
from unittest import mock
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources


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
        os.environ["P11SCOPE_SOURCE_ROOT"] = str(root)
        splitsources._reset_for_tests()
        return root

    def _write(self, root, rel, text):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def _child(self, parent, body):
        return (
            "//! SPDX-License-Identifier: GPL-3.0-or-later\n"
            "//! SPDX-FileCopyrightText: test\n"
            f"//! split-from: {parent}\n{body}"
        )

    def test_no_header_returns_the_file_alone(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("fn one() {}\nfn two() {}\n", encoding="utf-8")
        self.assertEqual(splitsources.read("src/foo.rs"), "fn one() {}\nfn two() {}\n")

    def test_two_child_chain_returns_three_texts_in_path_order(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text(
            "mod a_;\nmod b_;\nfn root() {}\n", encoding="utf-8"
        )
        self._write(root, "src/foo/b_.rs", self._child("src/foo.rs", "fn b() {}\n"))
        self._write(root, "src/foo/a_.rs", self._child("src/foo.rs", "fn a() {}\n"))
        splitsources._reset_for_tests()
        self.assertEqual(
            splitsources.read("src/foo.rs"),
            "mod a_;\nmod b_;\nfn root() {}\n"
            + self._child("src/foo.rs", "fn a() {}\n")
            + self._child("src/foo.rs", "fn b() {}\n"),
        )

    def test_missing_file_names_its_path(self):
        self._make_root()
        with self.assertRaises(FileNotFoundError) as ctx:
            splitsources.read("src/no_such_file.rs")
        self.assertIn("src/no_such_file.rs", str(ctx.exception))

    def test_item_body_finds_an_item_moved_to_a_child(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("mod a_;\nfn kept() {}\n", encoding="utf-8")
        self._write(
            root,
            "src/foo/a_.rs",
            self._child(
                "src/foo.rs", "fn moved_target() {\n    1;\n}\n\nfn next_item() {}\n"
            ),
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

    def test_item_body_on_a_missing_item_is_a_typed_error(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("fn kept() {}\n", encoding="utf-8")
        splitsources._reset_for_tests()
        with self.assertRaises(splitsources.ItemLookupError) as ctx:
            splitsources.item_body("src/foo.rs", "no_such_item_xyz")
        self.assertEqual(ctx.exception.kind, "not_found")

    def test_item_body_on_several_matches_is_a_typed_error(self):
        root = self._make_root()
        (root / "src/foo.rs").write_text("fn dup() {}\nfn dup() {}\n", encoding="utf-8")
        splitsources._reset_for_tests()
        with self.assertRaises(splitsources.ItemLookupError) as ctx:
            splitsources.item_body("src/foo.rs", "dup")
        self.assertEqual(ctx.exception.kind, "ambiguous")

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
            self._child(
                "src/foo.rs",
                "struct Foo;\n\nimpl Foo {\n    fn moved_target(&self) -> u8 {\n        7\n    }\n}\n",
            ),
        )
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
        self._write(
            root,
            "src/foo/production_part.rs",
            self._child("src/foo.rs", "fn production_two() {}\n"),
        )
        self._write(
            root,
            "src/foo/tests.rs",
            self._child("src/foo.rs", "use super::*;\n\n#[test]\nfn test_only() {}\n"),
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
        self._write(
            root, "src/foo/orphan.rs", self._child("src/foo.rs", "fn orphan() {}\n")
        )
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
        self._write(
            root, "src/foo/maybe.rs", self._child("src/foo.rs", "fn maybe() {}\n")
        )
        splitsources._reset_for_tests()
        with self.assertRaises(AssertionError) as ctx:
            splitsources.production("src/foo.rs")
        self.assertIn("ambiguous cfg", str(ctx.exception))

    def test_conflicting_split_parents_are_an_error(self):
        with self.assertRaises(AssertionError) as ctx:
            splitsources.parse_split_parent(
                "src/foo/a.rs",
                "//! split-from: src/foo.rs\n//! split-from: src/other.rs\n",
            )
        self.assertIn("conflicting split-from parents", str(ctx.exception))

    def test_empty_split_parent_is_an_error(self):
        with self.assertRaises(AssertionError) as ctx:
            splitsources.parse_split_parent("src/foo/a.rs", "//! split-from:   \n")
        self.assertIn("empty split-from parent", str(ctx.exception))

    def test_parent_header_ignores_other_doc_lines(self):
        self.assertIsNone(
            splitsources.parse_split_parent(
                "src/foo/a.rs",
                "//! SPDX-License-Identifier: GPL-3.0-or-later\n// split-from: src/nope.rs\nfn a() {}\n",
            )
        )
        self.assertIsNone(splitsources.parse_split_parent("src/foo/a.rs", "fn a() {}\n"))

    def test_item_span_on_real_doctor(self):
        # Same exact-span contract as the Rust `real_doctor_span` test.
        span = splitsources.item_body("src/doctor.rs", "capability_tier")
        self.assertTrue(
            span.startswith(
                "pub(super) fn capability_tier(checks: &[Check]) -> CapabilityTierResult {"
            ),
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
        self._write(
            root,
            "src/foo/production_part.rs",
            self._child("src/foo.rs", "fn production_two() {}\n"),
        )
        self._write(
            root,
            "src/foo/tests.rs",
            self._child("src/foo.rs", "use super::*;\n\n#[test]\nfn test_only() {}\n"),
        )
        splitsources._reset_for_tests()
        prod = splitsources.production("src/foo.rs")
        self.assertIn("fn production_one() {}", prod)
        self.assertIn("fn production_two() {}", prod)
        self.assertNotIn("test_only", prod)
        self.assertNotIn("use super::*;", prod)
        self.assertNotIn("mod tests;", prod)

    def test_file_without_header_is_not_a_child(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "mod part;\nfn kept() {}\n")
        self._write(root, "src/foo/part.rs", "fn stray() {}\n")
        self.assertEqual(
            splitsources.read("src/foo.rs"), "mod part;\nfn kept() {}\n"
        )
        self.assertIsNone(splitsources.header_parent_at(root, "src/foo/part.rs"))

    def test_sibling_root_children_are_excluded(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "fn foo() {}\n")
        self._write(root, "src/bar.rs", "mod part;\n")
        self._write(
            root, "src/bar/part.rs", self._child("src/bar.rs", "fn bar_part() {}\n")
        )
        full = splitsources.read("src/foo.rs")
        self.assertNotIn("bar_part", full)
        self.assertIn("bar_part", splitsources.read("src/bar.rs"))

    def test_header_chain_two_levels_reads_in_path_order(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "mod b_child;\nmod a_child;\n")
        self._write(
            root, "src/foo/b_child.rs", self._child("src/foo.rs", "mod grand;\n")
        )
        self._write(
            root, "src/foo/a_child.rs", self._child("src/foo.rs", "fn a() {}\n")
        )
        self._write(
            root,
            "src/foo/b_child/grand.rs",
            self._child("src/foo/b_child.rs", "fn g() {}\n"),
        )
        files, _ = splitsources.descendants_of(
            "src/foo.rs", splitsources.scan_dir_at(root, "src")
        )
        self.assertEqual(
            files,
            [
                "src/foo.rs",
                "src/foo/a_child.rs",
                "src/foo/b_child.rs",
                "src/foo/b_child/grand.rs",
            ],
        )
        full = splitsources.read("src/foo.rs")
        self.assertIn("fn a() {}", full)
        self.assertIn("fn g() {}", full)

    def test_header_cycle_terminates(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "fn root() {}\n")
        self._write(
            root, "src/foo/a.rs", self._child("src/foo/b.rs", "fn a() {}\n")
        )
        self._write(
            root, "src/foo/b.rs", self._child("src/foo/a.rs", "fn b() {}\n")
        )
        files, _ = splitsources.descendants_of(
            "src/foo/a.rs", splitsources.scan_dir_at(root, "src/foo")
        )
        self.assertEqual(files, ["src/foo/a.rs", "src/foo/b.rs"])

    def test_production_excludes_deep_test_grandchild(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "mod part;\n")
        self._write(
            root,
            "src/foo/part.rs",
            self._child("src/foo.rs", "fn part() {}\n\n#[cfg(test)]\nmod part_tests;\n"),
        )
        self._write(
            root,
            "src/foo/part/part_tests.rs",
            self._child("src/foo/part.rs", "#[test]\nfn deep_test() {}\n"),
        )
        prod = splitsources.production("src/foo.rs")
        self.assertIn("fn part() {}", prod)
        self.assertNotIn("deep_test", prod)
        self.assertIn("deep_test", splitsources.read("src/foo.rs"))

    def test_scan_ignores_symlinked_trees(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "fn foo() {}\n")
        self._write(
            root, "src/real/part.rs", self._child("src/foo.rs", "fn part() {}\n")
        )
        (root / "src/linked").symlink_to(root / "src/real")
        self.assertEqual(
            splitsources.scan_dir_at(root, "src"),
            [("src/real/part.rs", "src/foo.rs")],
        )

    def test_scan_skips_build_and_vcs_dirs(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "fn foo() {}\n")
        self._write(
            root, "target/debug/part.rs", self._child("src/foo.rs", "fn part() {}\n")
        )
        self._write(
            root, ".git/part.rs", self._child("src/foo.rs", "fn part() {}\n")
        )
        self.assertEqual(splitsources.scan_dir_at(root, ""), [])

    def test_real_tree_headers_name_existing_files(self):
        # Every parent header in the real tree names an existing file
        # (vacuous before the first split; declaration is pinned by the
        # Rust twin of this test, which owns the module parser).
        for file, parent in splitsources.scan_dir_at(ROOT, ""):
            self.assertTrue(
                (ROOT / parent).is_file(), f"{file} claims missing {parent}"
            )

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
        self._make_root()
        with self.assertRaises(FileNotFoundError) as ctx:
            splitsources.production("src/no_such_file.rs")
        self.assertIn("src/no_such_file.rs", str(ctx.exception))

    def test_read_with_undeclared_header_child_is_a_typed_error(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "fn root() {}\n")
        self._write(
            root, "src/foo/orphan.rs", self._child("src/foo.rs", "fn orphan() {}\n")
        )
        splitsources._reset_for_tests()
        with self.assertRaises(splitsources.ChildGraphError) as ctx:
            splitsources.read("src/foo.rs")
        self.assertEqual(ctx.exception.kind, "undeclared_child")
        self.assertIn("src/foo/orphan.rs", ctx.exception.detail)

    def test_read_with_a_declared_but_missing_child_is_a_typed_error(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "mod missing;\nfn root() {}\n")
        splitsources._reset_for_tests()
        with self.assertRaises(splitsources.ChildGraphError) as ctx:
            splitsources.read("src/foo.rs")
        self.assertEqual(ctx.exception.kind, "missing_child")
        self.assertIn("missing", ctx.exception.detail)

    def test_read_with_an_unresolvable_path_is_a_typed_error(self):
        root = self._make_root()
        self._write(
            root,
            "src/foo.rs",
            '#[path = "foo/nowhere.rs"]\nmod lost;\nfn root() {}\n',
        )
        splitsources._reset_for_tests()
        with self.assertRaises(splitsources.ChildGraphError) as ctx:
            splitsources.read("src/foo.rs")
        self.assertEqual(ctx.exception.kind, "unresolvable_path")
        self.assertIn("nowhere", ctx.exception.detail)

    def test_production_with_a_declared_but_missing_child_is_a_typed_error(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "mod missing;\nfn root() {}\n")
        splitsources._reset_for_tests()
        with self.assertRaises(splitsources.ChildGraphError) as ctx:
            splitsources.production("src/foo.rs")
        self.assertEqual(ctx.exception.kind, "missing_child")

    def test_production_with_an_undeclared_header_child_is_a_typed_error(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "fn root() {}\n")
        self._write(
            root, "src/foo/orphan.rs", self._child("src/foo.rs", "fn orphan() {}\n")
        )
        splitsources._reset_for_tests()
        with self.assertRaises(splitsources.ChildGraphError) as ctx:
            splitsources.production("src/foo.rs")
        self.assertEqual(ctx.exception.kind, "undeclared_child")
        self.assertIn("src/foo/orphan.rs", ctx.exception.detail)

    def test_production_with_an_unresolvable_path_is_a_typed_error(self):
        root = self._make_root()
        self._write(
            root,
            "src/foo.rs",
            '#[path = "foo/nowhere.rs"]\nmod lost;\nfn root() {}\n',
        )
        splitsources._reset_for_tests()
        with self.assertRaises(splitsources.ChildGraphError) as ctx:
            splitsources.production("src/foo.rs")
        self.assertEqual(ctx.exception.kind, "unresolvable_path")
        self.assertIn("nowhere", ctx.exception.detail)

    def test_validate_child_graph_lists_files_or_typed_errors(self):
        root = self._make_root()
        self._write(root, "src/foo.rs", "mod part;\nfn root() {}\n")
        self._write(
            root, "src/foo/part.rs", self._child("src/foo.rs", "fn part() {}\n")
        )
        splitsources._reset_for_tests()
        self.assertEqual(
            splitsources.validate_child_graph("src/foo.rs"),
            ["src/foo.rs", "src/foo/part.rs"],
        )
        self._write(root, "src/bad.rs", "mod missing;\nfn root() {}\n")
        splitsources._reset_for_tests()
        with self.assertRaises(splitsources.ChildGraphError) as ctx:
            splitsources.validate_child_graph("src/bad.rs")
        self.assertEqual(ctx.exception.kind, "missing_child")


class ToolCostTests(unittest.TestCase):
    """The query tool must never cold-build the product library.

    A test target of the root package compiles the whole p11scope
    library and every dev-dependency before the first query (a cold
    worktree exceeded the 600 s tool timeout). The tool is a detached
    crate that builds syn and serde only.
    """

    MANIFEST = ROOT / "crates" / "devtools" / "split-tool" / "Cargo.toml"

    def setUp(self):
        splitsources._reset_for_tests()
        self.addCleanup(splitsources._reset_for_tests)

    def test_command_runs_the_detached_manifest_only(self):
        seen = {}

        def fake_run(command, **kwargs):
            seen["command"] = command
            return subprocess.CompletedProcess(
                command, 0, stdout=b"SPLIT-TOOL 2\nok", stderr=b"")

        with mock.patch.object(splitsources.subprocess, "run", fake_run):
            self.assertEqual(splitsources._run_rust_tool("read", "src/x.rs", None), "ok")
        command = seen["command"]
        self.assertEqual(command[0], str(ROOT / "scripts" / "cargo.sh"))
        self.assertEqual(command[1:3], ["+" + (ROOT / ".release-rust-version").read_text(encoding="utf-8").strip(), "run"])
        self.assertIn("--locked", command)
        index = command.index("--manifest-path")
        self.assertEqual(command[index + 1], str(self.MANIFEST))
        for forbidden in ("test", "--test", "--workspace", "-p", "--package"):
            self.assertNotIn(forbidden, command)

    def test_detached_binary_refuses_an_unset_source_root(self):
        env = {k: v for k, v in os.environ.items() if k != "P11SCOPE_SOURCE_ROOT"}
        env.update(P11SCOPE_SPLIT_TOOL_OP="validate", P11SCOPE_SPLIT_TOOL_PATH="src/caps.rs")
        built = subprocess.run(
            [str(ROOT / "scripts" / "cargo.sh"), "+" + (ROOT / ".release-rust-version").read_text(encoding="utf-8").strip(), "run", "--locked", "--quiet",
             "--manifest-path", str(self.MANIFEST)],
            env=env, capture_output=True, timeout=600)
        self.assertNotEqual(built.returncode, 0)
        self.assertEqual(built.stdout, b"")
        self.assertIn(b"P11SCOPE_SOURCE_ROOT", built.stderr)

    def test_tool_manifest_is_detached_and_library_free(self):
        manifest = tomllib.loads(self.MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(manifest["workspace"], {})
        self.assertEqual(manifest["package"]["name"], "p11scope-split-tool")
        self.assertEqual(
            sorted(manifest["dependencies"]),
            ["proc-macro2", "serde", "serde_json", "syn"])
        for name, spec in manifest["dependencies"].items():
            version = spec if isinstance(spec, str) else spec["version"]
            self.assertTrue(version.startswith("="), f"{name} must pin an exact version")
            self.assertFalse(isinstance(spec, dict) and "path" in spec, name)
        self.assertEqual([b["name"] for b in manifest["bin"]], ["split-tool"])
        self.assertTrue((self.MANIFEST.parent / "Cargo.lock").is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)
