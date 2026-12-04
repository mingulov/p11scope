#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Unit tests for `scripts/dev/reader-swap-check.py` (fix 1).

Covers the review findings directly: indirect helper swaps are red when
any reached reader stays (finding #3, artifact `read` shape), named
item-span cuts are inventoried (finding #4, engine_tests shape), and
whitespace/multiline `include_str!` spellings plus unparseable
invocations are handled fail-closed (finding #6).
"""

import importlib.util
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "reader_swap_check", ROOT / "scripts/dev/reader-swap-check.py"
)
rsc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rsc)


class IndirectReaderTests(unittest.TestCase):
    def test_stay_reader_through_helper_is_red(self):
        # Finding #3 shape: generic `read(path)` swapped to the helper
        # while `crates/ebpf/src/main.rs` callers stay.
        inventory = [
            ("tests/artifact_contracts.rs", 1, "rs_literal", "src/attach.rs", "swap", ""),
            ("tests/artifact_contracts.rs", 2, "rs_literal", "crates/ebpf/src/main.rs", "stay", ""),
        ]
        content = (
            'fn read(path: &str) -> String {\n'
            '    split_sources::read(path).to_owned()\n'
            '}\n'
            'fn a() { let x = read("src/attach.rs"); }\n'
            'fn b() { let y = read("crates/ebpf/src/main.rs"); }\n'
        )
        # Drive the pure pieces: helper call detected, callers resolved.
        self.assertEqual(
            rsc._split_call_first_arg('    split_sources::read(path).to_owned()'),
            ("other", "path"),
        )
        callers = rsc._call_first_args(content, "read", "rs")
        by_line = {line: (kind, value) for line, kind, value in callers}
        self.assertEqual(by_line[4], ("literal", "src/attach.rs"))
        self.assertEqual(by_line[5], ("literal", "crates/ebpf/src/main.rs"))
        decisions = {(p, t): {d} for (p, _, _, t, d, _) in inventory}
        stays = [
            target for (_, target) in
            [(v, v) for (_, k, v) in callers if k == "literal"]
            if "stay" in decisions.get(("tests/artifact_contracts.rs", target), set())
        ]
        self.assertEqual(stays, ["crates/ebpf/src/main.rs"])

    def test_all_swapped_callers_are_green(self):
        # The skip_reason helper shape: variable-derived path, but every
        # resolved caller target is swapped.
        content = (
            'RENDER_RS = ROOT / "src" / "render.rs"\n'
            'RUN_RS = ROOT / "src" / "run.rs"\n'
            'def producer_constant_from(path, name):\n'
            '    text = splitsources.read(str(Path(path).relative_to(ROOT)))\n'
            'def a():\n'
            '    return producer_constant_from(RENDER_RS, name)\n'
            'def b():\n'
            '    return producer_constant_from(RUN_RS, name)\n'
        )
        callers = rsc._call_first_args(content, "producer_constant_from", "py")
        resolved = []
        for _, kind, value in callers:
            self.assertEqual(kind, "var")
            target = rsc._resolve_py_var(content, value)
            self.assertIsNotNone(target)
            resolved.append(target)
        self.assertEqual(resolved, ["src/render.rs", "src/run.rs"])


class NamedItemScanTests(unittest.TestCase):
    def test_named_item_span_cut_is_inventoried(self):
        # Finding #4 shape: engine_tests.rs:891-904 style named boundaries.
        content = (
            'fn test_body() {\n'
            '    let run = include_str!("run.rs");\n'
            '    let profile = run.split_once("fn capture_profile(").unwrap().1;\n'
            '    let profile = profile.split_once("fn capture_trace(").unwrap().0;\n'
            '}\n'
        )
        rows = [row for row in rsc._scan_rust_file(content) if row[1] == "item_cut"]
        targets = sorted(row[2] for row in rows)
        self.assertIn("fn capture_profile(", targets)
        self.assertIn("fn capture_trace(", targets)

    def test_mod_marker_is_not_an_item_cut(self):
        content = 'let p = source.split_once("#[cfg(test)]\\nmod tests").unwrap().0;\n'
        rows = [row for row in rsc._scan_rust_file(content) if row[1] == "item_cut"]
        self.assertEqual(rows, [])
        mod_rows = [row for row in rsc._scan_rust_file(content) if row[1] == "mod_tests_cut"]
        self.assertEqual(len(mod_rows), 1)


class IncludeSpellingTests(unittest.TestCase):
    def test_whitespace_and_multiline_spellings_counted(self):
        content = (
            'fn a() { let x = include_str!("a.rs"); }\n'
            'fn b() { let x = include_str!(  "b.rs"  ); }\n'
            'fn c() { let x = include_str!(\n    "c.rs"\n); }\n'
        )
        include_rows = sorted(
            (line, target) for (line, form, target) in rsc._scan_rust_file(content)
            if form == "include_str_rs" and target
        )
        self.assertEqual(
            include_rows, [(1, "a.rs"), (2, "b.rs"), (4, "c.rs")]
        )

    def test_unparseable_include_yields_empty_target_row(self):
        content = 'fn a() { let x = include_str!(concat!("a", ".rs")); }\n'
        rows = [
            row for row in rsc._scan_rust_file(content) if row[1] == "include_str_rs"
        ]
        self.assertEqual(rows, [(1, "include_str_rs", "")])


class CarveOutTests(unittest.TestCase):
    def test_pin_maintenance_accepts_exact_literals_only(self):
        # The mandated scripts/lib/ pin update: exactly two literals.
        self.assertTrue(
            rsc._is_pin_maintenance("tests/artifact_contracts.rs", '            "lib",')
        )
        self.assertTrue(
            rsc._is_pin_maintenance("tests/artifact_contracts.rs", '            "scripts/lib",')
        )
        # Near misses stay red: wrong file, wrong literal, wrong punctuation.
        self.assertFalse(
            rsc._is_pin_maintenance("tests/architecture_guards.rs", '            "lib",')
        )
        self.assertFalse(
            rsc._is_pin_maintenance("tests/artifact_contracts.rs", '            "evil",')
        )
        self.assertFalse(
            rsc._is_pin_maintenance("tests/artifact_contracts.rs", '            "lib"')
        )
        self.assertFalse(
            rsc._is_pin_maintenance("tests/artifact_contracts.rs", '            "lib" ,')
        )
        self.assertFalse(
            rsc._is_pin_maintenance("tests/artifact_contracts.rs", '            lib,')
        )

    def _recipe(self, manifest="a" * 64, lock="b" * 64, payload="c" * 64):
        return {
            "schema_version": 1,
            "workspaces": {
                "Cargo.toml": {"manifest_sha256": manifest, "lock_sha256": lock},
                "crates/ebpf/Cargo.toml": {
                    "manifest_sha256": "d" * 64,
                    "lock_sha256": "e" * 64,
                },
            },
            "preparation": {
                "sources_manifest_sha256": "f" * 64,
                "package_recipes": {"demo": "0" * 64},
            },
            "nightly": {"toolchain": "nightly-2026-05-20"},
            "shared_git": None,
            "payload_tree_sha256": payload,
        }

    def test_recipe_diff_accepts_workspace_digests_only(self):
        old = self._recipe()
        new = self._recipe(manifest="1" * 64, lock="2" * 64)
        self.assertTrue(rsc._recipe_diff_is_workspace_digests_only(old, new))

    def test_recipe_diff_rejects_anything_else(self):
        old = self._recipe()
        # Identical sides are not a digest update.
        self.assertFalse(rsc._recipe_diff_is_workspace_digests_only(old, self._recipe()))
        # A payload digest change is outside the carve-out.
        self.assertFalse(
            rsc._recipe_diff_is_workspace_digests_only(old, self._recipe(payload="3" * 64))
        )
        # An eBPF digest change is outside the carve-out.
        other = self._recipe()
        other["workspaces"]["crates/ebpf/Cargo.toml"]["lock_sha256"] = "4" * 64
        self.assertFalse(rsc._recipe_diff_is_workspace_digests_only(old, other))
        # Non-SHA-256 digests are rejected.
        self.assertFalse(
            rsc._recipe_diff_is_workspace_digests_only(old, self._recipe(manifest="zz"))
        )
        self.assertFalse(
            rsc._recipe_diff_is_workspace_digests_only(old, self._recipe(lock="B" * 64))
        )
        # Non-dict sides and key-set changes are rejected.
        self.assertFalse(rsc._recipe_diff_is_workspace_digests_only([], self._recipe()))
        self.assertFalse(rsc._recipe_diff_is_workspace_digests_only(old, []))
        dropped = self._recipe()
        del dropped["shared_git"]
        self.assertFalse(rsc._recipe_diff_is_workspace_digests_only(old, dropped))


if __name__ == "__main__":
    unittest.main(verbosity=2)
