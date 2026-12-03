# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Tests for scripts/dev/test-ledger.py (v0.7.3 baseline ledger, M0.1).

The ledger records every test name per cargo target with its ignored flag,
collected from `cargo test ... -- --list --format terse`. `compare` checks
two ledgers for equality through an optional rename map (bijection) and an
optional removed-names file (exact match). It prints typed JSON and exits 0
only when missing, added and ignored-set differences are all empty.

These tests use synthetic ledgers and fake --list output only; they never
invoke cargo, so the suite stays fast and standalone.

Run: python3 -I tests/python/test_test_ledger.py -v
"""

import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "dev" / "test-ledger.py"

LEDGER_SCHEMA = "p11scope-test-ledger/1"
COMPARE_SCHEMA = "p11scope-test-ledger-compare/2"
RENAME_SCHEMA = "p11scope-rename-map/1"


def rename_map(rows):
    """Shared rename-map document with ledger_renames rows."""
    return {"schema": RENAME_SCHEMA, "ledger_renames": rows}


def rename_row(target, old_name, new_target, new_name):
    return {"target": target, "old_name": old_name,
            "new_target": new_target, "new_name": new_name}


def load_script():
    """Load test-ledger.py as a module (fails until the script exists)."""
    return runpy.run_path(str(SCRIPT))


def make_ledger(entries, commit="abc123"):
    """entries: list of (target, name, ignored)."""
    targets = {}
    for target, name, ignored in entries:
        targets.setdefault(target, []).append({"name": name, "ignored": ignored})
    return {
        "schema": LEDGER_SCHEMA,
        "commit": commit,
        "targets": targets,
    }


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def run_compare(base, head, rename_map=None, removed=None):
    """Run the script's compare on temp files; return (rc, verdict dict)."""
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        base_path = tmpdir / "base.json"
        head_path = tmpdir / "head.json"
        write_json(base_path, base)
        write_json(head_path, head)
        argv = [
            sys.executable, "-I", str(SCRIPT), "compare",
            "--base", str(base_path), "--head", str(head_path),
        ]
        if rename_map is not None:
            map_path = tmpdir / "rename.json"
            write_json(map_path, rename_map)
            argv += ["--rename-map", str(map_path)]
        if removed is not None:
            removed_path = tmpdir / "removed.txt"
            removed_path.write_text(removed, encoding="utf-8")
            argv += ["--removed", str(removed_path)]
        proc = subprocess.run(
            argv, capture_output=True, text=True, cwd=str(ROOT))
        try:
            verdict = json.loads(proc.stdout) if proc.stdout.strip() else {}
        except json.JSONDecodeError:
            verdict = {"_raw_stdout": proc.stdout, "_stderr": proc.stderr}
        return proc.returncode, verdict


class TerseParserTests(unittest.TestCase):
    def test_accepts_test_lines(self):
        mod = load_script()
        names = mod["parse_terse_list"]("foo: test\nbar::baz: test\n")
        self.assertEqual(names, ["foo", "bar::baz"])

    def test_ignores_benchmark_lines(self):
        mod = load_script()
        names = mod["parse_terse_list"]("fast: benchmark\nfoo: test\n")
        self.assertEqual(names, ["foo"])

    def test_rejects_malformed_line(self):
        mod = load_script()
        with self.assertRaises(mod["LedgerError"]):
            mod["parse_terse_list"]("this is not a list line\n")

    def test_rejects_empty_name(self):
        mod = load_script()
        with self.assertRaises(mod["LedgerError"]):
            mod["parse_terse_list"](": test\n")


class IgnoredUnionTests(unittest.TestCase):
    def test_marks_ignored_from_ignored_list(self):
        mod = load_script()
        rows = mod["merge_listings"](["a", "b"], ["b"])
        self.assertEqual(rows, [
            {"name": "a", "ignored": False},
            {"name": "b", "ignored": True},
        ])

    def test_unions_normal_and_ignored(self):
        mod = load_script()
        rows = mod["merge_listings"](["a"], ["b"])
        self.assertEqual(rows, [
            {"name": "a", "ignored": False},
            {"name": "b", "ignored": True},
        ])

    def test_empty_both_is_empty(self):
        mod = load_script()
        self.assertEqual(mod["merge_listings"]([], []), [])


class CompareTests(unittest.TestCase):
    def test_equal_ledgers_pass(self):
        ledger = make_ledger([
            ("pkg::lib", "a::t1", False),
            ("pkg::lib", "a::t2", True),
            ("pkg::suite", "s::t1", False),
        ])
        rc, verdict = run_compare(ledger, ledger)
        self.assertEqual(rc, 0, verdict)
        self.assertEqual(verdict.get("schema"), COMPARE_SCHEMA)
        self.assertEqual(verdict.get("missing"), [])
        self.assertEqual(verdict.get("added"), [])
        self.assertEqual(verdict.get("ignored_changed"), [])
        self.assertEqual(verdict.get("renamed"), 0)

    def test_missing_name_fails_and_is_named(self):
        base = make_ledger([("pkg::lib", "a::gone", False)])
        head = make_ledger([])
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0)
        self.assertEqual(
            verdict.get("missing"),
            [{"target": "pkg::lib", "name": "a::gone"}])

    def test_added_name_fails_and_is_named(self):
        base = make_ledger([])
        head = make_ledger([("pkg::lib", "a::new", False)])
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0)
        self.assertEqual(
            verdict.get("added"),
            [{"target": "pkg::lib", "name": "a::new"}])

    def test_ignore_flip_fails_and_is_named(self):
        base = make_ledger([("pkg::lib", "a::t1", False)])
        head = make_ledger([("pkg::lib", "a::t1", True)])
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0)
        changed = verdict.get("ignored_changed")
        self.assertEqual(len(changed), 1)
        self.assertEqual(changed[0]["target"], "pkg::lib")
        self.assertEqual(changed[0]["name"], "a::t1")
        self.assertFalse(changed[0]["base_ignored"])
        self.assertTrue(changed[0]["head_ignored"])

    def test_rename_map_passes(self):
        base = make_ledger([("pkg::lib", "old::t1", False)])
        head = make_ledger([("pkg::lib", "new::t1", False)])
        rename = rename_map([
            rename_row("pkg::lib", "old::t1", "pkg::lib", "new::t1")])
        rc, verdict = run_compare(base, head, rename_map=rename)
        self.assertEqual(rc, 0, verdict)
        self.assertEqual(verdict.get("renamed"), 1)
        self.assertEqual(verdict.get("missing"), [])
        self.assertEqual(verdict.get("added"), [])

    def test_cross_target_rename_passes(self):
        base = make_ledger([("pkg::lib", "a::t1", False),
                            ("pkg::lib", "l::keep", False),
                            ("pkg::suite", "s::keep", False)])
        head = make_ledger([("pkg::lib", "l::keep", False),
                            ("pkg::suite", "a::t1", False),
                            ("pkg::suite", "s::keep", False)])
        rename = rename_map([
            rename_row("pkg::lib", "a::t1", "pkg::suite", "a::t1")])
        rc, verdict = run_compare(base, head, rename_map=rename)
        self.assertEqual(rc, 0, verdict)
        self.assertEqual(verdict.get("renamed"), 1)

    def test_rename_applies_to_one_duplicate_only(self):
        base = make_ledger([
            ("t1", "same::test", False),
            ("t2", "same::test", False),
        ])
        head = make_ledger([
            ("t1", "same::test", False),
            ("t2", "moved::test", False),
        ])
        rename = rename_map([
            rename_row("t2", "same::test", "t2", "moved::test")])
        rc, verdict = run_compare(base, head, rename_map=rename)
        self.assertEqual(rc, 0, verdict)
        self.assertEqual(verdict.get("renamed"), 1)

    def test_rename_map_duplicate_target_fails(self):
        base = make_ledger([
            ("pkg::lib", "a::t1", False),
            ("pkg::lib", "b::t2", False),
        ])
        head = make_ledger([("pkg::lib", "c::t3", False)])
        rename = rename_map([
            rename_row("pkg::lib", "a::t1", "pkg::lib", "c::t3"),
            rename_row("pkg::lib", "b::t2", "pkg::lib", "c::t3")])
        rc, verdict = run_compare(base, head, rename_map=rename)
        self.assertNotEqual(rc, 0)
        self.assertIn("error", verdict)

    def test_stale_rename_row_fails(self):
        base = make_ledger([])
        head = make_ledger([])
        rename = rename_map([
            rename_row("pkg::lib", "gone::t1", "pkg::lib", "new::t1")])
        rc, verdict = run_compare(base, head, rename_map=rename)
        self.assertNotEqual(rc, 0)
        self.assertIn("error", verdict)

    def test_draft_renames_dict_is_rejected(self):
        base = make_ledger([])
        head = make_ledger([])
        rename = {"schema": RENAME_SCHEMA, "renames": {"a": "b"}}
        rc, verdict = run_compare(base, head, rename_map=rename)
        self.assertNotEqual(rc, 0)
        self.assertIn("error", verdict)

    def test_duplicate_name_fails(self):
        base = make_ledger([
            ("pkg::lib", "a::dup", False),
            ("pkg::lib", "a::dup", False),
        ])
        head = make_ledger([])
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0)
        self.assertIn("error", verdict)

    def test_removed_accepts_exactly(self):
        base = make_ledger([("pkg::lib", "a::gone", False)])
        head = {"schema": LEDGER_SCHEMA, "commit": "x",
                "targets": {"pkg::lib": []}}
        rc, verdict = run_compare(base, head, removed="pkg::lib\ta::gone\n")
        self.assertEqual(rc, 0, verdict)
        self.assertEqual(verdict.get("missing"), [])
        self.assertEqual(verdict.get("removed_accepted"),
                         [{"target": "pkg::lib", "name": "a::gone"}])

    def test_removed_with_extra_entry_fails(self):
        base = make_ledger([])
        head = make_ledger([])
        rc, verdict = run_compare(
            base, head, removed="pkg::lib\ta::never_there\n")
        self.assertNotEqual(rc, 0)
        self.assertIn("a::never_there", json.dumps(verdict))

    def test_missing_not_in_removed_fails(self):
        base = make_ledger([("pkg::lib", "a::gone", False)])
        head = make_ledger([])
        rc, verdict = run_compare(
            base, head, removed="pkg::lib\ta::other\n")
        self.assertNotEqual(rc, 0)

    def test_wrong_target_removal_fails(self):
        base = make_ledger([
            ("t1", "same::test", False),
            ("t2", "same::test", False),
        ])
        head = {"schema": LEDGER_SCHEMA, "commit": "x",
                "targets": {"t1": [{"name": "same::test", "ignored": False}],
                            "t2": []}}
        rc, verdict = run_compare(base, head, removed="t1\tsame::test\n")
        self.assertNotEqual(rc, 0)
        self.assertEqual(
            verdict.get("missing"),
            [{"target": "t2", "name": "same::test"}])
        self.assertEqual(
            verdict.get("removed_unexpected"),
            [{"target": "t1", "name": "same::test"}])

    def test_two_duplicates_need_two_rows(self):
        base = make_ledger([
            ("t1", "same::test", False),
            ("t2", "same::test", False),
        ])
        head = {"schema": LEDGER_SCHEMA, "commit": "x",
                "targets": {"t1": [], "t2": []}}
        one = run_compare(base, head, removed="t1\tsame::test\n")
        self.assertNotEqual(one[0], 0, one[1])
        two = run_compare(
            base, head, removed="t1\tsame::test\nt2\tsame::test\n")
        self.assertEqual(two[0], 0, two[1])
        self.assertEqual(len(two[1].get("removed_accepted")), 2)

    def test_bare_name_removal_is_rejected(self):
        base = make_ledger([("pkg::lib", "a::gone", False)])
        head = make_ledger([])
        rc, verdict = run_compare(base, head, removed="a::gone\n")
        self.assertNotEqual(rc, 0)
        self.assertIn("error", verdict)

    def test_two_missing_rows_print_typed_json(self):
        base = make_ledger([("t", "a::m1", False), ("t", "a::m2", False)])
        head = make_ledger([])
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0)
        self.assertEqual(verdict.get("schema"), COMPARE_SCHEMA)
        self.assertEqual(
            verdict.get("missing"),
            [{"target": "t", "name": "a::m1"},
             {"target": "t", "name": "a::m2"}])

    def test_two_added_rows_print_typed_json(self):
        base = make_ledger([])
        head = make_ledger([("t", "a::n1", False), ("t", "a::n2", False)])
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0)
        self.assertEqual(verdict.get("schema"), COMPARE_SCHEMA)
        self.assertEqual(len(verdict.get("added")), 2)

    def test_two_ignore_flips_print_typed_json(self):
        base = make_ledger([("t", "a::f1", False), ("t", "a::f2", True)])
        head = make_ledger([("t", "a::f1", True), ("t", "a::f2", False)])
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0)
        self.assertEqual(verdict.get("schema"), COMPARE_SCHEMA)
        self.assertEqual(len(verdict.get("ignored_changed")), 2)

    def test_lost_empty_target_fails(self):
        base = {"schema": LEDGER_SCHEMA, "commit": "x",
                "targets": {"t-empty": []}}
        head = make_ledger([])
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0)
        self.assertEqual(verdict.get("missing_targets"), ["t-empty"])

    def test_new_target_fails(self):
        base = make_ledger([])
        head = {"schema": LEDGER_SCHEMA, "commit": "x",
                "targets": {"t-new": []}}
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0)
        self.assertEqual(verdict.get("added_targets"), ["t-new"])

    def test_rejects_unknown_schema(self):
        base = {"schema": "bogus/9", "targets": {}}
        head = make_ledger([])
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0)
        self.assertIn("error", verdict)

    def test_targets_may_be_empty(self):
        base = make_ledger([])
        head = make_ledger([])
        rc, verdict = run_compare(base, head)
        self.assertEqual(rc, 0, verdict)


class ScriptPresenceTests(unittest.TestCase):
    def test_script_exists_and_has_spdx_header(self):
        self.assertTrue(SCRIPT.is_file(), f"{SCRIPT} does not exist")
        first = SCRIPT.read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(first, "# SPDX-License-Identifier: GPL-3.0-or-later")


if __name__ == "__main__":
    unittest.main()
