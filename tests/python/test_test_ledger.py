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
import os
import runpy
import shutil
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


def make_ledger(entries, commit="abc123", dirty=False, dirty_files=None):
    """entries: list of (target, name, ignored)."""
    targets = {}
    for target, name, ignored in entries:
        targets.setdefault(target, []).append({"name": name, "ignored": ignored})
    return {
        "schema": LEDGER_SCHEMA,
        "commit": commit,
        "dirty": dirty,
        "dirty_files": [] if dirty_files is None else dirty_files,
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
            strict = load_script()["strict_loads"]
            verdict = strict(proc.stdout, "compare verdict") \
                if proc.stdout.strip() else {}
        except Exception:
            # Unparseable verdict: keep the raw output for the assertion.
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
        head = {"schema": LEDGER_SCHEMA, "commit": "x", "dirty": False, "dirty_files": [],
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
        head = {"schema": LEDGER_SCHEMA, "commit": "x", "dirty": False, "dirty_files": [],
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
        head = {"schema": LEDGER_SCHEMA, "commit": "x", "dirty": False, "dirty_files": [],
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
        base = {"schema": LEDGER_SCHEMA, "commit": "x", "dirty": False, "dirty_files": [],
                "targets": {"t-empty": []}}
        head = make_ledger([])
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0)
        self.assertEqual(verdict.get("missing_targets"), ["t-empty"])

    def test_new_target_fails(self):
        base = make_ledger([])
        head = {"schema": LEDGER_SCHEMA, "commit": "x", "dirty": False, "dirty_files": [],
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


def run_compare_raw(base_text, head_text, rename_text=None):
    """Compare with raw file bytes (for duplicate-key fixtures)."""
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        base_path = tmpdir / "base.json"
        head_path = tmpdir / "head.json"
        base_path.write_text(base_text, encoding="utf-8")
        head_path.write_text(head_text, encoding="utf-8")
        argv = [sys.executable, "-I", str(SCRIPT), "compare",
               "--base", str(base_path), "--head", str(head_path)]
        if rename_text is not None:
            map_path = tmpdir / "rename.json"
            map_path.write_text(rename_text, encoding="utf-8")
            argv += ["--rename-map", str(map_path)]
        proc = subprocess.run(
            argv, capture_output=True, text=True, cwd=str(ROOT))
        try:
            strict = load_script()["strict_loads"]
            verdict = strict(proc.stdout, "compare verdict") \
                if proc.stdout.strip() else {}
        except Exception:
            verdict = {"_raw_stdout": proc.stdout, "_stderr": proc.stderr}
        return proc.returncode, verdict


class StrictJsonTests(unittest.TestCase):
    def test_duplicate_target_key_is_refused(self):
        base = ('{"schema": "p11scope-test-ledger/1", "commit": "x", '
                '"dirty": false, "dirty_files": [], "targets": '
                '{"t": [{"name": "a::gone", "ignored": false}], "t": []}}')
        head = ('{"schema": "p11scope-test-ledger/1", "commit": "x", '
                '"dirty": false, "dirty_files": [], "targets": {"t": []}}')
        rc, verdict = run_compare_raw(base, head)
        self.assertNotEqual(rc, 0, verdict)
        self.assertIn("error", verdict)
        self.assertIn("duplicate key", json.dumps(verdict))

    def test_duplicate_row_key_is_refused(self):
        base = ('{"schema": "p11scope-test-ledger/1", "commit": "x", '
                '"dirty": false, "dirty_files": [], "targets": {"t": ['
                '{"name": "a::t1", "ignored": true, "ignored": false}]}}')
        head = ('{"schema": "p11scope-test-ledger/1", "commit": "x", '
                '"dirty": false, "dirty_files": [], "targets": {"t": ['
                '{"name": "a::t1", "ignored": false}]}}')
        rc, verdict = run_compare_raw(base, head)
        self.assertNotEqual(rc, 0, verdict)
        self.assertIn("error", verdict)

    def test_duplicate_rename_key_is_refused(self):
        base = make_ledger([])
        head = make_ledger([])
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            base_path = tmpdir / "base.json"
            head_path = tmpdir / "head.json"
            write_json(base_path, base)
            write_json(head_path, head)
            map_path = tmpdir / "rename.json"
            map_path.write_text(
                '{"schema": "p11scope-rename-map/1", '
                '"ledger_renames": [], "ledger_renames": []}',
                encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-I", str(SCRIPT), "compare",
                 "--base", str(base_path), "--head", str(head_path),
                 "--rename-map", str(map_path)],
                capture_output=True, text=True, cwd=str(ROOT))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("duplicate key", proc.stdout)

    def test_no_unhooked_json_loads(self):
        """AST guard: every json.loads/load in this lane passes
        object_pairs_hook. json.dumps needs none."""
        import ast
        for path in (SCRIPT, Path(__file__)):
            tree = ast.parse(
                Path(path).read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if not (isinstance(func, ast.Attribute)
                        and isinstance(func.value, ast.Name)
                        and func.value.id == "json"
                        and func.attr in ("loads", "load")):
                    continue
                hooks = [kw for kw in node.keywords
                         if kw.arg == "object_pairs_hook"]
                self.assertEqual(
                    len(hooks), 1,
                    f"{path}:{node.lineno}: json.{func.attr} without "
                    "object_pairs_hook")


def make_git_repo():
    """A temp dir with git init + identity; caller cleans up."""
    tmpdir = Path(tempfile.mkdtemp())
    env = {"GIT_CONFIG_NOSYSTEM": "1", "HOME": str(tmpdir)}
    subprocess.run(["git", "init", "-q"], cwd=tmpdir, check=True, env={
        **dict(os.environ), **env})
    subprocess.run(["git", "config", "user.email", "t@t"],
                   cwd=tmpdir, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=tmpdir, check=True)
    subprocess.run(["git", "config", "commit.gpgsign", "false"],
                   cwd=tmpdir, check=True)
    return tmpdir


class ProvenanceTests(unittest.TestCase):
    def test_clean_tree_reports_no_dirt(self):
        mod = load_script()
        tmpdir = make_git_repo()
        try:
            (tmpdir / "f.txt").write_text("x", encoding="utf-8")
            subprocess.run(["git", "add", "f.txt"], cwd=tmpdir, check=True)
            subprocess.run(["git", "commit", "-qm", "x"], cwd=tmpdir, check=True)
            old = Path.cwd()
            try:
                os.chdir(tmpdir)
                head, _top, dirty = mod["git_worktree_status"]()
            finally:
                os.chdir(old)
            self.assertEqual(len(head), 40)
            self.assertEqual(dirty, [])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_modified_tracked_file_is_dirt(self):
        mod = load_script()
        tmpdir = make_git_repo()
        try:
            (tmpdir / "f.txt").write_text("x", encoding="utf-8")
            subprocess.run(["git", "add", "f.txt"], cwd=tmpdir, check=True)
            subprocess.run(["git", "commit", "-qm", "x"], cwd=tmpdir, check=True)
            (tmpdir / "f.txt").write_text("y", encoding="utf-8")
            old = Path.cwd()
            try:
                os.chdir(tmpdir)
                _head, _top, dirty = mod["git_worktree_status"]()
            finally:
                os.chdir(old)
            self.assertEqual(len(dirty), 1)
            self.assertIn("f.txt", dirty[0])
            with self.assertRaises(mod["LedgerError"]):
                mod["refuse_dirty"](dirty, False, "before building")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_untracked_file_is_dirt(self):
        mod = load_script()
        tmpdir = make_git_repo()
        try:
            (tmpdir / "f.txt").write_text("x", encoding="utf-8")
            subprocess.run(["git", "add", "f.txt"], cwd=tmpdir, check=True)
            subprocess.run(["git", "commit", "-qm", "x"], cwd=tmpdir, check=True)
            (tmpdir / "new_test.rs").write_text("x", encoding="utf-8")
            old = Path.cwd()
            try:
                os.chdir(tmpdir)
                _head, _top, dirty = mod["git_worktree_status"]()
            finally:
                os.chdir(old)
            self.assertEqual(len(dirty), 1)
            self.assertIn("new_test.rs", dirty[0])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_dirty_base_is_refused(self):
        base = make_ledger([], dirty=True, dirty_files=[" M f.txt"])
        head = make_ledger([])
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0, verdict)
        self.assertIn("error", verdict)

    def test_dirty_head_is_allowed(self):
        base = make_ledger([])
        head = make_ledger([], dirty=True, dirty_files=["?? new.rs"])
        rc, verdict = run_compare(base, head)
        self.assertEqual(rc, 0, verdict)

    def test_missing_provenance_is_refused(self):
        base = {"schema": LEDGER_SCHEMA, "commit": "x", "targets": {}}
        head = make_ledger([])
        rc, verdict = run_compare(base, head)
        self.assertNotEqual(rc, 0, verdict)
        self.assertIn("error", verdict)


class MetadataTests(unittest.TestCase):
    def test_package_names_come_from_tables(self):
        mod = load_script()
        text = ('{"packages": ['
                '{"id": "path+file:///r#p11scope@0.7.2", "name": "p11scope"},'
                '{"id": "path+file:///r/crates/x#x@0.0.0", "name": "x"}]}')
        names = mod["package_names_from_metadata"](text)
        self.assertEqual(names, {
            "path+file:///r#p11scope@0.7.2": "p11scope",
            "path+file:///r/crates/x#x@0.0.0": "x"})

    def test_unknown_package_id_is_refused(self):
        mod = load_script()
        line = ('{"reason": "compiler-artifact", "package_id": "nope", '
                '"target": {"kind": ["lib"], "name": "q"}, '
                '"profile": {"test": true}, "executable": "/bin/false"}')
        with self.assertRaises(mod["LedgerError"]):
            mod["executables_from_json"](line, {})

    def test_executables_resolve_through_map(self):
        mod = load_script()
        line = ('{"reason": "compiler-artifact", '
                '"package_id": "path+file:///r#p11scope@0.7.2", '
                '"target": {"kind": ["test"], "name": "suite"}, '
                '"profile": {"test": true}, "executable": "/exe"}')
        found = mod["executables_from_json"](
            line, {"path+file:///r#p11scope@0.7.2": "p11scope"})
        self.assertEqual(found, [("p11scope", "p11scope::suite", "/exe")])


if __name__ == "__main__":
    unittest.main()
