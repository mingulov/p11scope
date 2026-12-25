#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Contract tests for the typed known-failing ledger gate."""
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources
CHECKER = ROOT / "scripts/check-known-failing.py"
RESULT_ROW = ROOT / "scripts/ci/result_row.py"
SHA = "a" * 40


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def row(**changes):
    value = {
        "path": "tests/python/test_sample.py",
        "test": "Sample.test_x",
        "cell": "X",
        "issues": ["KI-01"],
        "target": "0.7.3",
        "runner": "python-suite",
        "signature": {"cell": "X", "branch": "B"},
        "lane": "lane-x",
        "mode": "always",
        "reason": "provider branch rejects the owned fixture",
        "last_green_sha": SHA,
    }
    value.update(changes)
    return value


def result_identity(item):
    """The identity half of a result entry: exactly one of path or driver."""
    has_driver = "driver" in item
    has_path = "path" in item
    if has_driver == has_path:
        raise AssertionError("result entry must carry exactly one of path or driver")
    if has_driver:
        return {"driver": item["driver"]}
    return {"path": item["path"]}


def result_doc(entries=(), runner="python-suite", host="github", complete=True, selection=None):
    if selection is None:
        selection = [
            {**result_identity(item), "test": item["test"], "invocation": item.get("invocation", [])}
            for item in entries
        ]
    results = []
    for item in entries:
        results.append({
            **result_identity(item), "test": item["test"], "invocation": item.get("invocation", []),
            "state": item.get("state", "failed"), "signature": item.get("signature", {"cell": "X", "branch": "B"}),
        })
    return {
        "schema": "p11scope/known-failing-results/v1",
        "runner": runner,
        "host": host,
        "complete": complete,
        "selection": selection,
        "results": results,
    }


class Fixture:
    def __init__(self, test_case):
        self.temp = tempfile.TemporaryDirectory(prefix="known-failing-test-")
        test_case.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "scripts").mkdir()
        shutil.copy2(ROOT / "scripts/typed-python-suite.py", self.root / "scripts/typed-python-suite.py")
        (self.root / ".github/workflows").mkdir(parents=True)
        (self.root / ".github/workflows/main.yml").write_text("jobs: {}\n", encoding="utf-8")
        (self.root / "docs").mkdir()
        (self.root / "docs/known-limitations.md").write_text("# Known limitations\n", encoding="utf-8")
        (self.root / "tests").mkdir(exist_ok=True)
        write_json(self.root / "tests/ignored-tests.json", {"schema": "p11scope/ignored-tests/v1", "sites": []})
        (self.root / "scripts/run-python-suites.py").write_text("RUN = []\nDRIVEN = []\nEXCLUDED = {}\n", encoding="utf-8")
        (self.root / "scripts/run-privileged-lib-tests.sh").write_text(
            "EXPECTED_FAILURE_TESTS=(\n"
            "discovery::engine::tests::exit_loader_balanced_benign_transaction_needs_no_terminal_truncation\n"
            "inventory::privileged_tests::privileged_identity_kernel_sweep_cell_lp64\n"
            "inventory::privileged_tests::privileged_identity_kernel_multipass_reuse_lp64\n"
            "forced_cells::file_change::privileged_forced_file_change_keeps_the_program_named\n"
            ")\n"
            "KNOWN_FAILING_TYPED_TESTS=(\n"
            ")\n", encoding="utf-8")
        write_json(self.root / "tests/known-failing.json", {"schema": "p11scope/known-failing/v1", "rows": []})

    def registry(self, issues=(("KI-01", True),)):
        entries = ",".join('{"id":"%s","test":%s}' % (issue, str(test).lower()) for issue, test in issues)
        headings = "\n".join(f"### {issue}\nplain explanation\n" for issue, _test in issues)
        (self.root / "docs/known-limitations.md").write_text(
            "# Known limitations\n\n## Known limitations in 0.7.2\n\n"
            "<!-- p11scope-known-issues-v1\n"
            '{"schema":"p11scope/known-issues/v1","issues":[' + entries + "]}\n"
            "-->\n" + headings,
            encoding="utf-8")

    def release_doc(self):
        path = self.root / "docs/releases/v0.7.2.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# p11scope v0.7.2\n", encoding="utf-8")

    def python_suite(self):
        suite = self.root / "tests/python/test_sample.py"
        suite.parent.mkdir(parents=True, exist_ok=True)
        suite.write_text(
            "import unittest\n"
            "class Sample(unittest.TestCase):\n"
            "    def test_x(self): pass\n"
            "    def test_control(self): pass\n"
            "if __name__ == '__main__': unittest.main()\n", encoding="utf-8")
        (self.root / "scripts/run-python-suites.py").write_text(
            "RUN = [('test_sample.py', [])]\nDRIVEN = []\nEXCLUDED = {}\n", encoding="utf-8")

    def shell_cell(self, declarations=True, repeated=False, runner_name="cells.sh", declared="mt-exact"):
        script = self.root / "scripts/ci" / runner_name
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text(
            "#!/bin/sh\nif [ \"$1\" = --list-cells ]; then echo mt-exact; exit 0; fi\nexit 0\n", encoding="utf-8")
        script.chmod(0o755)
        declaration = f" \\n            --expected-failure {declared}" if declarations else ""
        invocation = (
            "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\"" + declaration + " \\n"
            "            --known-failing-results \"$out/kf.json\" \\n"
            f"            --known-failing-runner cell:scripts/ci/{runner_name} \\n"
            "            --known-failing-host github\n"
        )
        body = invocation + (invocation if repeated else "")
        (self.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n" + body,
            encoding="utf-8")

    def rows(self, rows):
        write_json(self.root / "tests/known-failing.json", {"schema": "p11scope/known-failing/v1", "rows": rows})

    def run_checker(self, *extra):
        return subprocess.run([sys.executable, "-I", str(CHECKER), "--root", str(self.root), *extra],
                              capture_output=True, text=True, timeout=45)

    def results_file(self, value):
        path = self.root / "results.json"
        write_json(path, value)
        return path


def fixture(case):
    return Fixture(case)


class StaticValidationTests(unittest.TestCase):
    def assert_bad_row(self, bad_row, needle):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([bad_row])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn(needle, result.stderr)

    def test_empty_preregistry_ledger_passes(self):
        f = fixture(self)
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("pre-registry empty-list window", result.stdout)

    def test_valid_python_row_passes_executable_discovery(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row()])
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_released_tree_without_registry_is_refused(self):
        f = fixture(self)
        f.release_doc()
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the 0.7.2 release needs the typed known-issue registry", result.stderr)

    def test_released_tree_with_all_test_false_registry_and_no_rows_passes(self):
        f = fixture(self)
        f.registry((("KI-01", False), ("KI-02", False)))
        f.release_doc()
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 rows, typed issue registry", result.stdout)

    def test_released_tree_with_test_true_issue_and_no_rows_is_refused(self):
        f = fixture(self)
        f.registry((("KI-01", True),))
        f.release_doc()
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("test=yes issues without rows: KI-01", result.stderr)

    def test_released_tree_with_rows_and_registry_passes(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row()])
        f.release_doc()
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_fedora_host_limited_rows_are_refused_without_a_host_judge(self):
        for hosts in (["fedora"], ["fedora-sm1"], ["github", "fedora-sm1"]):
            with self.subTest(hosts=hosts):
                f = fixture(self)
                f.registry()
                f.python_suite()
                f.rows([row(hosts=hosts)])
                result = f.run_checker()
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertIn("no CI judge", result.stderr)

    def test_github_and_vng_hosts_are_accepted(self):
        for hosts in (["github"], ["github", "vng"]):
            with self.subTest(hosts=hosts):
                f = fixture(self)
                f.registry()
                f.python_suite()
                f.rows([row(hosts=hosts)])
                result = f.run_checker()
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_python_suite_row_without_github_has_no_judge(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row(hosts=["vng"])])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no CI judge", result.stderr)
        self.assertIn("python-suite rows without github", result.stderr)

    def test_strict_browser_runner_is_a_suite_stream(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row(runner="python-suite-strict-browser")])
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_strict_browser_row_without_github_has_no_judge(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row(runner="python-suite-strict-browser", hosts=["vng"])])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no CI judge", result.stderr)
        self.assertIn("python-suite-strict-browser rows without github", result.stderr)

    def test_strict_browser_row_needs_suite_registration(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        other = f.root / "tests/python/test_other.py"
        other.write_text(
            "import unittest\n"
            "class Other(unittest.TestCase):\n"
            "    def test_y(self): pass\n"
            "if __name__ == '__main__': unittest.main()\n", encoding="utf-8")
        f.rows([row(runner="python-suite-strict-browser",
                    path="tests/python/test_other.py", test="Other.test_y")])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("suite invocation is not registered", result.stderr)

    def test_wrong_vocabulary_runner_is_refused(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row(runner="bogus-runner")])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("runner is not in the closed runner vocabulary", result.stderr)

    def host_matrix_fixture(self, rows):
        """Fixture for host-matrix rows (plain data; no driver files needed)."""
        f = fixture(self)
        f.registry()
        f.rows(rows)
        return f

    CELL2_DRIVER = {
        "name": "basic-matrix/cell2",
        "sha256": "abd3fb5238442ffbf52fb7354b51facc733c66ffa7dd3dec5230af90a7cde04c",
    }
    CELL1_DRIVER = {
        "name": "basic-matrix/cell1",
        "sha256": "611a01b703b5e7a35d474d08b611f22f45756983dcc50b618cfc2f238954539c",
    }

    def host_matrix_row(self, **changes):
        value = row(test="cell2", cell="cell2", runner="host-matrix",
                    driver=dict(self.CELL2_DRIVER),
                    signature={"cell": "cell2", "branch": "MISMATCH",
                               "spy_total": 4},
                    hosts=["fedora"], last_green_sha="unknown")
        del value["path"]
        value.update(changes)
        return value

    def test_host_matrix_row_with_fedora_passes(self):
        f = self.host_matrix_fixture([self.host_matrix_row()])
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_host_matrix_fedora_sm1_passes(self):
        f = self.host_matrix_fixture([self.host_matrix_row(hosts=["fedora-sm1"])])
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_host_matrix_cell_must_equal_test(self):
        f = self.host_matrix_fixture([self.host_matrix_row(
            cell="OTHER", signature={"cell": "OTHER", "branch": "MISMATCH"})])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cell must equal the cell id in test for cell and host-matrix runners", result.stderr)

    def test_host_matrix_typo_cell_is_refused(self):
        f = self.host_matrix_fixture([self.host_matrix_row(
            test="cell2-TYPO", cell="cell2-TYPO",
            signature={"cell": "cell2-TYPO", "branch": "MISMATCH"})])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("host-matrix cell id is not in the pinned rehearsal cell list", result.stderr)

    def test_host_matrix_wrong_driver_is_refused(self):
        f = self.host_matrix_fixture([self.host_matrix_row(
            driver=dict(self.CELL1_DRIVER))])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("host-matrix row driver must name its pinned driver", result.stderr)

    def test_host_matrix_wrong_sha_is_refused(self):
        wrong = dict(self.CELL2_DRIVER)
        wrong["sha256"] = self.CELL1_DRIVER["sha256"]
        f = self.host_matrix_fixture([self.host_matrix_row(driver=wrong)])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("host-matrix row driver sha256 must match the pinned rehearsal bytes", result.stderr)

    def test_host_matrix_path_is_refused(self):
        f = self.host_matrix_fixture([self.host_matrix_row(
            path="docs/qualification/release-matrix.md")])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("host-matrix rows must not carry path", result.stderr)

    def test_host_matrix_missing_driver_is_refused(self):
        bad = self.host_matrix_row()
        del bad["driver"]
        f = self.host_matrix_fixture([bad])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("missing required fields: driver", result.stderr)

    def test_host_matrix_malformed_driver_is_refused(self):
        f = self.host_matrix_fixture([self.host_matrix_row(
            driver={"name": "basic-matrix/cell2"})])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("driver must be an object with exactly name and sha256", result.stderr)

    def test_host_matrix_bad_driver_name_is_refused(self):
        driver = dict(self.CELL2_DRIVER)
        driver["name"] = "../evil"
        f = self.host_matrix_fixture([self.host_matrix_row(driver=driver)])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("driver name must be a clean external driver name", result.stderr)

    def test_host_matrix_nonhex_driver_sha_is_refused(self):
        driver = dict(self.CELL2_DRIVER)
        driver["sha256"] = "not-a-digest"
        f = self.host_matrix_fixture([self.host_matrix_row(driver=driver)])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("driver sha256 must be a 64-hex digest of the driver bytes", result.stderr)

    def test_repo_row_driver_is_refused(self):
        self.assert_bad_row(row(driver=dict(self.CELL2_DRIVER)),
                            "only host-matrix rows may carry driver")

    def test_host_matrix_shortlived_cell_is_refused(self):
        f = self.host_matrix_fixture([self.host_matrix_row(
            test="cell6-shortlived", cell="cell6-shortlived",
            signature={"cell": "cell6-shortlived", "branch": "MISMATCH"})])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("host-matrix cell id is not in the pinned rehearsal cell list", result.stderr)

    def test_host_matrix_github_host_is_refused(self):
        f = self.host_matrix_fixture([self.host_matrix_row(hosts=["github"])])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("host-matrix hosts must be a subset of fedora, fedora-sm1",
                      result.stderr)

    def test_host_matrix_missing_hosts_is_refused(self):
        bad = self.host_matrix_row()
        del bad["hosts"]
        f = self.host_matrix_fixture([bad])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("host-matrix rows must name their hosts", result.stderr)

    def test_host_matrix_unknown_last_green_passes_but_bogus_fails(self):
        f = self.host_matrix_fixture([self.host_matrix_row(last_green_sha="bogus")])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("last_green_sha must be a 40-hex commit SHA or unknown", result.stderr)
        g = fixture(self)
        g.registry()
        g.python_suite()
        g.rows([row(last_green_sha="unknown")])
        result = g.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("last_green_sha must be a 40-hex commit SHA", result.stderr)
        self.assertNotIn("or unknown", result.stderr)

    def test_host_matrix_results_judgment_matches_signature(self):
        f = self.host_matrix_fixture([self.host_matrix_row()])
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)
        entries = [{"driver": dict(self.CELL2_DRIVER), "test": "cell2",
                    "state": "failed",
                    "signature": {"cell": "cell2", "branch": "MISMATCH",
                                  "spy_total": 4}}]
        results_path = f.results_file(result_doc(entries, runner="host-matrix", host="fedora"))
        result = f.run_checker("--results", str(results_path))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 expected failures", result.stdout)

    def test_host_matrix_results_path_entries_are_refused(self):
        f = self.host_matrix_fixture([self.host_matrix_row()])
        entries = [{"path": "tests/python/test_sample.py", "test": "cell2",
                    "signature": {"cell": "cell2", "branch": "MISMATCH"}}]
        results_path = f.results_file(result_doc(entries, runner="host-matrix", host="fedora"))
        result = f.run_checker("--results", str(results_path))
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("must have exactly driver/test/invocation", result.stderr)

    def test_host_matrix_results_unknown_driver_is_refused(self):
        f = self.host_matrix_fixture([self.host_matrix_row()])
        entries = [{"driver": {"name": "basic-matrix/cell9", "sha256": "0" * 64},
                    "test": "cell2",
                    "signature": {"cell": "cell2", "branch": "MISMATCH"}}]
        results_path = f.results_file(result_doc(entries, runner="host-matrix", host="fedora"))
        result = f.run_checker("--results", str(results_path))
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("unknown host-matrix driver: basic-matrix/cell9", result.stderr)

    def test_host_matrix_results_wrong_sha_is_refused(self):
        f = self.host_matrix_fixture([self.host_matrix_row()])
        wrong = dict(self.CELL2_DRIVER)
        wrong["sha256"] = self.CELL1_DRIVER["sha256"]
        entries = [{"driver": wrong, "test": "cell2",
                    "signature": {"cell": "cell2", "branch": "MISMATCH"}}]
        results_path = f.results_file(result_doc(entries, runner="host-matrix", host="fedora"))
        result = f.run_checker("--results", str(results_path))
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("host-matrix driver sha256 must match the pinned rehearsal bytes", result.stderr)

    def test_python_suite_judge_host_pins_ci_typed_host(self):
        # The checker hardcodes github as the only python-suite judge host;
        # this pins the CI leg it must move with.
        text = (ROOT / ".github/workflows/ci-scripts.yml").read_text(encoding="utf-8")
        self.assertEqual(text.count("P11SCOPE_KNOWN_FAILING_HOST:"), 1)
        self.assertIn("P11SCOPE_KNOWN_FAILING_HOST: github", text)

    def test_row_expires_once_its_target_release_exists(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row(target="0.7.3")])
        target_doc = f.root / "docs/releases/v0.7.3.md"
        target_doc.parent.mkdir(parents=True, exist_ok=True)
        target_doc.write_text("# p11scope v0.7.3\n", encoding="utf-8")
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("rows expire at their target release", result.stderr)
        target_doc.unlink()
        (f.root / "docs/releases/v9.9.9.md").write_text("# unrelated\n", encoding="utf-8")
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_draft_marked_release_notes_keep_rows_valid(self):
        checker = load_script(CHECKER, "known_failing_checker_draft_marker")
        self.assertEqual(checker.RELEASE_DRAFT_MARKER, "Status: draft (not released)")
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row(target="0.8.0")])
        target_doc = f.root / "docs/releases/v0.8.0.md"
        target_doc.parent.mkdir(parents=True, exist_ok=True)
        target_doc.write_text(
            "# p11scope v0.8.0 (draft notes)\n\nStatus: draft (not released)\n\n## [Unreleased]\n",
            encoding="utf-8")
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_same_notes_without_the_marker_expire_rows(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row(target="0.8.0")])
        target_doc = f.root / "docs/releases/v0.8.0.md"
        target_doc.parent.mkdir(parents=True, exist_ok=True)
        target_doc.write_text(
            "# p11scope v0.8.0 (draft notes)\n\n## [Unreleased]\n", encoding="utf-8")
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("rows expire at their target release", result.stderr)

    def test_undecodable_release_notes_still_expire_rows(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row(target="0.7.3")])
        target_doc = f.root / "docs/releases/v0.7.3.md"
        target_doc.parent.mkdir(parents=True, exist_ok=True)
        target_doc.write_bytes(b"# p11scope v0.7.3\n\xff\n")
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("rows expire at their target release", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_release_notes_lookalikes_still_expire_rows(self):
        lookalikes = {
            "wrong_case": "Status: Draft (not released)",
            "embedded": "Note: Status: draft (not released) for now",
            "bare_word": "this is a draft",
            "trailing_period": "Status: draft (not released).",
        }
        for label, line in lookalikes.items():
            with self.subTest(label):
                f = fixture(self)
                f.registry()
                f.python_suite()
                f.rows([row(target="0.8.0")])
                target_doc = f.root / "docs/releases/v0.8.0.md"
                target_doc.parent.mkdir(parents=True, exist_ok=True)
                target_doc.write_text(f"# p11scope v0.8.0\n\n{line}\n", encoding="utf-8")
                result = f.run_checker()
                self.assertNotEqual(result.returncode, 0, label)
                self.assertIn("rows expire at their target release", result.stderr)

    def test_signature_cell_must_equal_the_row_cell(self):
        self.assert_bad_row(row(signature={"cell": "OTHER", "branch": "B"}), "signature cell must equal")

    def test_nonstring_signature_branch_is_refused_typed(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row(signature={"cell": "X", "branch": []})])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("signature branch must be a typed token string", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_undecodable_suite_registry_fails_registration_typed(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        (f.root / "scripts/run-python-suites.py").write_bytes(b"RUN = [\xff\n")
        f.rows([row()])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("suite invocation is not registered in scripts/run-python-suites.py", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_undecodable_privileged_runner_is_typed_refusal(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        (f.root / "scripts/run-privileged-lib-tests.sh").write_bytes(b"#!/bin/sh\n\xff\n")
        f.rows([row(runner="privileged-lib")])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("privileged-lib runner declaration cannot be read", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_missing_privileged_runner_is_typed_refusal(self):
        checker = load_script(CHECKER, "known_failing_checker_runner_absent")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "scripts").mkdir()
            problems = checker.validate_privileged_runner(
                root, [{"runner": "privileged-lib", "test": "x"}])
            self.assertTrue(any("scripts/run-privileged-lib-tests.sh is missing" in problem
                                for problem in problems))

    def test_missing_suite_registry_fails_registration_typed(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        (f.root / "scripts/run-python-suites.py").unlink()
        f.rows([row()])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("suite invocation is not registered in scripts/run-python-suites.py", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def real_run_entries(self):
        import ast as test_ast
        tree = test_ast.parse((ROOT / "scripts/run-python-suites.py").read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, test_ast.Assign) and any(
                    isinstance(target, test_ast.Name) and target.id == "RUN"
                    for target in node.targets):
                return list(test_ast.literal_eval(node.value))
        self.fail("production registry has no RUN assignment")

    def test_production_registry_registers_a_real_member(self):
        checker = load_script(CHECKER, "known_failing_checker_real_registry")
        member, args = self.real_run_entries()[0]
        registered = {"runner": "python-suite", "path": f"tests/python/{member}",
                      "invocation": list(args)}
        self.assertTrue(checker.python_suite_registered(ROOT, registered))
        self.assertFalse(checker.python_suite_registered(
            ROOT, {"runner": "python-suite", "path": "tests/python/test_does_not_exist.py",
                   "invocation": []}))

    def test_production_registry_end_to_end_reaches_discovery(self):
        member, args = self.real_run_entries()[0]
        f = fixture(self)
        f.registry()
        shutil.copy2(ROOT / "scripts/run-python-suites.py",
                     f.root / "scripts/run-python-suites.py")
        suite = f.root / f"tests/python/{member}"
        suite.parent.mkdir(parents=True, exist_ok=True)
        suite.write_text("import unittest\n", encoding="utf-8")
        f.rows([row(path=f"tests/python/{member}", test="Sample.test_x",
                    invocation=list(args))])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("executable discovery did not find exact test id", result.stderr)
        self.assertNotIn("suite invocation is not registered", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        g = fixture(self)
        g.registry()
        shutil.copy2(ROOT / "scripts/run-python-suites.py",
                     g.root / "scripts/run-python-suites.py")
        ghost = g.root / "tests/python/test_does_not_exist.py"
        ghost.parent.mkdir(parents=True, exist_ok=True)
        ghost.write_text("import unittest\n", encoding="utf-8")
        g.rows([row(path="tests/python/test_does_not_exist.py", test="Sample.test_x")])
        result = g.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("suite invocation is not registered in scripts/run-python-suites.py", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_malformed_registry_entries_refuse_registration(self):
        bodies = (
            "RUN = [123]\n",
            "RUN = [('test_sample.py',)]\n",
            "RUN = [('test_sample.py', 5)]\n",
            "RUN = 'test_sample.py'\n",
            "RUN = [('test_sample.py', [])] + [('test_other.py', [])]\n",
            "DRIVEN = []\n",
            "RUN = [123, ('test_sample.py', [])]\n",
            "RUN = [('test_sample.py', []), 123]\n",
            "RUN = [('a.py', []), 123, ('test_sample.py', [])]\n",
            "RUN = [(123, [])]\n",
            "RUN = [('', [])]\n",
            "RUN = [('test_sample.py', []), ('', [])]\n",
            "RUN = [('test_sample.py', [1])]\n",
            "RUN = [('test_sample.py', []), ('x.py', ['ok', 1])]\n",
        )
        for body in bodies:
            f = fixture(self)
            f.registry()
            f.python_suite()
            (f.root / "scripts/run-python-suites.py").write_text(body, encoding="utf-8")
            f.rows([row()])
            result = f.run_checker()
            self.assertNotEqual(result.returncode, 0, body)
            self.assertIn("suite invocation is not registered in scripts/run-python-suites.py",
                          result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_deeply_nested_registry_refuses_registration(self):
        checker = load_script(CHECKER, "known_failing_checker_deep_run")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "scripts").mkdir()
            (root / "scripts/run-python-suites.py").write_text(
                "RUN = " + "[" * 10000 + "]" * 10000 + "\n", encoding="utf-8")
            self.assertFalse(checker.python_suite_registered(
                root, {"runner": "python-suite", "path": "tests/python/test_sample.py",
                       "invocation": []}))

    def test_privileged_lib_rows_are_refused_until_coverage_counts_xfail(self):
        self.assert_bad_row(row(runner="privileged-lib"), "refused until")

    def test_lane_doc_ki_block_parses_as_the_typed_registry(self):
        text = (ROOT / "docs/testing/known-failing.md").read_text(encoding="utf-8")
        self.assertEqual(1, text.count("```markdown"))
        start = text.index("```markdown\n") + len("```markdown\n")
        block = text[start:text.index("```", start)]
        self.assertIn("<!-- p11scope-known-issues-v1", block)
        f = fixture(self)
        (f.root / "docs/known-limitations.md").write_text(
            "# Known limitations\n\n" + block, encoding="utf-8")
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("typed issue registry", result.stdout)
        f.python_suite()
        f.rows([row(issues=["KI-01"])])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not marked test=yes", result.stderr)

    def test_typed_provenance_is_required(self):
        for field in ("cell", "issues", "reason", "last_green_sha"):
            with self.subTest(field=field):
                bad = row()
                del bad[field]
                self.assert_bad_row(bad, "missing required fields")

    def test_issue_is_a_list_and_duplicate_issues_fail(self):
        bad = row(issues="KI-01")
        self.assert_bad_row(bad, "issues must be a nonempty unique list")
        self.assert_bad_row(row(issues=["KI-01", "KI-01"]), "issues must be a nonempty unique list")

    def test_two_issue_row_passes(self):
        f = fixture(self)
        f.registry((("KI-01", True), ("KI-02", True)))
        f.python_suite()
        f.rows([row(issues=["KI-01", "KI-02"])])
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_signature_accepts_typed_values_only(self):
        self.assert_bad_row(row(signature={"message": "lost track of the object"}), "free-text/log matching")
        self.assert_bad_row(row(signature={"branch": "lost track of the object"}), "stable typed token")
        self.assert_bad_row(row(signature={}), "nonempty object")
        # Nested typed values are valid when every leaf is enum-like.
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row(signature={"cell": "X", "branch": "typed_branch", "nested": {"branches": ["A", "B"], "count": 2, "exact": True}})])
        self.assertEqual(f.run_checker().returncode, 0)

    def test_sha_and_plain_reason_are_validated(self):
        self.assert_bad_row(row(last_green_sha="abc123"), "40-hex")
        self.assert_bad_row(row(reason="bad\nlog text"), "printable plain text")

    def test_unknown_and_not_testyes_issues_fail(self):
        self.assert_bad_row(row(issues=["KI-09"]), "not a named known issue")
        f = fixture(self)
        f.registry((("KI-01", False),))
        f.python_suite()
        f.rows([row()])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not marked test=yes", result.stderr)

    def test_every_testyes_issue_needs_a_row(self):
        f = fixture(self)
        f.registry((("KI-01", True), ("KI-02", True)))
        f.python_suite()
        f.rows([row()])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("test=yes issues without rows: KI-02", result.stderr)

    def test_executable_discovery_rejects_lexically_present_missing_test(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row(test="Sample.test_missing")])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("executable discovery did not find exact test id", result.stderr)

    def test_suite_registration_is_exact(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        (f.root / "scripts/run-python-suites.py").write_text("RUN = []\nDRIVEN = []\nEXCLUDED = {}\n")
        f.rows([row()])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("suite invocation is not registered", result.stderr)

    def test_duplicate_composite_rows_fail(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        first = row()
        second = row(issues=["KI-01"])
        f.rows([first, second])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate row", result.stderr)


class CellDeclarationTests(unittest.TestCase):
    def cell_row(self, runner="cell:scripts/ci/cells.sh"):
        return row(path="scripts/ci/cells.sh", test="mt-exact", cell="mt-exact", runner=runner,
                   signature={"cell": "mt-exact", "branch": "B"})

    def test_valid_cell_row_matches_per_runner_declaration(self):
        f = fixture(self)
        f.registry()
        f.shell_cell()
        f.rows([self.cell_row()])
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_row_needs_no_per_runner_declaration(self):
        f = fixture(self)
        f.registry()
        f.shell_cell(declarations=False)
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n"
            "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
            "--require other-cell"
            " --known-failing-results \"$out/kf.json\""
            " --known-failing-runner cell:scripts/ci/cells.sh"
            " --known-failing-host github\n",
            encoding="utf-8")
        f.rows([self.cell_row()])
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("has no per-runner declaration", result.stderr)

    def test_undeclared_declaration_fails_despite_a_row(self):
        f = fixture(self)
        f.registry()
        f.shell_cell(declared="other-cell")
        f.rows([self.cell_row()])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("undeclared expected cells: other-cell", result.stderr)

    def test_cell_must_equal_test_for_cell_runners(self):
        f = fixture(self)
        f.registry()
        f.shell_cell()
        bad = self.cell_row()
        bad["cell"] = "OTHER"
        bad["signature"] = {"cell": "OTHER", "branch": "B"}
        f.rows([bad])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cell must equal", result.stderr)

    def test_repeated_declarations_compare_require_file_exactly(self):
        f = fixture(self)
        f.shell_cell(declarations=False)
        self.repeated_workflow(f, "--require-file /tmp/inventory-a.txt", "--require-file /tmp/inventory-a.txt")
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.repeated_workflow(f, "--require-file /tmp/inventory-a.txt", "--require-file /tmp/inventory-b.txt")
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("repeated declarations for one runner/results stream differ", result.stderr)

    def test_require_file_alone_is_a_nonempty_selection(self):
        f = fixture(self)
        f.shell_cell(declarations=False)
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n"
            "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
            "--require-file /tmp/dynamic-selection.txt"
            " --known-failing-results \"$out/kf.json\""
            " --known-failing-runner cell:scripts/ci/cells.sh"
            " --known-failing-host github\n",
            encoding="utf-8")
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_undeclared_extra_declaration_fails(self):
        f = fixture(self)
        f.registry()
        f.shell_cell(declared="unlisted-cell")
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("undeclared expected cells", result.stderr)

    def test_runner_script_must_exist(self):
        f = fixture(self)
        f.registry()
        f.shell_cell()
        (f.root / "scripts/ci/cells.sh").unlink()
        f.rows([self.cell_row()])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cell runner script does not exist", result.stderr)

    def test_every_checker_invocation_needs_typed_result_wiring(self):
        f = fixture(self)
        f.registry()
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n"
            "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" --require x\n",
            encoding="utf-8")
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not emit typed known-failing results", result.stderr)

    def test_cell_row_without_workflow_invocation_has_no_judge(self):
        f = fixture(self)
        f.registry()
        f.shell_cell(declarations=False)
        (f.root / ".github/workflows/main.yml").write_text("jobs: {}\n", encoding="utf-8")
        f.rows([self.cell_row()])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("has no CI judge", result.stderr)
        self.assertIn("same --known-failing-runner", result.stderr)

    def test_cell_row_with_incompatible_host_has_no_judge(self):
        f = fixture(self)
        f.registry()
        f.shell_cell()
        bad = self.cell_row()
        bad["hosts"] = ["vng"]
        f.rows([bad])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("has no CI judge", result.stderr)

    def test_cell_row_with_kf_host_wildcard_is_judged(self):
        for host in ("$kf_host", "${kf_host}"):
            with self.subTest(host=host):
                f = fixture(self)
                f.registry()
                f.shell_cell(declarations=False)
                (f.root / ".github/workflows/main.yml").write_text(
                    "jobs:\n  test:\n    steps:\n      - run: |\n"
                    "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
                    "--require mt-exact"
                    " --known-failing-results \"$out/kf.json\""
                    " --known-failing-runner cell:scripts/ci/cells.sh"
                    f" --known-failing-host \"{host}\"\n",
                    encoding="utf-8")
                good = self.cell_row()
                good["hosts"] = ["vng"]
                f.rows([good])
                result = f.run_checker()
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_cell_row_with_wrong_existing_runner_has_no_judge(self):
        f = fixture(self)
        f.registry()
        f.shell_cell()
        other = f.root / "scripts/ci/other.sh"
        other.write_text(
            "#!/bin/sh\nif [ \"$1\" = --list-cells ]; then echo mt-exact; exit 0; fi\nexit 0\n",
            encoding="utf-8")
        other.chmod(0o755)
        f.rows([row(path="scripts/ci/other.sh", test="mt-exact", cell="mt-exact",
                    runner="cell:scripts/ci/other.sh",
                    signature={"cell": "mt-exact", "branch": "B"})])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("has no CI judge", result.stderr)
        self.assertIn("same --known-failing-runner", result.stderr)

    def test_cell_row_with_bogus_stream_host_has_no_judge(self):
        for host in ("bogus-host", "$other"):
            with self.subTest(host=host):
                f = fixture(self)
                f.registry()
                f.shell_cell(declarations=False)
                (f.root / ".github/workflows/main.yml").write_text(
                    "jobs:\n  test:\n    steps:\n      - run: |\n"
                    "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
                    "--require mt-exact"
                    " --known-failing-results \"$out/kf.json\""
                    " --known-failing-runner cell:scripts/ci/cells.sh"
                    f" --known-failing-host {host}\n",
                    encoding="utf-8")
                f.rows([self.cell_row()])
                result = f.run_checker()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("has no CI judge", result.stderr)

    def test_cell_rs_row_without_ignored_entry_is_refused(self):
        f = fixture(self)
        f.registry()
        f.shell_cell()
        (f.root / "tests/run_tree.rs").write_text("// fixture\n", encoding="utf-8")
        f.rows([row(path="tests/run_tree.rs", test="mt-exact", cell="mt-exact",
                    runner="cell:scripts/ci/cells.sh",
                    signature={"cell": "mt-exact", "branch": "B"})])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ignored-tests missing cell=known-failing rows: tests/run_tree.rs:mt-exact",
                      result.stderr)

    def test_ignored_entry_without_cell_rs_row_is_refused(self):
        f = fixture(self)
        f.registry(issues=())
        write_json(f.root / "tests/ignored-tests.json", {
            "schema": "p11scope/ignored-tests/v1",
            "sites": [{"file": "tests/run_tree.rs", "path": "mt-exact",
                       "reason": "fixture entry", "cell": "known-failing"}]})
        f.rows([])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ignored-tests has cell=known-failing entries without rows: tests/run_tree.rs:mt-exact",
                      result.stderr)

    def test_cell_row_path_must_equal_runner_script(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        script = f.root / "scripts/ci/other.sh"
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        script.chmod(0o755)
        bad = row(path="tests/python/test_sample.py", test="mt-exact", cell="mt-exact",
                  runner="cell:scripts/ci/other.sh",
                  signature={"cell": "mt-exact", "branch": "B"})
        f.rows([bad])
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must equal the runner script", result.stderr)
        self.assertIn("has no CI judge", result.stderr)

    def test_cell_rs_path_exception_skips_runner_script_equality(self):
        checker = load_script(CHECKER, "known_failing_checker_rs_exception")
        good = row(path="tests/run_tree.rs", test="mt-exact", cell="mt-exact",
                   runner="cell:scripts/ci/run-run-tree.sh",
                   signature={"cell": "mt-exact", "branch": "B"})
        problems, _ = checker.validate_row(good, 1)
        self.assertFalse([p for p in problems if "must equal the runner script" in p],
                         problems)
        bad = row(path="tests/python/test_sample.py", test="mt-exact", cell="mt-exact",
                  runner="cell:scripts/ci/run-run-tree.sh",
                  signature={"cell": "mt-exact", "branch": "B"})
        problems, _ = checker.validate_row(bad, 1)
        self.assertTrue(any("must equal the runner script" in p for p in problems),
                        problems)


    def repeated_workflow(self, f, first_option, second_option):
        def invocation(option):
            return (
                "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
                + option
                + " --known-failing-results \"$out/kf.json\""
                + " --known-failing-runner cell:scripts/ci/cells.sh"
                + " --known-failing-host github\n"
            )
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n" + invocation(first_option) + invocation(second_option),
            encoding="utf-8")

    def test_repeated_declarations_compare_required_and_nonqualifying_exactly(self):
        for option in ("--require alpha", "--allow-nonqualifying smoke"):
            with self.subTest(option=option):
                f = fixture(self)
                f.shell_cell(declarations=False)
                self.repeated_workflow(f, option, option)
                result = f.run_checker()
                self.assertEqual(result.returncode, 0, result.stderr)
                changed = option.replace("alpha", "beta").replace("smoke", "other-smoke")
                self.repeated_workflow(f, option, changed)
                result = f.run_checker()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("repeated declarations for one runner/results stream differ", result.stderr)


class RowActivationTests(unittest.TestCase):
    def test_hosted_rows_and_registry_pass_static_together(self):
        # d.3 row 2 shape (python-suite, two issues) plus d.3 row 11
        # shape (intermittent cell, vng host judged via the "$kf_host"
        # matrix host), written with a KI block into a temp copy. The
        # real d.3 rows 2 and 11 do not ship: row 2's test file is
        # absent from the tree and row 11's legacy intermittent
        # failure carries no branch (see report).
        f = fixture(self)
        f.registry((("KI-02", True), ("KI-03", True), ("KI-13", True)))
        f.python_suite()
        f.shell_cell(declarations=False)
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n"
            "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
            "--intermittent-failure mt-exact"
            " --known-failing-results \"$out/kf.json\""
            " --known-failing-runner cell:scripts/ci/cells.sh"
            " --known-failing-host \"$kf_host\"\n",
            encoding="utf-8")
        python_row = row(test="Sample.test_x", issues=["KI-02", "KI-03"])
        cell_row = row(path="scripts/ci/cells.sh", test="mt-exact", cell="mt-exact",
                       issues=["KI-13"], runner="cell:scripts/ci/cells.sh",
                       mode="intermittent", hosts=["vng"],
                       signature={"cell": "mt-exact", "branch": "known_gap"})
        f.rows([python_row, cell_row])
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)


class DepthLimitTests(unittest.TestCase):
    def nested(self, depth):
        node = "A"
        for index in range(depth):
            node = {"branch": "B", f"n{index}": node}
        return node

    def test_deep_signature_is_a_typed_refusal(self):
        checker = load_script(CHECKER, "known_failing_checker_deep_signature")
        problems = checker.signature_problems(self.nested(1000))
        self.assertTrue(any("maximum typed nesting depth" in problem for problem in problems))

    def test_depth_boundary_is_exact(self):
        checker = load_script(CHECKER, "known_failing_checker_depth_boundary")
        self.assertEqual(checker.signature_problems(self.nested(32)), [])
        boundary = checker.signature_problems(self.nested(33))
        self.assertTrue(any("maximum typed nesting depth" in problem for problem in boundary))

    def test_deep_signature_row_is_a_typed_refusal(self):
        checker = load_script(CHECKER, "known_failing_checker_deep_row")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "results.json"
            doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x",
                               "state": "failed", "signature": self.nested(1000)}])
            write_json(path, doc)
            data, problems = checker.validate_result_document(path)
            self.assertIsNone(data)
            self.assertTrue(any("maximum typed nesting depth" in problem for problem in problems))

    def test_deep_equality_is_false_not_a_crash(self):
        checker = load_script(CHECKER, "known_failing_checker_deep_equal")
        value = self.nested(500)
        self.assertFalse(checker.json_exact_equal(value, value))

    def test_shallow_nested_values_still_compare(self):
        checker = load_script(CHECKER, "known_failing_checker_shallow_equal")
        value = self.nested(5)
        self.assertEqual(checker.signature_problems(value), [])
        self.assertTrue(checker.json_exact_equal(value, value))
        self.assertFalse(checker.json_exact_equal(value, self.nested(6)))


class ResultDocumentTests(unittest.TestCase):
    def make_f(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row()])
        return f

    def assert_bad_results(self, document, needle):
        f = self.make_f()
        path = f.results_file(document)
        result = f.run_checker("--results", str(path))
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn(needle, result.stderr)

    def test_correct_typed_result_passes(self):
        f = self.make_f()
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x"}])
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 expected failures", result.stdout)

    def test_omitting_a_failing_result_cannot_turn_red_green(self):
        self.assert_bad_results(result_doc([], selection=[]), "selection must be a nonempty")
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x"}])
        doc["results"] = []
        self.assert_bad_results(doc, "selected tests without terminal results")

    def test_completeness_record_must_be_true(self):
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x"}], complete=False)
        self.assert_bad_results(doc, "complete must be true")

    def test_nonboolean_complete_is_refused(self):
        for value in (1, "yes", 0):
            doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x"}],
                             complete=value)
            f = self.make_f()
            result = f.run_checker("--results", str(f.results_file(doc)))
            self.assertNotEqual(result.returncode, 0, value)
            self.assertIn("complete must be true", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_trailing_malformed_result_is_refused(self):
        good = {"path": "tests/python/test_sample.py", "test": "Sample.test_x"}
        tail = {"path": "tests/python/test_sample.py", "test": "Sample.test_tail"}
        doc = result_doc([good])
        doc["selection"].append({"path": tail["path"], "test": tail["test"], "invocation": []})
        doc["results"].append({"path": tail["path"], "test": tail["test"], "invocation": [],
                               "state": 123, "signature": None})
        f = self.make_f()
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertNotEqual(result.returncode, 0, doc)
        self.assertIn("state is not in the closed terminal-state vocabulary", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_nonlist_selection_and_results_are_refused(self):
        good = [{"path": "tests/python/test_sample.py", "test": "Sample.test_x"}]
        cases = [
            (result_doc(good, selection={}), "selection must be a nonempty"),
            (result_doc(good, selection=0), "selection must be a nonempty"),
            ({**result_doc(good), "results": {}}, "results must be a list"),
            ({**result_doc(good), "results": None}, "results must be a list"),
        ]
        for doc, needle in cases:
            f = self.make_f()
            result = f.run_checker("--results", str(f.results_file(doc)))
            self.assertNotEqual(result.returncode, 0, doc)
            self.assertIn(needle, result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_results_outside_selection_fail(self):
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x"}])
        doc["selection"] = []
        self.assert_bad_results(doc, "selection must be a nonempty")
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x"}])
        doc["results"].append({"path": "tests/python/test_sample.py", "test": "Other.test", "invocation": [],
                                "state": "passed", "signature": None})
        self.assert_bad_results(doc, "terminal results outside the selection")

    def test_duplicate_terminal_keys_fail_closed(self):
        item = {"path": "tests/python/test_sample.py", "test": "Sample.test_x"}
        doc = result_doc([item, item])
        self.assert_bad_results(doc, "duplicate result")

    def test_signature_mismatch_and_exact_type_equality(self):
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x",
                           "signature": {"cell": "X", "branch": "C"}}])
        self.assert_bad_results(doc, "failure signature mismatch")
        row_signature = {"cell": "X", "branch": "B", "count": 1}
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x",
                           "signature": {"cell": "X", "branch": "B", "count": True}}])
        f = self.make_f()
        f.rows([row(signature=row_signature)])
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failure signature mismatch", result.stderr)
        doc["results"][0]["signature"]["count"] = 1
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_signed_zero_is_distinct_in_exact_json_equality(self):
        f = self.make_f()
        f.rows([row(signature={"cell": "X", "branch": "B", "zero": 0.0})])
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x",
                           "signature": {"cell": "X", "branch": "B", "zero": -0.0}}])
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failure signature mismatch", result.stderr)

    def test_stale_always_row_and_intermittent_pass(self):
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x",
                           "state": "passed", "signature": None}])
        self.assert_bad_results(doc, "stale row")
        f = self.make_f()
        f.rows([row(mode="intermittent")])
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 intermittent passes", result.stdout)

    def test_unlisted_failure_fails_but_closed_legacy_exemption_is_scoped(self):
        f = fixture(self)
        doc = result_doc([{"path": "scripts/qualify-public-cli.sh", "test": "mt-exact"}],
                         runner="cell:scripts/qualify-public-cli.sh")
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failing test not listed", result.stderr)
        doc = result_doc([{"path": "scripts/qualify-public-cli.sh", "test": "profile-cgroup"}],
                         runner="cell:scripts/qualify-public-cli.sh")
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_host_filter_selects_exact_hosts(self):
        f = fixture(self)
        f.registry()
        f.shell_cell(declarations=False)
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n"
            "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
            "--require mt-exact"
            " --known-failing-results \"$out/kf.json\""
            " --known-failing-runner cell:scripts/ci/cells.sh"
            " --known-failing-host \"$kf_host\"\n",
            encoding="utf-8")
        f.rows([row(path="scripts/ci/cells.sh", test="mt-exact", cell="mt-exact",
                    runner="cell:scripts/ci/cells.sh", hosts=["vng"],
                    signature={"cell": "mt-exact", "branch": "B"})])
        doc = result_doc([{"path": "scripts/ci/cells.sh", "test": "mt-exact",
                           "state": "passed", "signature": None}],
                         runner="cell:scripts/ci/cells.sh", host="github")
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_result_signature_is_typed_only(self):
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x",
                           "signature": {"detail": "a raw log line"}}])
        self.assert_bad_results(doc, "free-text/log matching")

    def test_nonstring_result_state_is_refused_typed(self):
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x"}])
        doc["results"][0]["state"] = []
        f = self.make_f()
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("state is not in the closed terminal-state vocabulary", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_bogus_results_host_is_refused(self):
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x"}],
                         host="mars")
        self.assert_bad_results(doc, "host must be one of")

    def test_unhashable_result_keys_stay_typed(self):
        for side in ("selection", "results"):
            with self.subTest(side=side):
                good = {"path": "tests/python/test_sample.py", "test": "Sample.test_x",
                        "invocation": []}
                bad = {"path": [], "test": "Sample.test_x", "invocation": []}
                selection = [bad if side == "selection" else good]
                result_row = dict(bad if side == "results" else good)
                result_row.update({"state": "failed",
                                   "signature": {"cell": "X", "branch": "B"}})
                doc = {"schema": "p11scope/known-failing-results/v1",
                       "runner": "python-suite", "host": "github", "complete": True,
                       "selection": selection, "results": [result_row]}
                f = self.make_f()
                result = f.run_checker("--results", str(f.results_file(doc)))
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertIn("path must be a clean repository-relative POSIX path", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_row_whose_cell_the_stream_never_selects_is_out_of_scope(self):
        f = fixture(self)
        f.registry()
        f.shell_cell()
        f.rows([row(path="scripts/ci/cells.sh", test="mt-exact", cell="mt-exact",
                    runner="cell:scripts/ci/cells.sh",
                    signature={"cell": "mt-exact", "branch": "B"})])
        doc = result_doc([{"path": "scripts/ci/cells.sh", "test": "other-cell",
                           "state": "passed", "signature": None}],
                         runner="cell:scripts/ci/cells.sh")
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 applicable rows", result.stdout)

    def test_selected_cell_without_a_terminal_result_still_fails(self):
        f = fixture(self)
        f.registry()
        f.shell_cell()
        f.rows([row(path="scripts/ci/cells.sh", test="mt-exact", cell="mt-exact",
                    runner="cell:scripts/ci/cells.sh",
                    signature={"cell": "mt-exact", "branch": "B"})])
        doc = result_doc([], runner="cell:scripts/ci/cells.sh",
                         selection=[{"path": "scripts/ci/cells.sh",
                                     "test": "mt-exact", "invocation": []}])
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("selected tests without terminal results: mt-exact",
                      result.stderr)

    def test_results_mode_skips_executable_discovery(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row(test="Sample.test_missing")])
        static = f.run_checker()
        self.assertNotEqual(static.returncode, 0)
        self.assertIn("executable discovery did not find exact test id", static.stderr)
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_missing"}])
        judged = f.run_checker("--results", str(f.results_file(doc)))
        self.assertEqual(judged.returncode, 0, judged.stderr)
        self.assertIn("1 expected failures", judged.stdout)

    def test_results_summary_prints_neutral_counts(self):
        f = fixture(self)
        doc = result_doc([
            {"path": "tests/python/test_sample.py", "test": "Sample.test_a",
             "state": "skipped", "signature": {"branch": "host_prerequisite"}},
            {"path": "tests/python/test_sample.py", "test": "Sample.test_b",
             "state": "not_applicable", "signature": {"qualification": "nonqualifying"}},
            {"path": "tests/python/test_sample.py", "test": "Sample.test_c",
             "state": "passed", "signature": None},
        ])
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 skipped, 1 not_applicable", result.stdout)


class FallbackBranchTests(unittest.TestCase):
    def test_generic_fallback_branch_rows_are_refused(self):
        # The exact unittest fallback shape first: any AssertionError would
        # otherwise match the named issue.
        cases = [("failed", {"branch": "failed", "exception": "AssertionError", "oracle": "unittest"})]
        cases += [(branch, {"branch": branch, "oracle": "unittest"})
                  for branch in ("error", "skipped", "unexpected_success", "not_run",
                                 "passed", "not_applicable", "class_skip", "module_skip")]
        for branch, signature in cases:
            with self.subTest(branch=branch):
                f = fixture(self)
                f.registry()
                f.python_suite()
                f.rows([row(signature=signature)])
                result = f.run_checker()
                self.assertNotEqual(result.returncode, 0, branch)
                self.assertIn("generic producer state or scope token", result.stderr)

    def test_custom_signature_row_judges_its_named_failure(self):
        body = (
            "import unittest\n"
            "class TypedFailure(AssertionError):\n"
            "    def __init__(self):\n"
            "        super().__init__('raw prose that must not be copied')\n"
            "        self.p11scope_signature = {'cell': 'X', 'branch': 'sign_not_attributed'}\n"
            "class Sample(unittest.TestCase):\n"
            "    def test_x(self): raise TypedFailure()\n"
            "if __name__ == '__main__': unittest.main()\n")
        f = fixture(self)
        f.registry()
        f.python_suite()
        (f.root / "tests/python/test_sample.py").write_text(body, encoding="utf-8")
        custom = {"cell": "X", "branch": "sign_not_attributed"}
        f.rows([row(signature=custom)])
        static = f.run_checker()
        self.assertEqual(static.returncode, 0, static.stderr)
        fragment = f.root / "fragment.json"
        run = subprocess.run(
            [sys.executable, "-I", "scripts/typed-python-suite.py",
             "tests/python/test_sample.py", str(fragment)],
            cwd=f.root, capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 1, run.stderr)
        runner = load_script(ROOT / "scripts/run-python-suites.py", "python_suite_runner_b2_green")
        merged = f.root / "merged.json"
        runner.merge_typed_fragments([(fragment, "test_sample.py", [])], merged, "github")
        judged = f.run_checker("--results", str(merged))
        self.assertEqual(judged.returncode, 0, judged.stderr)
        self.assertIn("1 expected failures", judged.stdout)


class ProductionBrowserLedgerTests(unittest.TestCase):
    """The production browser row judges exactly its typed signature.

    These tests read the live ledger row (never a copy of the
    signature): deleting, widening or weakening the row fails them, and
    any other failure of the same cell stays red by exact equality.
    (KI-26 is prose-only and has no row: CR-RUN-NODELAY stays strict.)
    """

    CELLS = (
        "BrowserCells.test_ff_nomod_observes_nothing",
    )
    GENERIC_BRANCHES = frozenset({
        "failed", "error", "skipped", "unexpected_success", "not_run",
        "passed", "not_applicable", "class_skip", "module_skip",
    })

    def production_rows(self):
        ledger = json.loads((ROOT / "tests/known-failing.json").read_text())
        rows = [row for row in ledger["rows"] if row["test"] in self.CELLS]
        self.assertEqual(len(rows), 1, "the production browser row must exist")
        for row in rows:
            self.assertEqual(row["path"], "tests/python/test_browser_cells.py")
            self.assertEqual(row["runner"], "python-suite-strict-browser")
            self.assertEqual(row["mode"], "intermittent")
            self.assertNotIn(row["signature"]["branch"], self.GENERIC_BRANCHES)
        return rows

    def browser_fixture(self):
        rows = self.production_rows()
        f = fixture(self)
        issues = sorted({issue for row in rows for issue in row["issues"]})
        f.registry(issues=tuple((issue, True) for issue in issues))
        (f.root / "scripts/run-python-suites.py").write_text(
            "RUN = [('test_browser_cells.py', [])]\nDRIVEN = []\nEXCLUDED = {}\n",
            encoding="utf-8")
        suite = f.root / "tests/python/test_browser_cells.py"
        suite.parent.mkdir(parents=True, exist_ok=True)
        suite.write_text("import unittest\n", encoding="utf-8")
        f.rows(rows)
        return f, {row["test"]: row["signature"] for row in rows}

    def browser_doc(self, signatures, runner="python-suite-strict-browser"):
        return result_doc([
            {"path": "tests/python/test_browser_cells.py", "test": test,
             "signature": signature}
            for test, signature in signatures.items()
        ], runner=runner)

    def test_matching_browser_failure_is_covered(self):
        f, signatures = self.browser_fixture()
        result = f.run_checker("--results", str(f.results_file(self.browser_doc(signatures))))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 expected failures", result.stdout)

    def test_passing_browser_cell_stays_green(self):
        f, signatures = self.browser_fixture()
        entries = [{"path": "tests/python/test_browser_cells.py", "test": test,
                    "state": "passed", "signature": None}
                   for test in signatures]
        doc = result_doc(entries, runner="python-suite-strict-browser")
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 intermittent passes", result.stdout)

    def test_row_signature_from_another_cell_stays_red(self):
        f, signatures = self.browser_fixture()
        entries = [
            {"path": "tests/python/test_browser_cells.py",
             "test": "BrowserCells.test_ff_nomod_observes_nothing",
             "state": "passed", "signature": None},
            {"path": "tests/python/test_browser_cells.py",
             "test": "BrowserCells.test_cr_run_nodelay_observes_client_cert_signs",
             "state": "failed",
             "signature": signatures[
                 "BrowserCells.test_ff_nomod_observes_nothing"]},
        ]
        doc = result_doc(entries, runner="python-suite-strict-browser")
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("failing test not listed", result.stderr)

    def test_skipped_strict_browser_row_is_not_a_pass(self):
        f, signatures = self.browser_fixture()
        entries = [{"path": "tests/python/test_browser_cells.py",
                    "test": "BrowserCells.test_ff_nomod_observes_nothing",
                    "state": "skipped",
                    "signature": {"branch": "skipped", "oracle": "unittest"}}]
        doc = result_doc(entries, runner="python-suite-strict-browser")
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("listed row was not executed", result.stderr)

    def test_recorded_scripts_stream_ignores_strict_rows(self):
        """A real recorded scripts fragment judges green with the rows present.

        The fixture is a byte-faithful typed-python-suite.py fragment of the
        production browser suite recorded without gate prerequisites (the
        live cells skipped). Merged as the plain python-suite stream and
        judged against the production ledger, the skipped live cells stay
        green WITHOUT any skip-as-pass: the rows name the strict-browser
        stream and are not applicable here. Refresh with: python3 -I
        scripts/typed-python-suite.py tests/python/test_browser_cells.py
        <out> -v on a host without P11SCOPE_BIN.
        """
        fragment = ROOT / "tests/fixtures/known-failing/scripts-shaped-browser-fragment.json"
        recorded = json.loads(fragment.read_text(encoding="utf-8"))
        self.assertTrue(recorded["complete"])
        self.assertEqual(recorded["process_exit"], 0)
        states = {item["test"]: item["state"] for item in recorded["results"]}
        for test in ("BrowserCells.test_ff_nomod_observes_nothing",
                     "BrowserCells.test_cr_run_nodelay_observes_client_cert_signs"):
            self.assertEqual(states.get(test), "skipped",
                             f"recorded fragment must skip {test}")
        f, _signatures = self.browser_fixture()
        runner = load_script(ROOT / "scripts/run-python-suites.py",
                             "python_suite_runner_recorded")
        merged = f.root / "merged.json"
        self.assertEqual(
            runner.merge_typed_fragments(
                [(fragment, "test_browser_cells.py", [], 0)], merged, "github"), [])
        result = f.run_checker("--results", str(merged))
        self.assertEqual(result.returncode, 0, result.stderr)

    STRICT_SUITE_TEMPLATE = (
        "import shutil\n"
        "import sys\n"
        "import tempfile\n"
        "import unittest\n"
        "from pathlib import Path\n"
        "from types import SimpleNamespace\n"
        "sys.path.insert(0, __PRODUCTION__)\n"
        "import test_browser_cells as prod\n"
        "\n"
        "class BrowserCells(unittest.TestCase):\n"
        "    def test_ff_nomod_observes_nothing(self):\n"
        "        work = Path(tempfile.mkdtemp(prefix='strict-e2e-'))\n"
        "        self.addCleanup(shutil.rmtree, work, True)\n"
        "        helper = prod.BrowserCells('test_ff_nomod_other_skip_stays_generic')\n"
        "        helper.work = work\n"
        "__FF_BODY__\n"
        "if __name__ == '__main__': unittest.main()\n"
    )
    FF_MATCH = (
        "        store = SimpleNamespace(lib=Path('/not-opened/provider.so'))\n"
        "        sha = '0' * 64\n"
        "        result = helper._twin_nomod_known_result('FF-NOMOD', [\n"
        "            {'name': 'discovery subject', 'reason': 'discovery unavailable'},\n"
        "            {'name': 'learned provider file',\n"
        "             'reason': prod.oracle.LEARNED_FIRST_USE_REASON},\n"
        "        ])\n"
        "        helper._check_nomod_cell(result, store, sha)\n"
    )
    FF_NONMATCH = (
        "        store = SimpleNamespace(lib=Path('/not-opened/provider.so'))\n"
        "        sha = '0' * 64\n"
        "        result = helper._twin_nomod_known_result('FF-NOMOD', [\n"
        "            {'name': 'discovery subject', 'reason': 'discovery unavailable'},\n"
        "            {'name': 'provider file', 'reason': 'a detach window hid calls'},\n"
        "        ])\n"
        "        helper._check_nomod_cell(result, store, sha)\n"
    )
    FF_PASS = (
        "        store = SimpleNamespace(lib=Path('/not-opened/provider.so'))\n"
        "        sha = '0' * 64\n"
        "        evidence = helper._twin_evidence(\n"
        "            attached_probes=0,\n"
        "            verdict_detail='concrete_gap',\n"
        "            gap_classes={'observation': helper._twin_nomod_observation()})\n"
        "        result = helper._twin_nomod_result('FF-NOMOD', [], evidence)\n"
        "        helper._check_nomod_cell(result, store, sha)\n"
    )

    def strict_end_to_end(self, ff_body):
        """One single-cell suite through producer, merge and strict judgment.

        The synthetic suite replays the production check_report oracle
        calls with live-exact kwargs and twin report shapes, so the
        recorded signature is the actual failing artifact shape. The
        producer, merge (strict-browser runner, as the browser-cells CI
        job runs it) and judgment are the real committed code paths.
        """
        f, _signatures = self.browser_fixture()
        body = self.STRICT_SUITE_TEMPLATE.replace(
            "__PRODUCTION__", json.dumps(str(ROOT / "tests" / "python")))
        body = body.replace("__FF_BODY__", ff_body.rstrip("\n"))
        suite = f.root / "tests/python/test_browser_cells.py"
        suite.write_text(body, encoding="utf-8")
        fragment = f.root / "fragment.json"
        run = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts/typed-python-suite.py"),
             "tests/python/test_browser_cells.py", str(fragment)],
            cwd=f.root, capture_output=True, text=True, timeout=120)
        self.assertIn(run.returncode, (0, 1), run.stderr)
        runner = load_script(ROOT / "scripts/run-python-suites.py",
                             "python_suite_runner_strict_e2e")
        merged = f.root / "merged.json"
        problems = runner.merge_typed_fragments(
            [(fragment, "test_browser_cells.py", [], run.returncode)],
            merged, "github", runner="python-suite-strict-browser")
        self.assertEqual(problems, [])
        return f.run_checker("--results", str(merged))

    def test_strict_stream_matching_failure_is_known_failing(self):
        judged = self.strict_end_to_end(self.FF_MATCH)
        self.assertEqual(judged.returncode, 0, judged.stderr)
        self.assertIn("1 expected failures", judged.stdout)

    def test_strict_stream_nonmatching_ff_stays_red(self):
        judged = self.strict_end_to_end(self.FF_NONMATCH)
        self.assertNotEqual(judged.returncode, 0)
        self.assertIn("failure signature mismatch", judged.stderr)

    def test_strict_stream_pass_stays_green(self):
        judged = self.strict_end_to_end(self.FF_PASS)
        self.assertEqual(judged.returncode, 0, judged.stderr)
        self.assertIn("1 intermittent passes", judged.stdout)

    def test_ff_nomod_nonmatching_failure_stays_red(self):
        f, signatures = self.browser_fixture()
        variants = {
            "generic_fallback": {"branch": "failed", "exception": "AssertionError",
                                 "oracle": "unittest"},
            "wrong_typed_branch": {"cell": "FF-NOMOD", "branch": "scan_unavailable"},
        }
        for label, signature in variants.items():
            with self.subTest(label):
                doc = self.browser_doc({
                    **signatures,
                    "BrowserCells.test_ff_nomod_observes_nothing": signature,
                })
                result = f.run_checker("--results", str(f.results_file(doc)))
                self.assertNotEqual(result.returncode, 0, label)
                self.assertIn("failure signature mismatch", result.stderr)


class ProductionHostMatrixLedgerTests(unittest.TestCase):
    """The production host-matrix rows pin exactly their rehearsal shapes.

    These tests read the live ledger rows (never copies): renaming a cell,
    dropping a pinned field, changing a pinned value, widening a signature
    or weakening a branch fails them, and any other failure of the same
    cell stays red by exact equality. The pinned cell/driver list is
    transcribed lane-time from the gate 1+2 rehearsal report (table lines
    19-32, gate-20 map lines 195-201) and the committed rehearsal
    fixture's `drivers` section (driver names plus the sha256 of the
    workspace-private basic-matrix driver bytes); CI cannot read the
    workspace report, so the transcription below is the reviewable link
    and these tests guard it against edits.
    """

    CELLS = (
        "cell1-proxy-list",
        "cell1-proxy-sign",
        "cell2",
        "cell5-firefox",
        "cell6-softcall",
        "cell6-browsers",
    )
    DRIVERS = {
        "cell1-proxy-list": "basic-matrix/cell1",
        "cell1-proxy-sign": "basic-matrix/cell1",
        "cell2": "basic-matrix/cell2",
        "cell5-firefox": "basic-matrix/cell5",
        "cell6-softcall": "basic-matrix/cell6",
        "cell6-browsers": "basic-matrix/cell6",
    }
    DRIVER_SHAS = {
        "basic-matrix/cell1": "611a01b703b5e7a35d474d08b611f22f45756983dcc50b618cfc2f238954539c",
        "basic-matrix/cell2": "abd3fb5238442ffbf52fb7354b51facc733c66ffa7dd3dec5230af90a7cde04c",
        "basic-matrix/cell5": "fba49f3252f7e43732afa99ec2048fa37175795fde6a1660b4434b2b642fa614",
        "basic-matrix/cell6": "a4deb5d9583a20124a3336cfb2fb12aa7b7144cd54091156968500c1fdd7995a",
    }
    #: Expected signature key set per cell. Every pinned field is
    #: load-bearing: dropping any key fails test_expected_signature_keys
    #: and the per-field drop mutations below.
    EXPECTED_KEYS = {
        "cell1-proxy-list": frozenset({
            "cell", "branch", "spy_total", "obs_backend_total",
            "obs_spy_total", "exp_cover", "obs_cover", "gi_acq",
            "pending", "event_loss", "unattributed_n", "unknown_n",
            "in_flight_at_end",
        }),
        "cell1-proxy-sign": frozenset({
            "cell", "branch", "spy_total", "obs_backend_total",
            "obs_spy_total", "exp_cover", "obs_cover", "gi_acq",
            "pending", "event_loss", "unattributed_n", "unknown_n",
            "in_flight_at_end",
        }),
        "cell2": frozenset({
            "cell", "branch", "spy_total", "obs_backend_total",
            "obs_spy_total", "exp_cover", "obs_cover", "isel_n", "gi_acq",
            "pending", "event_loss", "unattributed_n", "unknown_n", "bad",
            "in_flight_at_end",
        }),
        "cell5-firefox": frozenset({
            "cell", "branch", "bundled_init", "bundled_update",
            "bundled_final", "bundled_total", "single", "other_signs",
            "hs_ok", "flow_loaded", "event_loss", "zero_coverage",
        }),
        "cell6-softcall": frozenset({
            "cell", "branch", "stop_n", "undercount", "shortfall_le_6",
            "coverage_complete",
        }),
        "cell6-browsers": frozenset({
            "cell", "branch", "chromium_rows", "chromium_strings",
            "firefox_strings", "bare_ok",
        }),
    }
    #: One-field value perturbations that stay type-valid but must NOT
    #: match: each names a different failure shape of the same cell.
    PERTURBATIONS = {
        "cell1-proxy-list": {"spy_total": 111},
        "cell1-proxy-sign": {"spy_total": 20},
        "cell2": {"in_flight_at_end": 0},
        "cell5-firefox": {"bundled_init": 1},
        "cell6-softcall": {"shortfall_le_6": False},
        "cell6-browsers": {"branch": "OTHER"},
    }

    def production_rows(self):
        ledger = json.loads((ROOT / "tests/known-failing.json").read_text())
        rows = [row for row in ledger["rows"] if row["test"] in self.CELLS]
        self.assertEqual(len(rows), len(self.CELLS),
                         "all production host-matrix rows must exist")
        by_test = {row["test"]: row for row in rows}
        for cell in self.CELLS:
            row = by_test[cell]
            self.assertNotIn("path", row)
            self.assertEqual(row["driver"],
                             {"name": self.DRIVERS[cell],
                              "sha256": self.DRIVER_SHAS[self.DRIVERS[cell]]})
            self.assertEqual(row["cell"], cell)
            self.assertEqual(row["runner"], "host-matrix")
            self.assertEqual(row["mode"], "always")
            self.assertEqual(row["target"], "0.9.0")
            self.assertEqual(row["hosts"], ["fedora"])
            self.assertEqual(row["last_green_sha"], "unknown")
            self.assertEqual(row["signature"]["cell"], cell)
        return by_test

    def test_pinned_list_equals_report_cell_set(self):
        checker = load_script(CHECKER, "known_failing_checker_pinned_cells")
        self.assertEqual(set(checker.HOST_MATRIX_CELLS), set(self.CELLS))
        for cell in self.CELLS:
            self.assertEqual(checker.HOST_MATRIX_CELLS[cell], self.DRIVERS[cell])
        self.assertEqual(checker.HOST_MATRIX_DRIVERS, self.DRIVER_SHAS)

    def test_expected_signature_keys(self):
        by_test = self.production_rows()
        for cell, row in sorted(by_test.items()):
            with self.subTest(cell):
                self.assertEqual(set(row["signature"]), self.EXPECTED_KEYS[cell])

    ORACLE = ROOT / "tests/fixtures/known-failing/gate12-rehearsal.json"

    def oracle_cells(self):
        oracle = json.loads(self.ORACLE.read_text(encoding="utf-8"))
        self.assertEqual(oracle.get("schema"), "p11scope/host-matrix-rehearsal/v1")
        self.assertEqual(set(oracle.get("cells", {})), set(self.CELLS))
        for cell in self.CELLS:
            builds = oracle["cells"][cell].get("builds", {})
            self.assertEqual(set(builds), {"tip", "v071"}, cell)
            for build in ("tip", "v071"):
                entry = builds[build]
                self.assertIsInstance(entry.get("signature"), dict, (cell, build))
                self.assertTrue(entry.get("evidence"), (cell, build))
                for item in entry["evidence"]:
                    self.assertTrue(item.get("file"), (cell, build))
                    self.assertRegex(item.get("sha256", ""), r"^[0-9a-f]{64}$",
                                     (cell, build))
        return oracle["cells"]

    def oracle_drivers(self):
        oracle = json.loads(self.ORACLE.read_text(encoding="utf-8"))
        drivers = oracle.get("drivers")
        self.assertIsInstance(drivers, dict)
        self.assertEqual(set(drivers), set(self.DRIVER_SHAS))
        for name, entry in drivers.items():
            self.assertEqual(set(entry), {"cells", "sha256"}, name)
            self.assertEqual(entry["sha256"], self.DRIVER_SHAS[name], name)
            self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$", name)
        return drivers

    def test_fixture_drivers_pin_names_shas_and_cells(self):
        drivers = self.oracle_drivers()
        covered = set()
        for name, entry in drivers.items():
            self.assertIsInstance(entry["cells"], list, name)
            self.assertTrue(entry["cells"], name)
            for cell in entry["cells"]:
                self.assertIn(cell, self.CELLS, name)
                self.assertEqual(self.DRIVERS[cell], name, cell)
                covered.add(cell)
        self.assertEqual(covered, set(self.CELLS))

    def test_rows_equal_oracle_for_both_builds(self):
        by_test = self.production_rows()
        oracle = self.oracle_cells()
        for cell in self.CELLS:
            for build in ("tip", "v071"):
                with self.subTest(cell=cell, build=build):
                    self.assertEqual(
                        by_test[cell]["signature"],
                        oracle[cell]["builds"][build]["signature"])

    @staticmethod
    def perturb_value(value):
        if isinstance(value, bool):
            return not value
        if isinstance(value, int):
            return value + 1
        if isinstance(value, str):
            return value + "-MUT"
        raise AssertionError(f"unhandled oracle value type: {type(value).__name__}")

    def test_oracle_field_mutations_kill_per_site(self):
        by_test = self.production_rows()
        oracle = self.oracle_cells()
        killed = total = 0
        for cell in self.CELLS:
            expected = by_test[cell]["signature"]
            for key in sorted(expected):
                with self.subTest(cell=cell, site=f"drop:{key}"):
                    mutated = dict(oracle[cell]["builds"]["tip"]["signature"])
                    del mutated[key]
                    with self.assertRaises(AssertionError):
                        self.assertEqual(expected, mutated)
                    killed += 1
                    total += 1
                with self.subTest(cell=cell, site=f"value:{key}"):
                    mutated = dict(oracle[cell]["builds"]["tip"]["signature"])
                    mutated[key] = self.perturb_value(mutated[key])
                    with self.assertRaises(AssertionError):
                        self.assertEqual(expected, mutated)
                    killed += 1
                    total += 1
        print(f"host-matrix oracle mutations: {killed}/{total} killed")

    def ledger_fixture(self):
        by_test = self.production_rows()
        rows = [by_test[cell] for cell in self.CELLS]
        f = fixture(self)
        issues = sorted({issue for row in rows for issue in row["issues"]})
        f.registry(issues=tuple((issue, True) for issue in issues))
        f.rows(rows)
        return f, by_test

    def host_doc(self, by_test, runner="host-matrix", host="fedora"):
        return result_doc([
            {"driver": row["driver"], "test": cell,
             "signature": row["signature"]}
            for cell, row in sorted(by_test.items())
        ], runner=runner, host=host)

    def test_matching_host_matrix_failures_are_covered(self):
        f, by_test = self.ledger_fixture()
        result = f.run_checker("--results", str(f.results_file(self.host_doc(by_test))))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("6 expected failures", result.stdout)

    def test_different_failure_shape_per_cell_stays_red(self):
        f, by_test = self.ledger_fixture()
        for cell, perturb in sorted(self.PERTURBATIONS.items()):
            with self.subTest(cell):
                varied = {other: dict(row["signature"])
                          for other, row in by_test.items()}
                varied[cell].update(perturb)
                doc = result_doc([
                    {"driver": by_test[other]["driver"], "test": other,
                     "signature": signature}
                    for other, signature in sorted(varied.items())
                ], runner="host-matrix", host="fedora")
                result = f.run_checker("--results", str(f.results_file(doc)))
                self.assertNotEqual(result.returncode, 0, cell)
                self.assertIn("failure signature mismatch", result.stderr)

    def test_committed_list_is_statically_green(self):
        result = subprocess.run(
            [sys.executable, "-I", str(CHECKER), "--root", str(ROOT)],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("12 rows", result.stdout)


def check_ledger_row_identity(row):
    """Raise unless the row carries exactly its kind identity.

    Host-matrix rows carry an external driver and no path; repo rows
    carry a repo path and no driver. Anything else is malformed, never
    a shape a consumer may silently skip.
    """
    if row.get("runner") == "host-matrix":
        if "path" in row:
            raise AssertionError(f"host-matrix row carries path: {row.get('test')}")
        if "driver" not in row:
            raise AssertionError(f"host-matrix row lacks driver: {row.get('test')}")
        return
    if "driver" in row:
        raise AssertionError(f"non-host-matrix row carries driver: {row.get('test')}")
    if "path" not in row:
        raise AssertionError(f"repo row lacks path: {row.get('test')}")
    candidate = ROOT / row["path"]
    if not candidate.is_file():
        raise AssertionError(f"{row['path']} does not exist in the repo")
    try:
        candidate.resolve().relative_to(ROOT.resolve())
    except ValueError:
        raise AssertionError(f"{row['path']} escapes the repository root")


#: The ledger surface whose evidence strings must never name an absolute
#: workspace path: row evidence uses bare report file names (FF-NOMOD
#: precedent), so the public list stays clean on every checkout.
LEDGER_SURFACE_FILES = (
    "tests/known-failing.json",
    "tests/fixtures/known-failing/gate12-rehearsal.json",
    "docs/testing/known-failing.md",
)


class LiveLedgerHygieneTests(unittest.TestCase):
    """Ledger-wide identity hygiene, independent of the checker binary.

    Every consumer stages or opens row paths (the privileged workflow
    mirror copies each one); a row naming a workspace-private or
    missing path breaks clean checkouts. Host-matrix rows therefore
    carry no path at all, and every path row must name a file that
    exists inside this repo.
    """

    def test_no_row_references_a_path_outside_the_repo(self):
        ledger = json.loads((ROOT / "tests/known-failing.json").read_text())
        self.assertTrue(ledger["rows"], "the live ledger must not be empty")
        for row in ledger["rows"]:
            with self.subTest(row.get("test")):
                check_ledger_row_identity(row)

    def test_target_doc_agrees_with_checker_targets(self):
        # The row-schema doc names the admitted targets; it must list
        # exactly the checker's TARGETS, so neither side drifts alone.
        checker = load_script(CHECKER, "known_failing_checker_doc_targets")
        doc = (ROOT / "docs/testing/known-failing.md").read_text(
            encoding="utf-8")
        lines = [line for line in doc.splitlines()
                 if line.startswith("- `target`:")]
        self.assertEqual(len(lines), 1,
                         "the doc must pin the target list exactly once")
        documented = set(re.findall(r"`(\d+\.\d+\.\d+)`", lines[0]))
        self.assertEqual(documented, set(checker.TARGETS))

    def test_all_rows_target_the_fix_register_release(self):
        # None of the row issues ships a fix in 0.8.0, and none is
        # planned for 0.8.1: every row targets the 0.9.0 fix
        # register, and the checker admits that target.
        checker = load_script(CHECKER, "known_failing_checker_targets")
        self.assertIn("0.9.0", checker.TARGETS)
        ledger = json.loads((ROOT / "tests/known-failing.json").read_text())
        self.assertTrue(ledger["rows"], "the live ledger must not be empty")
        for row in ledger["rows"]:
            with self.subTest(row.get("test")):
                self.assertEqual(row["target"], "0.9.0")

    def test_row_identity_helper_refuses_malformed_shapes(self):
        driver = {"name": "basic-matrix/cell2", "sha256": "s" * 64}
        bad = [
            {"runner": "host-matrix", "driver": driver,
             "path": "tests/python/test_sample.py", "test": "cell2"},
            {"runner": "host-matrix", "test": "cell2"},
            {"runner": "python-suite", "path": "tests/python/test_sample.py",
             "driver": driver, "test": "Sample.test_x"},
            {"runner": "python-suite", "test": "Sample.test_x"},
            {"runner": "python-suite",
             "path": "tests/python/test_no_such_file.py",
             "test": "Sample.test_x"},
        ]
        for shape in bad:
            with self.subTest(shape):
                with self.assertRaises(AssertionError):
                    check_ledger_row_identity(shape)
        check_ledger_row_identity(
            {"runner": "python-suite",
             "path": "tests/python/test_known_failing.py",
             "test": "Sample.test_x"})

    def test_ledger_surface_has_no_absolute_workspace_paths(self):
        for relative in LEDGER_SURFACE_FILES:
            with self.subTest(relative):
                text = (ROOT / relative).read_text(encoding="utf-8")
                self.assertNotIn("/home/", text,
                                 f"{relative} must use bare report names, "
                                 "never absolute workspace paths")



class StaticWiringTests(unittest.TestCase):
    STATIC_RUN = "python3 -I scripts/check-known-failing.py"
    SUITES_RUN = "python3 -I scripts/run-python-suites.py"

    def scripts_run_steps(self):
        import yaml
        document = yaml.safe_load((ROOT / ".github/workflows/ci-scripts.yml").read_text(encoding="utf-8"))
        steps = document["jobs"]["scripts"]["steps"]
        return [step for step in steps
                if isinstance(step, dict) and isinstance(step.get("run"), str)]

    def test_scripts_job_runs_static_checker_before_suites(self):
        steps = self.scripts_run_steps()
        runs = [step["run"] for step in steps]
        static = [index for index, run in enumerate(runs) if run.strip() == self.STATIC_RUN]
        suites = [index for index, run in enumerate(runs) if run.strip() == self.SUITES_RUN]
        self.assertEqual(len(static), 1,
                         f"scripts job must run the static checker exactly once, found {len(static)}")
        self.assertEqual(len(suites), 1,
                         f"scripts job must run the suite driver exactly once, found {len(suites)}")
        self.assertLess(static[0], suites[0],
                        "static ledger check must precede typed judgment")
        self.assertEqual(set(steps[static[0]]), {"run"},
                         "static checker step must carry no guard keys (an if: could disable it)")

    def browser_cells_job(self, workflow_path=None):
        import yaml
        path = workflow_path or ROOT / ".github/workflows/privileged-installed.yml"
        document = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return document["jobs"]["browser-cells"]

    def test_browser_cells_job_judges_the_strict_typed_stream(self):
        job = self.browser_cells_job()
        typed = [step for step in job["steps"]
                 if isinstance(step, dict) and "run-python-suites.py" in str(step.get("run", ""))]
        self.assertEqual(len(typed), 1,
                         "browser-cells must run the typed suite driver exactly once")
        step = typed[0]
        self.assertNotIn("if", step,
                         "typed browser step must carry no guard keys (an if: could disable it)")
        run = step["run"]
        for token in ('"$RUNNER_TEMP/pw/bin/python" -I scripts/run-python-suites.py test_browser_cells.py',
                      "P11SCOPE_BROWSER_STRICT=1",
                      "P11SCOPE_BIN=",
                      "P11SCOPE_KNOWN_FAILING_RESULTS=",
                      "P11SCOPE_KNOWN_FAILING_HOST=github",
                      "P11SCOPE_KNOWN_FAILING_RUNNER=python-suite-strict-browser"):
            self.assertIn(token, run, f"typed browser step must set {token}")
        uploads = [step for step in job["steps"]
                   if isinstance(step, dict) and "upload-artifact" in str(step.get("uses", ""))]
        # The separate NSS FIPS receipt upload (30de4c76a) is its own
        # artifact; the browser log and judged typed result stay exactly one.
        browser = [step for step in uploads
                   if step.get("with", {}).get("name") == "browser-cells"]
        self.assertEqual(len(browser), 1, "browser-cells must upload its artifacts exactly once")
        self.assertEqual(
            sorted(step.get("with", {}).get("name") for step in uploads),
            ["browser-cells", "nss-fips-receipt"],
            "browser-cells uploads exactly the browser log and the FIPS receipt")
        self.assertIn("browser-kf.json", str(browser[0].get("with", {}).get("path", "")),
                      "browser-cells must archive the judged typed result document")

    def test_browser_cells_venv_carries_the_checker_dependency(self):
        text = (ROOT / ".github/workflows/privileged-installed.yml").read_text(encoding="utf-8")
        self.assertIn('"pyyaml==$CI_PYYAML_VERSION"', text,
                      "browser venv must pin pyyaml: the typed judgment imports yaml")
        import yaml
        self.assertIn("CI_PYYAML_VERSION", yaml.safe_load(text)["env"])


class StrictNullAdmissionTests(unittest.TestCase):
    SCALARS = ("null", "0", "[]", "true")

    def test_missing_static_registry_follows_row_policy(self):
        checker = load_script(CHECKER, "known_failing_checker_registry_absent")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tests").mkdir()
            self.assertEqual(checker.validate_ignored_known_failing(root, []), [])
            problems = checker.validate_ignored_known_failing(root, [{"path": "tests/x.rs"}])
            self.assertTrue(any("missing ignored-test registry" in problem for problem in problems))

    def test_invalid_json_documents_are_typed_refusals(self):
        f = fixture(self)
        target = f.root / "bad-known-failing.json"
        target.write_text("{oops\n", encoding="utf-8")
        result = f.run_checker("--list", str(target))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid JSON", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        g = fixture(self)
        target = g.root / "results.json"
        target.write_text("{oops\n", encoding="utf-8")
        result = g.run_checker("--results", str(target))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid JSON", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_deeply_nested_json_is_typed_refusal(self):
        checker = load_script(CHECKER, "known_failing_checker_deep_json")
        deep = "[" * 1000000 + "]" * 1000000
        data, problems = checker.strict_json(deep, "deep")
        self.assertIs(data, checker.PARSE_FAILED)
        self.assertEqual(len(problems), 1)
        self.assertIn("invalid JSON", problems[0])

    def test_missing_documents_are_typed_refusals(self):
        f = fixture(self)
        result = f.run_checker("--results", str(f.root / "absent.json"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing file", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        g = fixture(self)
        (g.root / "tests/known-failing.json").unlink()
        result = g.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing known-failing list", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        h = fixture(self)
        shutil.rmtree(h.root / ".github/workflows")
        result = h.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing workflow directory", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_missing_limitations_means_no_registry(self):
        f = fixture(self)
        (f.root / "docs/known-limitations.md").unlink()
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_undecodable_documents_are_typed_refusals(self):
        cases = (
            ("null-known-failing.json", b'{"rows": [\xff]}\n', ["--list"], "cannot read known-failing list"),
            ("docs/known-limitations.md", b'# Known limitations\n\xff\n', [], "known-issue registry: cannot read"),
            ("results.json", b'{"results": [\xff]}\n', ["--results"], "cannot read"),
            (".github/workflows/main.yml", b'jobs:\n  test: \xff\n', [], "cannot parse workflow"),
            (".github/workflows/bad.yml", b'jobs:\n  test: [unclosed\n', [], "cannot parse workflow"),
        )
        for name, content, flag, needle in cases:
            with self.subTest(name=name):
                f = fixture(self)
                target = f.root / name
                target.write_bytes(content)
                result = f.run_checker(*flag, str(target)) if flag else f.run_checker()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(needle, result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_null_and_scalar_lists_are_rejected(self):
        for text in self.SCALARS:
            with self.subTest(text=text):
                f = fixture(self)
                target = f.root / "null-known-failing.json"
                target.write_text(text + "\n", encoding="utf-8")
                result = f.run_checker("--list", str(target))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("top level must be an object", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_null_and_scalar_registry_is_rejected(self):
        for text in self.SCALARS:
            with self.subTest(text=text):
                f = fixture(self)
                (f.root / "docs/known-limitations.md").write_text(
                    "# Known limitations\n\n## Known limitations in 0.7.2\n\n"
                    "<!-- p11scope-known-issues-v1\n" + text + "\n-->\n",
                    encoding="utf-8")
                result = f.run_checker()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("top level must have exactly schema and issues", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_null_and_scalar_ignored_registry_is_rejected(self):
        for text in self.SCALARS:
            with self.subTest(text=text):
                f = fixture(self)
                (f.root / "tests/ignored-tests.json").write_text(text + "\n", encoding="utf-8")
                result = f.run_checker()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("must be an object with a sites list", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_null_and_scalar_result_documents_are_rejected(self):
        for text in self.SCALARS:
            with self.subTest(text=text):
                f = fixture(self)
                target = f.root / "results.json"
                target.write_text(text + "\n", encoding="utf-8")
                result = f.run_checker("--results", str(target))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("top level must have exactly schema/runner/host/complete/selection/results",
                              result.stderr)
                self.assertNotIn("Traceback", result.stderr)


class RegistryReadStateTests(unittest.TestCase):
    def load_checker(self, label):
        return load_script(ROOT / "scripts/check-known-failing.py", f"checker_read_state_{label}")

    def test_missing_registry_raises_for_caller_policy(self):
        checker = self.load_checker("missing")
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "absent.json"
            with self.assertRaises(FileNotFoundError):
                checker.load_ignored_registry(missing)

    def test_unreadable_registry_is_typed_problem(self):
        checker = self.load_checker("unreadable")
        with tempfile.TemporaryDirectory() as temporary:
            blocked = Path(temporary) / "ignored-tests.json"
            blocked.mkdir()
            files, problems = checker.load_ignored_registry(blocked)
            self.assertEqual(files, {})
            self.assertTrue(problems)
            self.assertIn("cannot read ignored-test registry", problems[0])

    def test_undecodable_registry_is_typed_problem(self):
        checker = self.load_checker("undecodable")
        with tempfile.TemporaryDirectory() as temporary:
            bad = Path(temporary) / "ignored-tests.json"
            bad.write_bytes(b'{"sites": [\xff]}\n')
            files, problems = checker.load_ignored_registry(bad)
            self.assertEqual(files, {})
            self.assertTrue(problems)

    def test_rejection_preserves_parse_detail(self):
        checker = self.load_checker("detail")
        with tempfile.TemporaryDirectory() as temporary:
            dup = Path(temporary) / "ignored-tests.json"
            dup.write_text('{"schema": "p11scope/ignored-tests/v1", "sites": ['
                           '{"file": "a.rs", "path": "X", "file": "b.rs"}]}\n',
                           encoding="utf-8")
            files, problems = checker.load_ignored_registry(dup)
            self.assertEqual(files, {})
            self.assertIn("duplicate", problems[0])

    def test_unreadable_list_is_typed_problem(self):
        checker = self.load_checker("list_unreadable")
        with tempfile.TemporaryDirectory() as temporary:
            blocked = Path(temporary) / "known-failing.json"
            blocked.mkdir()
            rows, problems = checker.load_list(blocked)
            self.assertEqual(rows, [])
            self.assertEqual(len(problems), 1)
            self.assertIn("cannot read known-failing list", problems[0])

    def test_unreadable_issue_registry_is_present_but_broken(self):
        checker = self.load_checker("issue_unreadable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docs").mkdir()
            (root / "docs/known-limitations.md").mkdir()
            present, registry, problems = checker.load_issue_registry(root)
            self.assertTrue(present)
            self.assertEqual(registry, {})
            self.assertEqual(len(problems), 1)
            self.assertIn("known-issue registry: cannot read", problems[0])

    def test_unreadable_ignored_registry_cross_check_is_typed(self):
        checker = self.load_checker("validator_unreadable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tests").mkdir()
            (root / "tests/ignored-tests.json").mkdir()
            problems = checker.validate_ignored_known_failing(root, [])
            self.assertEqual(len(problems), 1)
            self.assertIn("cannot read ignored-test registry", problems[0])

    def test_undecodable_list_is_typed_problem(self):
        checker = self.load_checker("list_undecodable")
        with tempfile.TemporaryDirectory() as temporary:
            bad = Path(temporary) / "known-failing.json"
            bad.write_bytes(b'{"rows": [\xff]}\n')
            rows, problems = checker.load_list(bad)
            self.assertEqual(rows, [])
            self.assertEqual(len(problems), 1)
            self.assertIn("cannot read known-failing list", problems[0])

    def test_undecodable_issue_registry_is_present_but_broken(self):
        checker = self.load_checker("issue_undecodable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docs").mkdir()
            (root / "docs/known-limitations.md").write_bytes(b'# t\xff\n')
            present, registry, problems = checker.load_issue_registry(root)
            self.assertTrue(present)
            self.assertEqual(registry, {})
            self.assertEqual(len(problems), 1)
            self.assertIn("known-issue registry: cannot read", problems[0])

    def test_undecodable_ignored_registry_cross_check_is_typed(self):
        checker = self.load_checker("validator_undecodable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tests").mkdir()
            (root / "tests/ignored-tests.json").write_bytes(b'{"sites": [\xff]}\n')
            problems = checker.validate_ignored_known_failing(root, [])
            self.assertEqual(len(problems), 1)
            self.assertIn("cannot read ignored-test registry", problems[0])

    def test_trailing_malformed_list_row_is_refused(self):
        checker = self.load_checker("list_trailing")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "known-failing.json"
            bad = row()
            bad["test"] = 123
            write_json(path, {"schema": "p11scope/known-failing/v1", "rows": [row(), bad]})
            rows, problems = checker.load_list(path)
            self.assertEqual(len(rows), 1)
            self.assertTrue(problems)
            self.assertTrue(any("row 2" in problem for problem in problems))

    def test_trailing_malformed_issue_is_refused(self):
        checker = self.load_checker("issue_trailing")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docs").mkdir()
            (root / "docs/known-limitations.md").write_text(
                "# Known limitations\n\n## Known limitations in 0.7.2\n\n"
                "<!-- p11scope-known-issues-v1\n"
                '{"schema":"p11scope/known-issues/v1","issues":['
                '{"id":"KI-01","test":true},{"id":"KI-02","test":"yes"}]}\n'
                "-->\n### KI-01\nplain explanation\n### KI-02\nplain explanation\n",
                encoding="utf-8")
            present, registry, problems = checker.load_issue_registry(root)
            self.assertTrue(present)
            self.assertTrue(any("must be a boolean" in problem for problem in problems))

    def test_next_release_ki_must_be_registered(self):
        checker = self.load_checker("issue_next_release")
        def registry_problems(ids, next_block=""):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "docs").mkdir()
                issues = ",".join('{"id":"%s","test":false}' % ki for ki in ids)
                (root / "docs/known-limitations.md").write_text(
                    "# Known limitations\n\n"
                    "## Known limitations in 0.7.3\n\n"
                    + next_block +
                    "### KI-48: late provider\nplain explanation\n\n"
                    "## Known limitations in 0.7.2\n\n"
                    "<!-- p11scope-known-issues-v1\n"
                    '{"schema":"p11scope/known-issues/v1","issues":[' + issues + ']}\n'
                    "-->\n### KI-01: old\nplain explanation\n",
                    encoding="utf-8")
                present, registry, problems = checker.load_issue_registry(root)
                self.assertTrue(present)
                return registry, problems
        registry, problems = registry_problems(["KI-01", "KI-48"])
        self.assertEqual(problems, [])
        self.assertEqual(registry, {"KI-01": False, "KI-48": False})
        _, problems = registry_problems(["KI-01"])
        self.assertEqual(problems, ["KI sections missing from the typed registry: KI-48"])
        _, problems = registry_problems(
            ["KI-01", "KI-48"],
            '<!-- p11scope-known-issues-v1\n{"schema":"p11scope/known-issues/v1","issues":[]}\n-->\n')
        self.assertEqual(problems, [
            "known-issue registry: ## Known limitations in 0.7.3 "
            "must not carry its own <!-- p11scope-known-issues-v1 block"])

    def test_later_release_ki_must_be_registered(self):
        # A KI in a release section newer than 0.7.3 registers in the
        # same 0.7.2 block: unregistered it fails, registered it passes,
        # and the section may not carry a block of its own.
        checker = self.load_checker("issue_later_release")
        def registry_problems(ids, later_block=""):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "docs").mkdir()
                issues = ",".join('{"id":"%s","test":false}' % ki for ki in ids)
                (root / "docs/known-limitations.md").write_text(
                    "# Known limitations\n\n"
                    "## Known limitations in 0.8.1\n\n"
                    + later_block +
                    "### KI-50: newer limit\nplain explanation\n\n"
                    "## Known limitations in 0.7.3\n\n"
                    "### KI-48: late provider\nplain explanation\n\n"
                    "## Known limitations in 0.7.2\n\n"
                    "<!-- p11scope-known-issues-v1\n"
                    '{"schema":"p11scope/known-issues/v1","issues":[' + issues + ']}\n'
                    "-->\n### KI-01: old\nplain explanation\n",
                    encoding="utf-8")
                present, registry, problems = checker.load_issue_registry(root)
                self.assertTrue(present)
                return registry, problems
        registry, problems = registry_problems(["KI-01", "KI-48", "KI-50"])
        self.assertEqual(problems, [])
        self.assertEqual(registry, {"KI-01": False, "KI-48": False, "KI-50": False})
        _, problems = registry_problems(["KI-01", "KI-48"])
        self.assertEqual(problems, ["KI sections missing from the typed registry: KI-50"])
        _, problems = registry_problems(
            ["KI-01", "KI-48", "KI-50"],
            '<!-- p11scope-known-issues-v1\n{"schema":"p11scope/known-issues/v1","issues":[]}\n-->\n')
        self.assertEqual(problems, [
            "known-issue registry: ## Known limitations in 0.8.1 "
            "must not carry its own <!-- p11scope-known-issues-v1 block"])

    def test_unknown_release_section_fails_closed(self):
        # A release section the checker does not name is refused, even
        # when its KI is registered: its entries would otherwise go
        # unchecked.
        checker = self.load_checker("issue_unknown_release")
        def registry_problems(heading):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "docs").mkdir()
                (root / "docs/known-limitations.md").write_text(
                    "# Known limitations\n\n"
                    f"{heading}\n\n"
                    "### KI-50: newer limit\nplain explanation\n\n"
                    "## Known limitations in 0.7.2\n\n"
                    "<!-- p11scope-known-issues-v1\n"
                    '{"schema":"p11scope/known-issues/v1","issues":['
                    '{"id":"KI-01","test":false},{"id":"KI-50","test":false}]}\n'
                    "-->\n### KI-01: old\nplain explanation\n\n"
                    "## Known limitations in 0.7.0\n\nolder text\n",
                    encoding="utf-8")
                return checker.load_issue_registry(root)[2]
        self.assertEqual(registry_problems("## Known limitations in 0.8.1"), [])
        self.assertEqual(registry_problems("## Known limitations in 0.8.2"), [])
        self.assertEqual(registry_problems("## Known limitations in 0.8.3"), [
            "known-issue registry: unknown release section ## Known limitations in 0.8.3",
            "known-issue registry entries without a KI section: KI-50"])

    def test_trailing_malformed_site_refuses_registry(self):
        checker = self.load_checker("ignored_trailing")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ignored-tests.json"
            path.write_text(
                '{"schema": "p11scope/ignored-tests/v1", "sites": ['
                '{"file": "src/a.rs", "path": "X"}, {"file": 1, "path": "Y"}]}\n',
                encoding="utf-8")
            files, problems = checker.load_ignored_registry(path)
            self.assertEqual(files, {})
            self.assertEqual(len(problems), 1)
            self.assertIn("site 2 must have string file and path", problems[0])

    def test_trailing_ambiguous_site_refuses_registry(self):
        checker = self.load_checker("ignored_ambiguous")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ignored-tests.json"
            path.write_text(
                '{"schema": "p11scope/ignored-tests/v1", "sites": ['
                '{"file": "src/a.rs", "path": "X"}, '
                '{"file": "src/b.rs", "path": "X"}]}\n',
                encoding="utf-8")
            files, problems = checker.load_ignored_registry(path)
            self.assertEqual(files, {})
            self.assertEqual(len(problems), 1)
            self.assertIn("claimed by more than one file", problems[0])

    def test_trailing_malformed_cross_check_site_is_refused(self):
        checker = self.load_checker("validator_trailing")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tests").mkdir()
            (root / "tests/ignored-tests.json").write_text(
                '{"schema": "p11scope/ignored-tests/v1", "sites": ['
                '{"file": "src/a.rs", "path": "X", "cell": "known-failing"}, 42]}\n',
                encoding="utf-8")
            problems = checker.validate_ignored_known_failing(
                root, [{"path": "src/a.rs", "test": "X"}])
            self.assertTrue(any("malformed site entries" in problem for problem in problems))


class ProducerTests(unittest.TestCase):
    def test_typed_python_wrapper_records_outer_selection_and_terminal_states(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            suite = temp / "test_sample.py"
            fragment = temp / "fragment.json"
            suite.write_text(
                "import unittest\n"
                "class Sample(unittest.TestCase):\n"
                "    def test_pass(self): pass\n"
                "    def test_fail(self): self.fail('typed failure')\n"
                "if __name__ == '__main__': unittest.main()\n")
            result = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/typed-python-suite.py"),
                                     str(suite), str(fragment)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            data = json.loads(fragment.read_text())
            self.assertEqual(data["schema"], "p11scope/python-suite-fragment/v1")
            self.assertTrue(data["complete"])
            self.assertEqual(len(data["selection"]), 2)
            states = {item["test"]: item for item in data["results"]}
            self.assertEqual(states["Sample.test_pass"]["state"], "passed")
            self.assertEqual(states["Sample.test_pass"]["signature"], None)
            self.assertEqual(states["Sample.test_fail"]["state"], "failed")
            self.assertEqual(states["Sample.test_fail"]["signature"]["oracle"], "unittest")
            self.assertNotIn("typed failure", json.dumps(states["Sample.test_fail"]["signature"]))

    def test_privileged_lib_converter_exactness_and_closed_tokens(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            test_name = "inventory::privileged_tests::privileged_identity_kernel_sweep_cell_lp64"
            selection = temp / "selection.txt"
            verdicts = temp / "verdicts.tsv"
            output = temp / "out.json"
            selection.write_text(test_name + "\n")
            verdicts.write_text(test_name + "\tXFAIL\n")
            converter = ROOT / "scripts/ci/privileged-lib-results.py"
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection), str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(output.read_text())
            self.assertEqual(data["runner"], "privileged-lib")
            self.assertEqual(len(data["selection"]), 1)
            self.assertEqual(data["results"][0]["signature"], {"oracle": "runner-xfail", "verdict": "XFAIL"})
            verdicts.write_text("")
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection), str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("one-to-one", result.stderr)


def load_script(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RustDiscoveryTests(unittest.TestCase):
    def test_libtest_terse_parser_matches_exact_real_id(self):
        checker = load_script(CHECKER, "known_failing_checker_under_test")
        rust_row = row(path="tests/inventory_command.rs", test="inventory::privileged_tests::example_cell",
                       runner="privileged-lib")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".release-rust-version").write_text("1.99.1\n", encoding="utf-8")
            (root / "scripts").mkdir()
            (root / "scripts/cargo.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            (root / "scripts/cargo.sh").chmod(0o755)
            artifact = {"reason": "compiler-artifact", "executable": "/tmp/libtest",
                        "target": {"test": True, "name": "inventory_command"}}
            harness = {"reason": "compiler-artifact", "executable": "/tmp/p11scope",
                       "target": {"test": True, "name": "p11scope"}}

            def fake_run(command, **kwargs):
                del kwargs
                if command[0].endswith("cargo.sh"):
                    return subprocess.CompletedProcess(
                        command, 0,
                        json.dumps(artifact) + "\n" + json.dumps(harness) + "\n", "")
                if command[:3] == ["/tmp/libtest", "--list", "--format"]:
                    return subprocess.CompletedProcess(command, 0, "inventory::privileged_tests::example_cell: test\n", "")
                raise AssertionError(command)

            with mock.patch.object(checker.subprocess, "run", side_effect=fake_run):
                self.assertTrue(checker.cargo_list_probe(root, rust_row))
                missing = dict(rust_row, test="inventory::privileged_tests::example_cell:")
                self.assertFalse(checker.cargo_list_probe(root, missing))

    def test_bin_harness_artifact_is_filtered_out(self):
        checker = load_script(CHECKER, "known_failing_checker_bin_filter")
        rust_row = row(path="tests/inventory_command.rs", test="inventory::privileged_tests::example_cell",
                       runner="privileged-lib")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".release-rust-version").write_text("1.99.1\n", encoding="utf-8")
            (root / "scripts").mkdir()
            (root / "scripts/cargo.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            (root / "scripts/cargo.sh").chmod(0o755)
            harness = {"reason": "compiler-artifact", "executable": "/tmp/p11scope",
                       "target": {"test": True, "name": "p11scope"}}

            def fake_run(command, **kwargs):
                del kwargs
                if command[0].endswith("cargo.sh"):
                    return subprocess.CompletedProcess(command, 0, json.dumps(harness) + "\n", "")
                raise AssertionError(command)

            with mock.patch.object(checker.subprocess, "run", side_effect=fake_run):
                self.assertFalse(checker.cargo_list_probe(root, rust_row))

    def test_undecodable_toolchain_file_fails_probe_closed(self):
        checker = load_script(CHECKER, "known_failing_checker_toolchain")
        rust_row = row(path="tests/inventory_command.rs", test="inventory::privileged_tests::example_cell",
                       runner="privileged-lib")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".release-rust-version").write_bytes(b"1.99.1\xff\n")
            self.assertFalse(checker.cargo_list_probe(root, rust_row))

    def test_missing_toolchain_file_fails_probe_closed(self):
        checker = load_script(CHECKER, "known_failing_checker_toolchain_absent")
        rust_row = row(path="tests/inventory_command.rs", test="inventory::privileged_tests::example_cell",
                       runner="privileged-lib")
        with tempfile.TemporaryDirectory() as temporary:
            self.assertFalse(checker.cargo_list_probe(Path(temporary), rust_row))


class StaticTestDiscoveryTests(unittest.TestCase):
    """A `tests/<stem>.rs` row is decided from syntax, never a product build.

    The old probe ran a cold `cargo test --no-run` of the whole root
    workspace (over the 120 s budget of the static-green test in a fresh
    worktree). The detached split-tool decides decidable shapes in
    seconds and refuses everything else, which keeps the real cargo
    listing as the fallback.
    """

    @classmethod
    def setUpClass(cls):
        cls.checker = load_script(CHECKER, "known_failing_checker_static")

    def probe(self, source, test):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tests").mkdir()
            (root / "tests/x.rs").write_text(source, encoding="utf-8")
            return self.checker.static_test_probe(
                root, {"path": "tests/x.rs", "test": test})

    SUPPORTED = (
        "#[test]\nfn a() {}\n"
        "#[test]\n#[ignore = \"why\"]\nfn b() {}\n"
        "fn helper() {}\n"
        "macro_rules! m { () => {}; }\n"
        "mod m {\n    #[test]\n    fn c() {}\n}\n"
        "#[cfg(test)]\nmod t {\n    #[test]\n    fn d() {}\n}\n")

    def test_decidable_shape_matches_exact_ids_only(self):
        for test, want in (("a", True), ("b", True), ("m::c", True), ("t::d", True),
                           ("helper", False), ("c", False), ("m::a", False),
                           ("a:", False), ("missing", False)):
            with self.subTest(test):
                self.assertIs(self.probe(self.SUPPORTED, test), want)

    def test_undecidable_shapes_refuse_instead_of_guessing(self):
        shapes = {
            "feature cfg": "#[cfg(feature = \"x\")]\n#[test]\nfn a() {}\n",
            "cfg on mod": "#[cfg(unix)]\nmod m {\n#[test]\nfn a() {}\n}\n",
            "inner cfg": "#![cfg(unix)]\n#[test]\nfn a() {}\n",
            "cfg_attr": "#[cfg_attr(unix, ignore)]\n#[test]\nfn a() {}\n",
            "file mod": "mod child;\n#[test]\nfn a() {}\n",
            "item macro": "gen_tests!{}\n#[test]\nfn a() {}\n",
            "path attr test": "#[tokio::test]\nasync fn a() {}\n",
            "case attr": "#[test_case(1)]\nfn a() {}\n",
            "unparsable": "fn a( {\n",
            # Round 1: unknown attributes/derives are never inert.
            "custom attr macro on a test fn":
                "use shape_macros::erase;\n#[erase]\n#[test]\nfn a() {}\n",
            "custom attr macro unimported": "#[erase]\n#[test]\nfn a() {}\n",
            # Round 2: raw identifiers, derive paths, non-bare attributes.
            "raw ident in a use": "use shape_macros::erase as r#test;\n#[test]\nfn a() {}\n",
            "raw ident use of a protected name": "use shape_macros::r#ignore;\n#[test]\nfn a() {}\n",
            "raw ident fn name": "#[test]\nfn r#a() {}\n",
            "raw ident in macro_rules": "macro_rules! r#test { () => {}; }\n#[test]\nfn a() {}\n",
            "raw ident attribute": "#[r#test]\nfn a() {}\n",
            "raw ident nested in a group": "#[test]\nfn a() { let r#x = 1; }\n",
            "raw ident in a derive": "#[derive(r#Debug)]\nstruct S;\n#[test]\nfn a() {}\n",
            "std path derive": "#[derive(std::fmt::Debug)]\nstruct S;\n#[test]\nfn a() {}\n",
            "core path derive": "#[derive(core::fmt::Debug)]\nstruct S;\n#[test]\nfn a() {}\n",
            "leading-colon core derive": "#[derive(::core::fmt::Debug)]\nstruct S;\n#[test]\nfn a() {}\n",
            "leading-colon bare derive": "#[derive(::Debug)]\nstruct S;\n#[test]\nfn a() {}\n",
            "std-like custom derive path": "#[derive(evil::Debug)]\nstruct S;\n#[test]\nfn a() {}\n",
            "std path with custom std crate": "#[derive(std::evil::Clone)]\nstruct S;\n#[test]\nfn a() {}\n",
            "path-qualified builtin attr": "#[std::test]\nfn a() {}\n",
            "leading-colon builtin attr": "#[::core::prelude::v1::test]\nfn a() {}\n",
            "rustfmt non-skip": "#[rustfmt::evil]\n#[test]\nfn a() {}\n",
            "struct field attr": "struct S {\n    #[erase]\n    f: u8,\n}\n#[test]\nfn a() {}\n",
            "tuple field attr": "struct S(#[erase] u8);\n#[test]\nfn a() {}\n",
            "enum variant attr": "enum E {\n    #[erase]\n    A,\n}\n#[test]\nfn a() {}\n",
            "enum variant field attr": "enum E {\n    A(#[erase] u8),\n}\n#[test]\nfn a() {}\n",
            "fn parameter attr": "fn helper(#[erase] x: u8) {}\n#[test]\nfn a() {}\n",
            "generic parameter attr": "fn helper<#[erase] T>() {}\n#[test]\nfn a() {}\n",
            "impl item attr": "struct X;\nimpl X {\n    #[erase]\n    fn f(&self) {}\n}\n#[test]\nfn a() {}\n",
            "trait item attr": "trait T {\n    #[erase]\n    fn f();\n}\n#[test]\nfn a() {}\n",
            "leading-colon tool path": "#[::rustfmt::skip]\n#[test]\nfn a() {}\n",
            "path-qualified attr macro": "#[shape::erase]\n#[test]\nfn a() {}\n",
            "attr macro on a struct": "#[emit_test]\nstruct Fixture;\n#[test]\nfn a() {}\n",
            "attr macro on an impl": "struct X;\n#[emit]\nimpl X {}\n#[test]\nfn a() {}\n",
            "attr macro on a const": "#[emit]\nconst C: u8 = 1;\n#[test]\nfn a() {}\n",
            "attr macro on a use": "#[emit]\nuse std::fmt;\n#[test]\nfn a() {}\n",
            "attr macro on a trait": "#[emit]\ntrait T {}\n#[test]\nfn a() {}\n",
            "attr macro on an enum": "#[emit]\nenum E { A }\n#[test]\nfn a() {}\n",
            "attr macro on a static": "#[emit]\nstatic S: u8 = 1;\n#[test]\nfn a() {}\n",
            "attr macro on a type alias": "#[emit]\ntype T = u8;\n#[test]\nfn a() {}\n",
            "attr macro on a mod": "#[emit]\nmod m {}\n#[test]\nfn a() {}\n",
            "inner custom attr": "#![erase]\n#[test]\nfn a() {}\n",
            "custom attr in a fn body": "#[test]\nfn a() {\n    #[erase]\n    let _y = 1;\n}\n",
            "custom derive": "#[derive(GenTest)]\nstruct S;\n#[test]\nfn a() {}\n",
            "qualified custom derive": "#[derive(evil::Debug)]\nstruct S;\n#[test]\nfn a() {}\n",
            "malformed derive": "#[derive = \"x\"]\nstruct S;\n#[test]\nfn a() {}\n",
            "alias of test": "use shape_macros::erase as test;\n#[test]\nfn a() {}\n",
            "alias of ignore": "use shape_macros::erase as ignore;\n#[test]\nfn a() {}\n",
            "alias of a std derive": "use evil::Debug;\n#[derive(Debug)]\nstruct S;\n#[test]\nfn a() {}\n",
            "glob import": "use shape_macros::*;\n#[test]\nfn a() {}\n",
            "nested glob import": "use shape_macros::{self, *};\n#[test]\nfn a() {}\n",
            "extern crate": "#[macro_use]\nextern crate shape_macros;\n#[test]\nfn a() {}\n",
            "extern crate plain": "extern crate shape_macros;\n#[test]\nfn a() {}\n",
            "macro_use": "#[macro_use]\nmod m {}\n#[test]\nfn a() {}\n",
            "macro_rules shadows test": "macro_rules! test { () => {}; }\n#[test]\nfn a() {}\n",
            "use in inline mod aliases test":
                "mod m {\n    use shape_macros::erase as test;\n    #[test]\n    fn a() {}\n}\n",
        }
        self.assertEqual(len(shapes), 61)
        for name, source in shapes.items():
            with self.subTest(name):
                self.assertIsNone(self.probe(source, "a"))

    def test_decided_rows_never_start_cargo(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tests").mkdir()
            (root / "tests/x.rs").write_text(self.SUPPORTED, encoding="utf-8")
            real_run = subprocess.run

            def only_the_tool(command, **kwargs):
                joined = " ".join(str(part) for part in command)
                if "split-tool" not in joined or "--workspace" in joined:
                    raise AssertionError(command)
                return real_run(command, **kwargs)

            with mock.patch.object(subprocess, "run", side_effect=only_the_tool):
                self.assertTrue(self.checker.test_exists(root, {"path": "tests/x.rs", "test": "m::c"}))
                self.assertFalse(self.checker.test_exists(root, {"path": "tests/x.rs", "test": "nope"}))

    def test_builtin_attribute_allowlist_is_decided(self):
        source = (
            "#![allow(dead_code)]\n"
            "use std::path::Path;\n"
            "use std::collections::{BTreeMap, HashMap as Map};\n"
            "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]\n"
            "struct S;\n"
            "/// documented\n#[doc = \"x\"]\n#[must_use]\n#[inline]\n#[rustfmt::skip]\n"
            "#[allow(clippy::needless_return)]\n#[warn(unused)]\n#[deny(unused)]\n#[forbid(unsafe_code)]\n"
            "#[expect(unused)]\nfn helper() {}\n"
            "#[test]\n#[should_panic(expected = \"boom\")]\n#[ignore = \"slow\"]\nfn a() { panic!(\"boom\"); }\n"
            "#[cfg(test)]\nmod m {\n    #[test]\n    fn b() {}\n}\n")
        self.assertIs(self.probe(source, "a"), True)
        self.assertIs(self.probe(source, "m::b"), True)
        self.assertIs(self.probe(source, "helper"), False)

    def test_split_child_module_is_followed_only_when_declared(self):
        header = "//! split-from: tests/x.rs\n"
        decl = '#[path = "x/part.rs"]\nmod part;\n#[test]\nfn a() {}\n'
        cases = {
            "declared child with a test": (header + "#[test]\nfn b() {}\n", decl, "part::b", True),
            "declared helper-only child": (header + "fn helper() {}\n", decl, "a", True),
            "child lists no test it lacks": (header + "fn helper() {}\n", decl, "part::b", False),
            "child without the split-from header": ("#[test]\nfn b() {}\n", decl, "a", None),
            "child naming another root": ("//! split-from: tests/y.rs\n#[test]\nfn b() {}\n", decl, "a", None),
            "child with a planted attribute": (header + "#[erase]\n#[test]\nfn b() {}\n", decl, "a", None),
            "child with its own file-backed mod": (header + '#[path = "q.rs"]\nmod q;\n', decl, "a", None),
            "path escaping the directory": (header, '#[path = "../x/part.rs"]\nmod part;\n#[test]\nfn a() {}\n', "a", None),
            "mod without a path attribute": (header, "mod part;\n#[test]\nfn a() {}\n", "a", None),
            "path attribute on an inline mod": (header, '#[path = "x/part.rs"]\nmod part {}\n#[test]\nfn a() {}\n', "a", None),
        }
        for name, (child, root_text, wanted, expected) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "tests/x").mkdir(parents=True)
                (root / "tests/x.rs").write_text(root_text, encoding="utf-8")
                (root / "tests/x/part.rs").write_text(child, encoding="utf-8")
                result = self.checker.static_test_probe(root, {"path": "tests/x.rs", "test": wanted})
                self.assertIs(result, expected)

    def test_generated_include_parts_are_read_in_place(self):
        cases = {
            "test in the part": ("#[test]\nfn a() {}\n", "a", True),
            "test the part lacks": ("#[test]\nfn a() {}\n", "b", False),
            "planted attribute in the part": ("#[erase]\n#[test]\nfn a() {}\n", "a", None),
            "missing part": (None, "a", None),
        }
        for name, (part, wanted, expected) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "tests/x").mkdir(parents=True)
                (root / "tests/x.rs").write_text(
                    'include!("x/part_001.rs");\n', encoding="utf-8")
                if part is not None:
                    (root / "tests/x/part_001.rs").write_text(part, encoding="utf-8")
                self.assertIs(self.checker.static_test_probe(
                    root, {"path": "tests/x.rs", "test": wanted}), expected)

    def test_planted_attribute_macro_falls_back_to_cargo(self):
        planted = "use shape_macros::erase;\n#[erase]\n#[test]\nfn a() {}\n"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tests").mkdir()
            (root / "tests/x.rs").write_text(planted, encoding="utf-8")
            row = {"path": "tests/x.rs", "test": "a"}
            self.assertIsNone(self.checker.static_test_probe(root, row))
            with mock.patch.object(self.checker, "cargo_list_probe", return_value=False) as probe:
                self.assertFalse(self.checker.test_exists(root, row))
            probe.assert_called_once()

    def test_undecidable_row_falls_back_to_the_cargo_listing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tests").mkdir()
            (root / "tests/x.rs").write_text("gen!{}\n#[test]\nfn a() {}\n", encoding="utf-8")
            seen = []
            with mock.patch.object(self.checker, "cargo_list_probe",
                                   side_effect=lambda r, w: seen.append(w["test"]) or True):
                self.assertTrue(self.checker.test_exists(root, {"path": "tests/x.rs", "test": "a"}))
            self.assertEqual(seen, ["a"])

    def test_committed_rust_row_is_decided_statically(self):
        rows = [r for r in json.loads((ROOT / "tests/known-failing.json").read_text())["rows"]
                if str(r.get("path", "")).endswith(".rs")]
        self.assertTrue(rows)
        for committed in rows:
            with self.subTest(committed["test"]):
                self.assertIs(self.checker.static_test_probe(ROOT, committed), True)


class ScopedLegacyDeclarationTests(unittest.TestCase):
    def workflow_with_declaration(self, f, runner, option, cell):
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n"
            "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" \\\n"
            f"            {option} {cell} \\\n"
            "            --known-failing-results \"$out/kf.json\" \\\n"
            f"            --known-failing-runner {runner} \\\n"
            "            --known-failing-host github\n",
            encoding="utf-8")

    def test_public_cli_expected_names_do_not_exempt_run_tree(self):
        f = fixture(self)
        self.workflow_with_declaration(f, "cell:scripts/ci/run-run-tree.sh", "--expected-failure", "profile-cgroup")
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("undeclared expected cells: profile-cgroup", result.stderr)

    def test_run_tree_intermittent_names_do_not_exempt_public_cli(self):
        f = fixture(self)
        cell = "privileged_run_tree_arming_exhaustion_still_stages_and_counts"
        self.workflow_with_declaration(f, "cell:scripts/qualify-public-cli.sh", "--intermittent-failure", cell)
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("undeclared intermittent cells", result.stderr)


class PythonProducerProcessTests(unittest.TestCase):
    def write_suite(self, temp, body):
        suite = temp / "test_sample.py"
        suite.write_text(body, encoding="utf-8")
        return suite

    def test_custom_typed_exception_signature_is_exact_and_message_free(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            suite = self.write_suite(temp,
                "import unittest\n"
                "class TypedFailure(AssertionError):\n"
                "    def __init__(self):\n"
                "        super().__init__('raw prose that must not be copied')\n"
                "        self.p11scope_signature = {'cell': 'X', 'branch': 'sign_not_attributed'}\n"
                "class Sample(unittest.TestCase):\n"
                "    def test_fail(self): raise TypedFailure()\n"
                "if __name__ == '__main__': unittest.main()\n")
            fragment = temp / "fragment.json"
            result = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/typed-python-suite.py"),
                                     str(suite), str(fragment)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            data = json.loads(fragment.read_text())
            self.assertEqual(data["results"][0]["signature"], {"cell": "X", "branch": "sign_not_attributed"})

    def test_teardown_module_error_is_a_typed_suite_event(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            suite = self.write_suite(temp,
                "import unittest\n"
                "class Sample(unittest.TestCase):\n"
                "    def test_pass(self): pass\n"
                "def tearDownModule(): raise AssertionError('module teardown failed')\n"
                "if __name__ == '__main__': unittest.main()\n")
            fragment = temp / "fragment.json"
            result = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/typed-python-suite.py"),
                                     str(suite), str(fragment)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            data = json.loads(fragment.read_text())
            self.assertIn("suite_events", data)
            self.assertEqual(data["suite_events"][0]["event"], "tearDownModule")
            self.assertEqual(data["suite_events"][0]["state"], "error")
            self.assertNotIn("module teardown failed", json.dumps(data["suite_events"]))

    def test_merge_adds_process_integrity_rows_and_detects_unexplained_exit(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py", "python_suite_runner_under_test")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            fragment = temp / "fragment.json"
            write_json(fragment, {
                "schema": "p11scope/python-suite-fragment/v1",
                "path": "tests/python/test_sample.py",
                "invocation": [],
                "process_exit": 1,
                "complete": True,
                "selection": [{"test": "Sample.test_pass"}],
                "results": [{"test": "Sample.test_pass", "state": "passed", "signature": None}],
                "suite_events": [],
            })
            output = temp / "merged.json"
            problems = runner.merge_typed_fragments([(fragment, "test_sample.py", [])], output, "github")
            data = json.loads(output.read_text())
            rows = {(item["test"]): item for item in data["results"]}
            self.assertIn("<suite-process>", rows)
            self.assertEqual(rows["<suite-process>"]["state"], "failed")
            self.assertIn((str(fragment), "test_sample.py", []), problems)

    def test_merge_makes_module_events_unlisted_failures_not_passes(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py", "python_suite_runner_module_events")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            fragment = temp / "fragment.json"
            write_json(fragment, {
                "schema": "p11scope/python-suite-fragment/v1",
                "path": "tests/python/test_sample.py",
                "invocation": [],
                "process_exit": 1,
                "complete": True,
                "selection": [{"test": "Sample.test_pass"}],
                "results": [{"test": "Sample.test_pass", "state": "passed", "signature": None}],
                "suite_events": [{"event": "tearDownModule", "state": "error",
                                   "signature": {"branch": "error", "oracle": "unittest", "exception": "AssertionError"}}],
            })
            output = temp / "merged.json"
            runner.merge_typed_fragments([(fragment, "test_sample.py", [])], output, "github")
            data = json.loads(output.read_text())
            rows = {item["test"]: item for item in data["results"]}
            self.assertEqual(rows["<suite-events>"]["state"], "failed")
            self.assertEqual(rows["<suite-process>"]["state"], "passed")


class WorkflowScanTests(unittest.TestCase):
    def workflow_with_run_block(self, f, body):
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n" + body,
            encoding="utf-8")

    def test_unparsable_step_mentioning_checker_is_reported(self):
        for mention in ("scripts/ci/check-cell-results.py", "scripts/ci/run-cell-script.sh"):
            with self.subTest(mention=mention):
                f = fixture(self)
                self.workflow_with_run_block(
                    f, f"          python3 -I {mention} \"$out/results.jsonl --require x\n")
                result = f.run_checker()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unparsable step mentions a cell checker", result.stderr)

    def test_unparsable_step_without_checker_stays_silent(self):
        f = fixture(self)
        self.workflow_with_run_block(f, "          echo \"oops --require x\n")
        result = f.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_workflow_invocation_count_is_pinned(self):
        checker = load_script(CHECKER, "known_failing_checker_scan_count")
        invocations, problems = checker.workflow_invocations(ROOT)
        self.assertEqual(problems, [])
        # 18: the 14 known-failing-era invocations plus the package-preview
        # container-image cell (typed with the verify-container-image runner)
        # and the --module-only CLI cell (run-module-only-cli runner); 2 for
        # the nested-call cell, its run and its results gate; 2 more because
        # each pinned provider has its own step instead of one matrix step.
        self.assertEqual(len(invocations), 20)
        self.assertEqual(
            sum(item["runner"] == "cell:scripts/ci/run-module-only-cli.sh"
                for item in invocations), 1)

    def test_yaml_workflow_scans_like_yml(self):
        checker = load_script(CHECKER, "known_failing_checker_yaml_pair")
        body = ("jobs:\n  test:\n    steps:\n      - run: |\n"
                "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
                "--expected-failure pair-cell"
                " --known-failing-results \"$out/kf.json\""
                " --known-failing-runner cell:scripts/ci/cells.sh"
                " --known-failing-host github\n")
        scans = {}
        for extension in (".yml", ".yaml"):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / ".github/workflows").mkdir(parents=True)
                (root / f".github/workflows/main{extension}").write_text(body, encoding="utf-8")
                invocations, problems = checker.workflow_invocations(root)
                self.assertEqual(problems, [])
                self.assertEqual(len(invocations), 1)
                scans[extension] = invocations[0]
        self.assertTrue(scans[".yaml"]["workflow"].endswith("main.yaml"))
        normalized = dict(scans[".yaml"])
        normalized["workflow"] = scans[".yml"]["workflow"]
        self.assertEqual(normalized, scans[".yml"])
        self.assertEqual(scans[".yaml"]["expected"], ["pair-cell"])

    def test_yaml_undeclared_expected_cell_is_refused(self):
        f = fixture(self)
        f.registry()
        f.shell_cell(declared="yaml-cell")
        (f.root / ".github/workflows/main.yml").rename(f.root / ".github/workflows/main.yaml")
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("undeclared expected cells: yaml-cell", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_unknown_workflow_directory_entry_is_refused(self):
        f = fixture(self)
        (f.root / ".github/workflows/README.txt").write_text("notes\n", encoding="utf-8")
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("unknown workflow directory entry", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        g = fixture(self)
        (g.root / ".github/workflows/archive").mkdir()
        result = g.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("unknown workflow directory entry", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_trailing_unknown_workflow_entry_is_refused(self):
        f = fixture(self)
        (f.root / ".github/workflows/zzz-notes.txt").write_text("notes\n", encoding="utf-8")
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("unknown workflow directory entry", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_unlistable_workflow_directory_is_typed(self):
        checker = load_script(CHECKER, "known_failing_checker_wf_unlistable")
        real_scandir = os.scandir

        def guarded(path, *args, **kwargs):
            if str(path).endswith(".github/workflows"):
                raise PermissionError(13, "Permission denied", str(path))
            return real_scandir(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".github/workflows").mkdir(parents=True)
            (root / ".github/workflows/main.yml").write_text("jobs: {}\n", encoding="utf-8")
            with mock.patch("os.scandir", side_effect=guarded):
                invocations, problems = checker.workflow_invocations(root)
            self.assertEqual(invocations, [])
            self.assertEqual(len(problems), 1)
            self.assertIn("cannot list workflow directory", problems[0])

    def test_deeply_nested_workflow_is_typed_refusal(self):
        checker = load_script(CHECKER, "known_failing_checker_deep_yaml")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".github/workflows").mkdir(parents=True)
            deep = "".join("  " * i + "k%d:\n" % i for i in range(600)) + "  " * 600 + "v\n"
            (root / ".github/workflows/main.yml").write_text(deep, encoding="utf-8")
            invocations, problems = checker.workflow_invocations(root)
            self.assertEqual(invocations, [])
            self.assertEqual(len(problems), 1)
            self.assertIn("cannot parse workflow", problems[0])

    def test_trailing_unparsable_step_is_refused(self):
        f = fixture(self)
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: echo ok\n"
            "      - run: |\n"
            "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl --require x\n",
            encoding="utf-8")
        result = f.run_checker()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("unparsable step mentions a cell checker", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


class ShutdownCrashTests(unittest.TestCase):
    CRASH_BODY = (
        "import atexit\nimport os\nimport signal\nimport unittest\n"
        "class Crash(unittest.TestCase):\n"
        "    def test_ok(self): pass\n"
        "atexit.register(lambda: os.kill(os.getpid(), signal.SIGSEGV))\n"
        "if __name__ == '__main__': unittest.main()\n")

    def test_atexit_crash_fails_typed_run(self):
        f = fixture(self)
        shutil.copy2(ROOT / "scripts/run-python-suites.py",
                     f.root / "scripts/run-python-suites.py")
        shutil.copy2(ROOT / "scripts/check-known-failing.py",
                     f.root / "scripts/check-known-failing.py")
        suite = f.root / "tests/python/test_crash_atexit.py"
        suite.parent.mkdir(parents=True, exist_ok=True)
        suite.write_text(self.CRASH_BODY, encoding="utf-8")
        runner = load_script(f.root / "scripts/run-python-suites.py",
                             "python_suite_runner_shutdown_crash")
        runner.RUN = [("test_crash_atexit.py", [])]
        merged = f.root / "merged.json"
        env = {"P11SCOPE_KNOWN_FAILING_RESULTS": str(merged),
               "P11SCOPE_KNOWN_FAILING_HOST": "github"}
        with mock.patch.dict(os.environ, env):
            failed = runner.run_suites(set())
        self.assertTrue(failed, "an atexit crash must fail the typed run")
        document = json.loads(merged.read_text(encoding="utf-8"))
        rows = {item["test"]: item for item in document["results"]}
        self.assertEqual(rows["<suite-process>"]["state"], "failed")
        self.assertEqual(rows["<suite-process>"]["signature"]["branch"],
                         "process_exit_inconsistent")


class FragmentAdmissionTests(unittest.TestCase):
    TEMPLATE = (
        '{"schema": "p11scope/python-suite-fragment/v1", '
        '"path": "tests/python/test_sample.py", "invocation": [], '
        '"process_exit": %s, "complete": true, '
        '"selection": [{"test": "Sample.test_x"}], '
        '"results": [{"test": "Sample.test_x", "state": "failed", '
        '"signature": {"cell": "X", "branch": "B"}}], "suite_events": []}\n')

    def merge_text(self, text):
        runner = load_script(ROOT / "scripts/run-python-suites.py",
                             "python_suite_runner_admission")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            fragment = temp / "fragment.json"
            fragment.write_text(text, encoding="utf-8")
            output = temp / "merged.json"
            problems = runner.merge_typed_fragments(
                [(fragment, "test_sample.py", [], 1)], output, "github")
            document = json.loads(output.read_text(encoding="utf-8"))
            rows = {item["test"]: item for item in document["results"]}
            return problems, rows["<suite-process>"]

    def test_boolean_process_exit_is_fragment_invalid(self):
        problems, process = self.merge_text(self.TEMPLATE % "true")
        self.assertTrue(problems)
        self.assertEqual(process["state"], "failed")
        self.assertEqual(process["signature"]["branch"], "fragment_invalid")

    def test_duplicate_fragment_keys_are_fragment_invalid(self):
        text = self.TEMPLATE % "1"
        text = text.replace('{"schema":', '{"process_exit": 0, "schema":', 1)
        problems, process = self.merge_text(text)
        self.assertTrue(problems)
        self.assertEqual(process["state"], "failed")
        self.assertEqual(process["signature"]["branch"], "fragment_invalid")

    def test_wellformed_failure_merges_clean(self):
        problems, process = self.merge_text(self.TEMPLATE % "1")
        self.assertEqual(problems, [])
        self.assertEqual(process["state"], "passed")

    def test_null_and_scalar_fragments_are_fragment_invalid(self):
        for text in ("null", "0", "[]", "true", "{oops"):
            with self.subTest(text=text):
                runner = load_script(ROOT / "scripts/run-python-suites.py",
                                     "python_suite_runner_null_doc")
                with tempfile.TemporaryDirectory() as temporary:
                    temp = Path(temporary)
                    fragment = temp / "fragment.json"
                    fragment.write_text(text + "\n", encoding="utf-8")
                    output = temp / "merged.json"
                    problems = runner.merge_typed_fragments(
                        [(fragment, "test_sample.py", [], 0)], output, "github")
                    document = json.loads(output.read_text(encoding="utf-8"))
                    rows = {item["test"]: item for item in document["results"]}
                    self.assertTrue(problems)
                    self.assertEqual(rows["<suite-process>"]["state"], "failed")
                    self.assertEqual(rows["<suite-process>"]["signature"]["branch"],
                                     "fragment_invalid")

    def test_missing_fragment_is_fragment_invalid(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py",
                             "python_suite_runner_absent_fragment")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            output = temp / "merged.json"
            problems = runner.merge_typed_fragments(
                [(temp / "absent.json", "test_sample.py", [], 1)], output, "github")
            document = json.loads(output.read_text(encoding="utf-8"))
            rows = {item["test"]: item for item in document["results"]}
            self.assertTrue(problems)
            self.assertEqual(rows["<suite-process>"]["state"], "failed")
            self.assertEqual(rows["<suite-process>"]["signature"]["branch"],
                             "fragment_invalid")

    def test_trailing_malformed_suite_event_is_fragment_invalid(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py",
                             "python_suite_runner_trailing_event")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            fragment = temp / "fragment.json"
            write_json(fragment, {
                "schema": "p11scope/python-suite-fragment/v1",
                "path": "tests/python/test_sample.py", "invocation": [], "process_exit": 1,
                "complete": True,
                "selection": [{"test": "Sample.test_x"}],
                "results": [{"test": "Sample.test_x", "state": "failed",
                             "signature": {"cell": "X", "branch": "B"}}],
                "suite_events": [
                    {"event": "tearDownModule", "state": "passed", "signature": None},
                    {"event": "tearDownModule", "state": "failed", "signature": 42},
                ],
            })
            output = temp / "merged.json"
            problems = runner.merge_typed_fragments(
                [(fragment, "test_sample.py", [], 1)], output, "github")
            document = json.loads(output.read_text(encoding="utf-8"))
            rows = {item["test"]: item for item in document["results"]}
            self.assertTrue(problems)
            self.assertEqual(rows["<suite-process>"]["state"], "failed")
            self.assertEqual(rows["<suite-process>"]["signature"]["branch"],
                             "fragment_invalid")

    def test_undecodable_fragment_is_fragment_invalid(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py",
                             "python_suite_runner_undecodable")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            fragment = temp / "fragment.json"
            fragment.write_bytes(b'{"process_exit": \xff}\n')
            output = temp / "merged.json"
            problems = runner.merge_typed_fragments(
                [(fragment, "test_sample.py", [], 1)], output, "github")
            document = json.loads(output.read_text(encoding="utf-8"))
            rows = {item["test"]: item for item in document["results"]}
            self.assertTrue(problems)
            self.assertEqual(rows["<suite-process>"]["state"], "failed")
            self.assertEqual(rows["<suite-process>"]["signature"]["branch"],
                             "fragment_invalid")

    def test_nonstring_suite_event_state_is_fragment_invalid(self):
        for literal in ("[]", "{}", "1", "null", "true"):
            with self.subTest(literal=literal):
                problems, rows = self.merge_event_text(literal, 0)
                self.assertTrue(problems)
                self.assertEqual(rows["<suite-process>"]["state"], "failed")
                self.assertEqual(rows["<suite-process>"]["signature"]["branch"],
                                 "fragment_invalid")

    EVENT_TEMPLATE = (
        '{"schema": "p11scope/python-suite-fragment/v1", '
        '"path": "tests/python/test_sample.py", "invocation": [], '
        '"process_exit": %d, "complete": true, '
        '"selection": [{"test": "Sample.test_pass"}], '
        '"results": [{"test": "Sample.test_pass", "state": "passed", "signature": null}], '
        '"suite_events": [{"event": "tearDownModule", "state": %s, '
        '"signature": {"branch": "error", "oracle": "unittest", '
        '"exception": "AssertionError"}}]}\n')

    def merge_event_text(self, state_literal, process_exit):
        runner = load_script(ROOT / "scripts/run-python-suites.py",
                             "python_suite_runner_event_vocab")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            fragment = temp / "fragment.json"
            fragment.write_text(self.EVENT_TEMPLATE % (process_exit, state_literal),
                                encoding="utf-8")
            output = temp / "merged.json"
            problems = runner.merge_typed_fragments(
                [(fragment, "test_sample.py", [], process_exit)], output, "github")
            document = json.loads(output.read_text(encoding="utf-8"))
            return problems, {item["test"]: item for item in document["results"]}

    def test_unknown_suite_event_state_is_fragment_invalid(self):
        for state in ("eror", "not_a_state"):
            with self.subTest(state=state):
                problems, rows = self.merge_event_text(f'"{state}"', 0)
                self.assertTrue(problems)
                self.assertEqual(rows["<suite-process>"]["state"], "failed")
                self.assertEqual(rows["<suite-process>"]["signature"]["branch"],
                                 "fragment_invalid")

    def test_known_suite_event_error_stays_typed_failure(self):
        problems, rows = self.merge_event_text('"error"', 1)
        self.assertEqual(problems, [])
        self.assertEqual(rows["<suite-events>"]["state"], "failed")
        self.assertEqual(rows["<suite-events>"]["signature"]["events"][0]["event"],
                         "tearDownModule")


class UnlistedSkipTests(unittest.TestCase):
    BODY = ("import unittest\n"
            "class Sample(unittest.TestCase):\n"
            "    def test_x(self): self.skipTest('no tool')\n"
            "class Whole(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def setUpClass(cls): raise unittest.SkipTest('no object')\n"
            "    def test_y(self): pass\n"
            "class Part(unittest.TestCase):\n"
            "    def test_z(self):\n"
            "        with self.subTest(case=1): self.skipTest('no case')\n"
            "if __name__ == '__main__': unittest.main()\n")
    TESTS = ("Sample.test_x", "Whole.test_y", "Part.test_z")

    def run_skipping_suite(self, listed, env=None):
        f = fixture(self)
        for script in ("run-python-suites.py", "typed-python-suite.py",
                       "check-known-failing.py"):
            shutil.copy2(ROOT / "scripts" / script, f.root / "scripts" / script)
        suite = f.root / "tests/python/test_sample.py"
        suite.parent.mkdir(parents=True, exist_ok=True)
        suite.write_text(self.BODY, encoding="utf-8")
        if listed is not None:
            (f.root / "scripts/python-suite-skips.json").write_text(json.dumps(
                {"schema": "p11scope/python-suite-skips/v1",
                 "skips": [{"suite": "test_sample.py", "test": test,
                            "reason": "test"} for test in listed]}),
                encoding="utf-8")
        runner = load_script(f.root / "scripts/run-python-suites.py",
                             "python_suite_runner_skips")
        runner.RUN = [("test_sample.py", [])]
        full_env = {"PATH": os.environ.get("PATH", "")}
        full_env.update(env or {})
        with mock.patch.dict(os.environ, full_env, clear=True):
            return runner.run_suites(set())

    def test_no_list_refuses_every_kind_of_skip(self):
        failed = self.run_skipping_suite(None)
        self.assertEqual(sorted(failed), sorted(
            f"test_sample.py: unlisted skip {test}" for test in self.TESTS))

    def test_listed_skips_pass(self):
        self.assertEqual(self.run_skipping_suite(self.TESTS), [])

    def test_one_unlisted_skip_fails(self):
        self.assertEqual(self.run_skipping_suite(self.TESTS[:2]),
                         ["test_sample.py: unlisted skip Part.test_z"])

    def test_a_list_row_without_a_reason_is_refused(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py",
                             "python_suite_runner_skip_list")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "skips.json"
            path.write_text(json.dumps(
                {"schema": "p11scope/python-suite-skips/v1",
                 "skips": [{"suite": "a.py", "test": "A.b", "reason": " "}]}),
                encoding="utf-8")
            with self.assertRaises(ValueError):
                runner.load_allowed_skips(path)

    def test_the_checked_in_list_loads(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py",
                             "python_suite_runner_skip_tree")
        allowed = runner.load_allowed_skips(runner.SKIPS)
        self.assertTrue(allowed)
        registered = {name for name, _ in runner.RUN} | set(runner.DRIVEN)
        self.assertEqual({suite for suite, _ in allowed} - registered, set())


class TypedEnvironmentTests(unittest.TestCase):
    BODY = ("import unittest\nclass Sample(unittest.TestCase):\n"
            "    def test_x(self): pass\n"
            "if __name__ == '__main__': unittest.main()\n")

    def run_tiny_suite(self, env):
        f = fixture(self)
        shutil.copy2(ROOT / "scripts/run-python-suites.py",
                     f.root / "scripts/run-python-suites.py")
        shutil.copy2(ROOT / "scripts/check-known-failing.py",
                     f.root / "scripts/check-known-failing.py")
        suite = f.root / "tests/python/test_sample.py"
        suite.parent.mkdir(parents=True, exist_ok=True)
        suite.write_text(self.BODY, encoding="utf-8")
        runner = load_script(f.root / "scripts/run-python-suites.py",
                             "python_suite_runner_typed_env")
        runner.RUN = [("test_sample.py", [])]
        merged = f.root / "merged.json"
        full_env = {"PATH": os.environ.get("PATH", "")}
        full_env.update(env)
        if "P11SCOPE_KNOWN_FAILING_RESULTS" in full_env:
            full_env["P11SCOPE_KNOWN_FAILING_RESULTS"] = str(merged)
        with mock.patch.dict(os.environ, full_env, clear=True):
            return runner.run_suites(set())

    def test_partial_typed_environment_fails_typed(self):
        failed = self.run_tiny_suite({"P11SCOPE_KNOWN_FAILING_RESULTS": "x"})
        self.assertIn("typed-result configuration", " ".join(failed))

    def test_runner_only_typed_environment_fails_typed(self):
        failed = self.run_tiny_suite(
            {"P11SCOPE_KNOWN_FAILING_RUNNER": "python-suite-strict-browser"})
        self.assertIn("typed-result configuration", " ".join(failed))

    def test_missing_typed_environment_runs_untyped(self):
        self.assertEqual(self.run_tiny_suite({}), [])

    def test_merge_runner_param_names_the_stream(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py", "python_suite_runner_stream")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            fragment = temp / "fragment.json"
            fragment.write_text(
                '{"schema": "p11scope/python-suite-fragment/v1", '
                '"path": "tests/python/test_sample.py", "invocation": [], '
                '"process_exit": 0, "complete": true, '
                '"selection": [{"test": "Sample.test_x"}], '
                '"results": [{"test": "Sample.test_x", "state": "passed", "signature": null}], '
                '"suite_events": []}\n', encoding="utf-8")
            strict = temp / "strict.json"
            self.assertEqual(
                runner.merge_typed_fragments(
                    [(fragment, "test_sample.py", [], 0)], strict, "github",
                    runner="python-suite-strict-browser"), [])
            self.assertEqual(
                json.loads(strict.read_text(encoding="utf-8"))["runner"],
                "python-suite-strict-browser")
            plain = temp / "plain.json"
            self.assertEqual(
                runner.merge_typed_fragments(
                    [(fragment, "test_sample.py", [], 0)], plain, "github"), [])
            self.assertEqual(
                json.loads(plain.read_text(encoding="utf-8"))["runner"], "python-suite")

    STRICT_FAILING_BODY = (
        "import unittest\n"
        "class TypedFailure(AssertionError):\n"
        "    def __init__(self):\n"
        "        super().__init__('raw prose that must not be copied')\n"
        "        self.p11scope_signature = {'cell': 'X', 'branch': 'B'}\n"
        "class Sample(unittest.TestCase):\n"
        "    def test_x(self): raise TypedFailure()\n"
        "if __name__ == '__main__': unittest.main()\n")

    def test_strict_absorption_returns_success_on_covered_failure(self):
        f = fixture(self)
        f.registry()
        shutil.copy2(ROOT / "scripts/run-python-suites.py",
                     f.root / "scripts/run-python-suites.py")
        shutil.copy2(ROOT / "scripts/check-known-failing.py",
                     f.root / "scripts/check-known-failing.py")
        # Borrow a production-registered suite name so the file-based RUN
        # proof holds; only the file content is the tiny failing body.
        suite = f.root / "tests/python/test_known_failing.py"
        suite.parent.mkdir(parents=True, exist_ok=True)
        suite.write_text(self.STRICT_FAILING_BODY, encoding="utf-8")
        runner = load_script(f.root / "scripts/run-python-suites.py",
                             "python_suite_runner_absorb")
        runner.RUN = [("test_known_failing.py", [])]
        f.rows([row(runner="python-suite-strict-browser",
                    path="tests/python/test_known_failing.py")])
        merged = f.root / "merged.json"
        full_env = {"PATH": os.environ.get("PATH", ""),
                    "P11SCOPE_KNOWN_FAILING_RESULTS": str(merged),
                    "P11SCOPE_KNOWN_FAILING_HOST": "github",
                    "P11SCOPE_KNOWN_FAILING_RUNNER": "python-suite-strict-browser"}
        with mock.patch.dict(os.environ, full_env, clear=True):
            self.assertEqual(runner.run_suites(set()), [])
        document = json.loads(merged.read_text(encoding="utf-8"))
        self.assertEqual(document["runner"], "python-suite-strict-browser")
        judged = f.run_checker("--results", str(merged))
        self.assertEqual(judged.returncode, 0, judged.stderr)
        self.assertIn("1 expected failures", judged.stdout)

    def test_typed_runner_env_reaches_the_merged_document(self):
        f = fixture(self)
        shutil.copy2(ROOT / "scripts/run-python-suites.py",
                     f.root / "scripts/run-python-suites.py")
        shutil.copy2(ROOT / "scripts/check-known-failing.py",
                     f.root / "scripts/check-known-failing.py")
        suite = f.root / "tests/python/test_sample.py"
        suite.parent.mkdir(parents=True, exist_ok=True)
        suite.write_text(self.BODY, encoding="utf-8")
        runner = load_script(f.root / "scripts/run-python-suites.py",
                             "python_suite_runner_env_stream")
        runner.RUN = [("test_sample.py", [])]
        merged = f.root / "merged.json"
        full_env = {"PATH": os.environ.get("PATH", ""),
                    "P11SCOPE_KNOWN_FAILING_RESULTS": str(merged),
                    "P11SCOPE_KNOWN_FAILING_HOST": "github",
                    "P11SCOPE_KNOWN_FAILING_RUNNER": "python-suite-strict-browser"}
        with mock.patch.dict(os.environ, full_env, clear=True):
            self.assertEqual(runner.run_suites(set()), [])
        self.assertEqual(json.loads(merged.read_text(encoding="utf-8"))["runner"],
                         "python-suite-strict-browser")

    def test_merge_output_directory_fails_typed(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py", "python_suite_runner_output_dir")
        with tempfile.TemporaryDirectory() as temporary:
            blocked = Path(temporary) / "out.json"
            blocked.mkdir()
            self.assertIsNone(runner.merge_typed_fragments([], blocked, "github"))

    def test_typed_output_directory_fails_run(self):
        f = fixture(self)
        shutil.copy2(ROOT / "scripts/run-python-suites.py",
                     f.root / "scripts/run-python-suites.py")
        shutil.copy2(ROOT / "scripts/check-known-failing.py",
                     f.root / "scripts/check-known-failing.py")
        suite = f.root / "tests/python/test_sample.py"
        suite.parent.mkdir(parents=True, exist_ok=True)
        suite.write_text(self.BODY, encoding="utf-8")
        runner = load_script(f.root / "scripts/run-python-suites.py",
                             "python_suite_runner_output_env")
        runner.RUN = [("test_sample.py", [])]
        blocked = f.root / "out.json"
        blocked.mkdir()
        full_env = {"PATH": os.environ.get("PATH", ""),
                    "P11SCOPE_KNOWN_FAILING_RESULTS": str(blocked),
                    "P11SCOPE_KNOWN_FAILING_HOST": "github"}
        with mock.patch.dict(os.environ, full_env, clear=True):
            failed = runner.run_suites(set())
        self.assertIn("typed-result output", failed)


class CliUsageTests(unittest.TestCase):
    def test_checker_usage_error_is_typed(self):
        result = subprocess.run([sys.executable, "-I", str(CHECKER), "--bogus-flag"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)

    def test_runner_unknown_suite_is_typed(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py", "python_suite_runner_cli")
        self.assertEqual(runner.main(["no-such-suite.py"]), 2)

    def test_wrapper_usage_error_is_typed(self):
        wrapper = load_script(ROOT / "scripts/typed-python-suite.py", "typed_python_suite_cli")
        self.assertEqual(wrapper.main([]), 2)

    def test_privileged_converter_usage_error_is_typed(self):
        converter = ROOT / "scripts/ci/privileged-lib-results.py"
        result = subprocess.run([sys.executable, "-I", str(converter)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage: privileged-lib-results.py", result.stderr)


class EntryGuardTests(unittest.TestCase):
    TOOLS = (
        ("known_failing", "scripts/check-known-failing.py"),
        ("run_suites", "scripts/run-python-suites.py"),
        ("typed_wrapper", "scripts/typed-python-suite.py"),
        ("cell_results", "scripts/ci/check-cell-results.py"),
        ("privileged_results", "scripts/ci/privileged-lib-results.py"),
        ("ignored_tests", "scripts/check-ignored-tests.py"),
    )

    def assert_guarded(self, label, exc):
        for tool, relative in self.TOOLS:
            with self.subTest(tool=tool, exc=type(exc).__name__):
                module = load_script(ROOT / relative, f"entry_guard_{tool}_{label}")
                with mock.patch.object(module, "main", side_effect=exc):
                    stream = io.StringIO()
                    with contextlib.redirect_stderr(stream):
                        code = module.entry([])
                self.assertEqual(code, 1)
                self.assertIn("internal refusal", stream.getvalue())
                self.assertIn(type(exc).__name__, stream.getvalue())

    def test_oserror_is_a_typed_refusal(self):
        self.assert_guarded("oserror", OSError("boom"))

    def test_recursion_error_is_a_typed_refusal(self):
        self.assert_guarded("recursion", RecursionError())

    def test_type_error_is_a_typed_refusal(self):
        self.assert_guarded("type", TypeError("boom"))

    def test_value_error_is_a_typed_refusal(self):
        self.assert_guarded("value", ValueError("boom"))

    def test_key_error_is_a_typed_refusal(self):
        self.assert_guarded("key", KeyError("boom"))

    def test_unicode_error_is_a_typed_refusal(self):
        self.assert_guarded("unicode", UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"))


class WrapperFileTests(unittest.TestCase):
    def run_wrapper(self, temp, suite_arg):
        fragment = temp / "fragment.json"
        result = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts/typed-python-suite.py"),
             str(suite_arg), str(fragment)],
            capture_output=True, text=True)
        return result, fragment

    def test_missing_suite_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, fragment = self.run_wrapper(temp, temp / "absent.py")
            self.assertNotEqual(result.returncode, 0)
            document = json.loads(fragment.read_text(encoding="utf-8"))
            self.assertFalse(document["complete"])

    def test_syntax_broken_suite_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            suite = temp / "test_broken.py"
            suite.write_text("def broken(:\n", encoding="utf-8")
            result, fragment = self.run_wrapper(temp, suite)
            self.assertNotEqual(result.returncode, 0)
            document = json.loads(fragment.read_text(encoding="utf-8"))
            self.assertFalse(document["complete"])

    def test_empty_suite_completes_false(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            suite = temp / "test_empty.py"
            suite.write_text("", encoding="utf-8")
            _result, fragment = self.run_wrapper(temp, suite)
            document = json.loads(fragment.read_text(encoding="utf-8"))
            self.assertFalse(document["complete"])


class DriverReadTests(unittest.TestCase):
    def test_unreadable_driver_reports_typed(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py", "python_suite_runner_driver")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "driver").mkdir()
            (temp / "driver/bad.py").write_bytes(b"x = \xff\n")
            read = runner.read_driver(temp)
            self.assertIsNone(read("driver/bad.py"))
            self.assertIsNone(read("driver/absent.py"))
            problems = runner.registry_problems(set(), [], {"x.py": "driver/bad.py"}, {}, read)
            self.assertTrue(any("does not exist" in problem for problem in problems))

    def test_unregistered_suite_file_is_refused(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py", "python_suite_runner_unregistered")
        problems = runner.registry_problems({"test_ghost.py"}, [], {}, {},
                                            runner.read_driver(ROOT))
        self.assertEqual(problems, ["tests/python/test_ghost.py is not registered: add it to RUN, "
                                    "DRIVEN or EXCLUDED in scripts/run-python-suites.py"])

    def test_unregistered_trailing_suite_file_is_refused(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py", "python_suite_runner_walk")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "tests/python").mkdir(parents=True)
            (temp / "tests/python/test_a.py").write_text("x = 1\n", encoding="utf-8")
            (temp / "tests/python/test_zzz_ghost.py").write_text("x = 1\n", encoding="utf-8")
            present, scan_problems = runner.present_suites(temp)
            self.assertEqual(scan_problems, [])
            problems = runner.registry_problems(
                present, [("test_a.py", [])], {}, {}, runner.read_driver(temp))
            self.assertEqual(problems, ["tests/python/test_zzz_ghost.py is not registered: add it to RUN, "
                                        "DRIVEN or EXCLUDED in scripts/run-python-suites.py"])

    def test_undecodable_suite_filename_is_refused(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py", "python_suite_runner_badname")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "tests/python").mkdir(parents=True)
            bad = os.path.join(bytes(temp / "tests/python"), b"test_\xff6.py")
            with open(bad, "wb") as handle:
                handle.write(b"x = 1\n")
            present, scan_problems = runner.present_suites(temp)
            self.assertEqual(scan_problems, [])
            problems = runner.registry_problems(
                present, [], {}, {}, runner.read_driver(temp))
            self.assertEqual(len(problems), 1)
            self.assertIn("is not registered", problems[0])

    def test_unreadable_suite_directory_refuses_empty_registry(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py",
                             "python_suite_runner_empty_scan")
        runner.RUN = []
        runner.DRIVEN = {}
        runner.EXCLUDED = {}
        real_scandir = os.scandir

        def guarded(path, *args, **kwargs):
            if str(path).rstrip("/").endswith("tests/python"):
                raise PermissionError(13, "Permission denied", str(path).rstrip("/"))
            return real_scandir(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "tests/python").mkdir(parents=True)
            (temp / "tests/python/test_hidden.py").write_text("x = 1\n", encoding="utf-8")
            with mock.patch("os.scandir", side_effect=guarded):
                blocked = runner.check(temp)
            self.assertEqual(len(blocked), 1)
            self.assertIn("cannot list suite directory", blocked[0])
            (temp / "tests/python/test_hidden.py").unlink()
            self.assertEqual(runner.check(temp), [])

    def test_unlistable_suite_directory_refuses_members(self):
        runner = load_script(ROOT / "scripts/run-python-suites.py", "python_suite_runner_unlistable")
        real_scandir = os.scandir

        def guarded(path, *args, **kwargs):
            if str(path).rstrip("/").endswith("tests/python"):
                raise PermissionError(13, "Permission denied", str(path).rstrip("/"))
            return real_scandir(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "tests/python").mkdir(parents=True)
            (temp / "tests/python/test_a.py").write_text("x = 1\n", encoding="utf-8")
            with mock.patch("os.scandir", side_effect=guarded):
                present, scan_problems = runner.present_suites(temp)
            self.assertEqual(present, set())
            self.assertEqual(len(scan_problems), 1)
            self.assertIn("cannot list suite directory", scan_problems[0])
            problems = runner.registry_problems(
                present, [("test_a.py", [])], {}, {}, runner.read_driver(temp))
            self.assertTrue(any("test_a.py" in problem and "does not exist" in problem
                                for problem in problems))


class ScopeSkipTests(unittest.TestCase):
    CLASS_SKIP_BODY = (
        "import unittest\n"
        "class Skipped(unittest.TestCase):\n"
        "    @classmethod\n"
        "    def setUpClass(cls): raise unittest.SkipTest('no gcc-m32 on this host')\n"
        "    def test_a(self): pass\n"
        "    def test_b(self): pass\n"
        "class Lively(unittest.TestCase):\n"
        "    def test_c(self): pass\n"
        "if __name__ == '__main__': unittest.main()\n")
    MODULE_SKIP_BODY = (
        "import unittest\n"
        "def setUpModule(): raise unittest.SkipTest('no pkcs11.h on this host')\n"
        "class Probe(unittest.TestCase):\n"
        "    def test_a(self): pass\n"
        "    def test_b(self): pass\n"
        "if __name__ == '__main__': unittest.main()\n")
    CLASS_ERROR_BODY = (
        "import unittest\n"
        "class Probe(unittest.TestCase):\n"
        "    @classmethod\n"
        "    def setUpClass(cls): raise RuntimeError('fixture exploded')\n"
        "    def test_a(self): pass\n"
        "if __name__ == '__main__': unittest.main()\n")

    def run_scope_suite(self, body):
        f = fixture(self)
        suite = f.root / "tests/python/test_sample.py"
        suite.parent.mkdir(parents=True, exist_ok=True)
        suite.write_text(body, encoding="utf-8")
        fragment = f.root / "fragment.json"
        run = subprocess.run(
            [sys.executable, "-I", "scripts/typed-python-suite.py",
             "tests/python/test_sample.py", str(fragment)],
            cwd=f.root, capture_output=True, text=True, timeout=60)
        data = json.loads(fragment.read_text(encoding="utf-8"))
        return f, run, data, fragment

    def merge_and_judge(self, f, fragment, module_name):
        runner = load_script(ROOT / "scripts/run-python-suites.py", module_name)
        merged = f.root / "merged.json"
        runner.merge_typed_fragments([(fragment, "test_sample.py", [])], merged, "github")
        document = json.loads(merged.read_text(encoding="utf-8"))
        judged = f.run_checker("--results", str(merged))
        return document, judged

    def test_setupclass_skip_marks_its_scope_skipped_and_stays_green(self):
        f, run, data, fragment = self.run_scope_suite(self.CLASS_SKIP_BODY)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(data["complete"])
        states = {item["test"]: item for item in data["results"]}
        self.assertEqual(states["Skipped.test_a"]["state"], "skipped")
        self.assertEqual(states["Skipped.test_a"]["signature"], {"branch": "class_skip", "oracle": "unittest"})
        self.assertEqual(states["Skipped.test_b"]["state"], "skipped")
        self.assertEqual(states["Skipped.test_b"]["signature"], {"branch": "class_skip", "oracle": "unittest"})
        self.assertEqual(states["Lively.test_c"]["state"], "passed")
        self.assertNotIn("gcc-m32", json.dumps(data))
        document, judged = self.merge_and_judge(f, fragment, "python_suite_runner_class_skip")
        self.assertTrue(document["complete"])
        rows = {item["test"]: item for item in document["results"]}
        self.assertEqual(rows["<suite-process>"]["state"], "passed")
        self.assertEqual(rows["<suite-events>"]["state"], "passed")
        self.assertEqual(judged.returncode, 0, judged.stderr)
        self.assertIn("results ok", judged.stdout)

    def test_setupmodule_skip_marks_all_skipped_and_stays_green(self):
        f, run, data, fragment = self.run_scope_suite(self.MODULE_SKIP_BODY)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(data["complete"])
        states = {item["test"]: item for item in data["results"]}
        self.assertEqual(set(states), {"Probe.test_a", "Probe.test_b"})
        for item in states.values():
            self.assertEqual(item["state"], "skipped")
            self.assertEqual(item["signature"], {"branch": "module_skip", "oracle": "unittest"})
        self.assertNotIn("pkcs11.h", json.dumps(data))
        document, judged = self.merge_and_judge(f, fragment, "python_suite_runner_module_skip")
        self.assertTrue(document["complete"])
        self.assertEqual(judged.returncode, 0, judged.stderr)

    def test_setupclass_error_stays_red(self):
        f, run, data, fragment = self.run_scope_suite(self.CLASS_ERROR_BODY)
        self.assertEqual(run.returncode, 1)
        self.assertFalse(data["complete"])
        states = {item["test"]: item for item in data["results"]}
        self.assertEqual(states["Probe.test_a"]["state"], "not_run")
        self.assertNotIn("class_skip", json.dumps(data))
        self.assertEqual(data["suite_events"][0]["state"], "error")
        document, judged = self.merge_and_judge(f, fragment, "python_suite_runner_class_error")
        self.assertFalse(document["complete"])
        self.assertNotEqual(judged.returncode, 0)
        self.assertIn("complete must be true", judged.stderr)

    def test_module_skip_is_scoped_to_the_skipped_module(self):
        f = fixture(self)
        helper = f.root / "tests/python/helper_mod.py"
        helper.parent.mkdir(parents=True, exist_ok=True)
        helper.write_text(
            "import unittest\n"
            "def setUpModule(): raise unittest.SkipTest('no helper')\n"
            "class Helper(unittest.TestCase):\n"
            "    def test_h(self): pass\n",
            encoding="utf-8")
        suite = f.root / "tests/python/test_sample.py"
        suite.write_text(
            "import unittest\nimport helper_mod\n"
            "class Broken(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def setUpClass(cls): raise RuntimeError('boom')\n"
            "    def test_a(self): pass\n"
            "def load_tests(loader, tests, ignore):\n"
            "    suite = unittest.TestSuite()\n"
            "    suite.addTests(loader.loadTestsFromModule(helper_mod))\n"
            "    suite.addTests(loader.loadTestsFromTestCase(Broken))\n"
            "    return suite\n"
            "if __name__ == '__main__': unittest.main()\n",
            encoding="utf-8")
        fragment = f.root / "fragment.json"
        run = subprocess.run(
            [sys.executable, "-I", "scripts/typed-python-suite.py",
             "tests/python/test_sample.py", str(fragment)],
            cwd=f.root, capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 1, run.stderr)
        data = json.loads(fragment.read_text(encoding="utf-8"))
        self.assertFalse(data["complete"])
        states = {item["test"]: item for item in data["results"]}
        self.assertEqual(states["Helper.test_h"]["state"], "skipped")
        self.assertEqual(states["Helper.test_h"]["signature"],
                         {"branch": "module_skip", "oracle": "unittest"})
        self.assertEqual(states["Broken.test_a"]["state"], "not_run")
        events = {event["event"]: event for event in data["suite_events"]}
        self.assertIn("setUpModule", events)
        self.assertIn("setUpClass", events)
        self.assertNotIn("Broken)", json.dumps(data))
        document, judged = self.merge_and_judge(f, fragment, "python_suite_runner_module_scope")
        self.assertFalse(document["complete"])
        self.assertNotEqual(judged.returncode, 0)
        self.assertIn("complete must be true", judged.stderr)

    def test_class_skip_is_scoped_to_its_qualified_class(self):
        f = fixture(self)
        helper = f.root / "tests/python/helper_mod.py"
        helper.parent.mkdir(parents=True, exist_ok=True)
        helper.write_text(
            "import unittest\n"
            "class Broken(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def setUpClass(cls): raise unittest.SkipTest('no helper')\n"
            "    def test_h(self): pass\n",
            encoding="utf-8")
        suite = f.root / "tests/python/test_sample.py"
        suite.write_text(
            "import unittest\nimport helper_mod\n"
            "class Broken(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def setUpClass(cls): raise RuntimeError('boom')\n"
            "    def test_a(self): pass\n"
            "def load_tests(loader, tests, ignore):\n"
            "    suite = unittest.TestSuite()\n"
            "    suite.addTests(loader.loadTestsFromTestCase(helper_mod.Broken))\n"
            "    suite.addTests(loader.loadTestsFromTestCase(Broken))\n"
            "    return suite\n"
            "if __name__ == '__main__': unittest.main()\n",
            encoding="utf-8")
        fragment = f.root / "fragment.json"
        run = subprocess.run(
            [sys.executable, "-I", "scripts/typed-python-suite.py",
             "tests/python/test_sample.py", str(fragment)],
            cwd=f.root, capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 1, run.stderr)
        data = json.loads(fragment.read_text(encoding="utf-8"))
        self.assertFalse(data["complete"])
        states = {item["test"]: item for item in data["results"]}
        self.assertEqual(states["Broken.test_h"]["state"], "skipped")
        self.assertEqual(states["Broken.test_h"]["signature"],
                         {"branch": "class_skip", "oracle": "unittest"})
        self.assertEqual(states["Broken.test_a"]["state"], "not_run")
        document, judged = self.merge_and_judge(f, fragment, "python_suite_runner_class_scope")
        self.assertFalse(document["complete"])
        self.assertNotEqual(judged.returncode, 0)
        self.assertIn("complete must be true", judged.stderr)

    def test_teardownclass_error_is_a_typed_failure(self):
        body = (
            "import unittest\n"
            "class Broken(unittest.TestCase):\n"
            "    def test_a(self): pass\n"
            "    @classmethod\n"
            "    def tearDownClass(cls): raise RuntimeError('teardown boom')\n"
            "if __name__ == '__main__': unittest.main()\n")
        f, run, data, fragment = self.run_scope_suite(body)
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertTrue(data["complete"])
        self.assertEqual(data["results"][0]["state"], "passed")
        self.assertEqual(data["suite_events"][0]["event"], "tearDownClass")
        self.assertEqual(data["suite_events"][0]["state"], "error")
        self.assertNotIn("Broken)", json.dumps(data))
        document, judged = self.merge_and_judge(f, fragment, "python_suite_runner_teardown_class")
        self.assertTrue(document["complete"])
        rows = {item["test"]: item for item in document["results"]}
        self.assertEqual(rows["<suite-events>"]["state"], "failed")
        self.assertEqual(rows["<suite-events>"]["signature"]["events"][0]["event"], "tearDownClass")
        self.assertNotEqual(judged.returncode, 0)
        self.assertIn("failing test not listed: <suite-events>", judged.stderr)
        self.assertNotIn("stable typed token", judged.stderr)


class NeutralTerminalStateTests(unittest.TestCase):
    def test_unlisted_skip_is_not_a_failure_or_a_pass(self):
        f = fixture(self)
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x",
                           "state": "skipped", "signature": {"branch": "host_prerequisite"}}])
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 intermittent passes", result.stdout)

    def test_listed_skip_is_not_terminal_failure_evidence(self):
        f = fixture(self)
        f.registry()
        f.python_suite()
        f.rows([row()])
        doc = result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x",
                           "state": "skipped", "signature": {"branch": "host_prerequisite"}}])
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("listed row was not executed", result.stderr)

    def test_not_applicable_is_neutral_but_never_a_pass(self):
        f = fixture(self)
        doc = result_doc([{"path": "scripts/ci/cells.sh", "test": "smoke",
                           "state": "not_applicable", "signature": {"qualification": "nonqualifying"}}],
                         runner="cell:scripts/ci/cells.sh")
        result = f.run_checker("--results", str(f.results_file(doc)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 intermittent passes", result.stdout)


class PrivilegedTypedBranchTests(unittest.TestCase):
    def test_converter_maps_promoted_curated_test_outside_ignored_registry(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            test_name = "attach::inventory::activation::privileged_tests::privileged_task4_inventory_n2048_lp64"
            selection = temp / "selection.txt"
            verdicts = temp / "verdicts.tsv"
            output = temp / "out.json"
            selection.write_text(test_name + "\n")
            verdicts.write_text(test_name + "\tPASS\n")
            converter = ROOT / "scripts/ci/privileged-lib-results.py"
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection), str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(output.read_text())
            self.assertEqual(data["selection"][0]["path"], "src/attach/inventory/activation/privileged_tests.rs")

    def test_converter_uses_sidecar_typed_signature_for_failed_rows(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            test_name = "inventory::privileged_tests::privileged_identity_kernel_sweep_cell_lp64"
            selection = temp / "selection.txt"
            verdicts = temp / "verdicts.tsv"
            sidecar = temp / "sidecar.json"
            output = temp / "out.json"
            selection.write_text(test_name + "\n")
            write_json(sidecar, {"cell": "X", "branch": "exactly_one_module"})
            verdicts.write_text(test_name + "\tFAIL\t" + str(sidecar) + "\n")
            converter = ROOT / "scripts/ci/privileged-lib-results.py"
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection), str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(output.read_text())
            self.assertEqual(data["results"][0]["signature"], {"cell": "X", "branch": "exactly_one_module"})

    def test_converter_refuses_malformed_sidecar_typed_signature(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            test_name = "inventory::privileged_tests::privileged_identity_kernel_sweep_cell_lp64"
            selection = temp / "selection.txt"
            verdicts = temp / "verdicts.tsv"
            sidecar = temp / "sidecar.json"
            output = temp / "out.json"
            selection.write_text(test_name + "\n")
            sidecar.write_text('{"branch":"raw prose with spaces"}\n', encoding="utf-8")
            verdicts.write_text(test_name + "\tFAIL\t" + str(sidecar) + "\n")
            converter = ROOT / "scripts/ci/privileged-lib-results.py"
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection), str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("typed signature", result.stderr)

    def test_converter_refuses_duplicate_key_sidecar(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            test_name = "inventory::privileged_tests::privileged_identity_kernel_sweep_cell_lp64"
            selection = temp / "selection.txt"
            verdicts = temp / "verdicts.tsv"
            sidecar = temp / "sidecar.json"
            output = temp / "out.json"
            selection.write_text(test_name + "\n")
            sidecar.write_text('{"cell":"X","branch":"x","branch":"y"}\n', encoding="utf-8")
            verdicts.write_text(test_name + "\tFAIL\t" + str(sidecar) + "\n")
            converter = ROOT / "scripts/ci/privileged-lib-results.py"
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection), str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing or invalid JSON", result.stderr)

    def test_converter_rejects_null_and_scalar_sidecars_typed(self):
        for content in ("null\n", '"s"\n', "true\n"):
            with self.subTest(content=content):
                with tempfile.TemporaryDirectory() as temporary:
                    temp = Path(temporary)
                    test_name = "inventory::privileged_tests::privileged_identity_kernel_sweep_cell_lp64"
                    selection = temp / "selection.txt"
                    verdicts = temp / "verdicts.tsv"
                    sidecar = temp / "sidecar.json"
                    output = temp / "out.json"
                    selection.write_text(test_name + "\n")
                    sidecar.write_text(content, encoding="utf-8")
                    verdicts.write_text(test_name + "\tFAIL\t" + str(sidecar) + "\n")
                    converter = ROOT / "scripts/ci/privileged-lib-results.py"
                    result = subprocess.run([sys.executable, "-I", str(converter), str(selection), str(verdicts), str(output), "github"],
                                            capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("not a typed signature", result.stderr)
                    self.assertNotIn("Traceback", result.stderr)

    def test_converter_rejects_null_and_scalar_registry_typed(self):
        for content in ("null\n", "0\n", "[]\n", '"s"\n', "true\n", "{oops\n"):
            with self.subTest(content=content):
                with tempfile.TemporaryDirectory() as temporary:
                    temp = Path(temporary)
                    (temp / "scripts/ci").mkdir(parents=True)
                    (temp / "tests").mkdir()
                    shutil.copy2(ROOT / "scripts/ci/privileged-lib-results.py",
                                 temp / "scripts/ci/privileged-lib-results.py")
                    shutil.copy2(ROOT / "scripts/check-known-failing.py",
                                 temp / "scripts/check-known-failing.py")
                    (temp / "tests/ignored-tests.json").write_text(content, encoding="utf-8")
                    selection = temp / "selection.txt"
                    verdicts = temp / "verdicts.tsv"
                    output = temp / "out.json"
                    selection.write_text("X\n")
                    verdicts.write_text("X\tPASS\n")
                    converter = temp / "scripts/ci/privileged-lib-results.py"
                    result = subprocess.run([sys.executable, "-I", str(converter), str(selection), str(verdicts), str(output), "github"],
                                            capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("cannot read ignored-test registry", result.stderr)
                    self.assertNotIn("Traceback", result.stderr)

    def test_converter_rejects_nonlist_sites_typed(self):
        for content in ('{"schema": "p11scope/ignored-tests/v1", "sites": null}\n',
                        '{"schema": "p11scope/ignored-tests/v1", "sites": 0}\n'):
            with self.subTest(content=content):
                with tempfile.TemporaryDirectory() as temporary:
                    temp = Path(temporary)
                    (temp / "scripts/ci").mkdir(parents=True)
                    (temp / "tests").mkdir()
                    shutil.copy2(ROOT / "scripts/ci/privileged-lib-results.py",
                                 temp / "scripts/ci/privileged-lib-results.py")
                    shutil.copy2(ROOT / "scripts/check-known-failing.py",
                                 temp / "scripts/check-known-failing.py")
                    (temp / "tests/ignored-tests.json").write_text(content, encoding="utf-8")
                    selection = temp / "selection.txt"
                    verdicts = temp / "verdicts.tsv"
                    output = temp / "out.json"
                    selection.write_text("X\n")
                    verdicts.write_text("X\tPASS\n")
                    converter = temp / "scripts/ci/privileged-lib-results.py"
                    result = subprocess.run([sys.executable, "-I", str(converter), str(selection), str(verdicts), str(output), "github"],
                                            capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("must be an object with a sites list", result.stderr)
                    self.assertNotIn("Traceback", result.stderr)

    def test_converter_fails_loud_on_missing_registry(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "scripts/ci").mkdir(parents=True)
            (temp / "tests").mkdir()
            shutil.copy2(ROOT / "scripts/ci/privileged-lib-results.py",
                         temp / "scripts/ci/privileged-lib-results.py")
            shutil.copy2(ROOT / "scripts/check-known-failing.py",
                         temp / "scripts/check-known-failing.py")
            selection = temp / "selection.txt"
            verdicts = temp / "verdicts.tsv"
            output = temp / "out.json"
            selection.write_text("X\n")
            verdicts.write_text("X\tPASS\n")
            converter = temp / "scripts/ci/privileged-lib-results.py"
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection), str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cannot read ignored-test registry", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertFalse(output.exists())

    def test_converter_rejects_trailing_malformed_verdict_typed(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            test_name = "inventory::privileged_tests::privileged_identity_kernel_sweep_cell_lp64"
            selection = temp / "selection.txt"
            verdicts = temp / "verdicts.tsv"
            output = temp / "out.json"
            selection.write_text(test_name + "\n")
            verdicts.write_text(test_name + "\tPASS\nNOT-A-VERDICT-LINE\n")
            converter = ROOT / "scripts/ci/privileged-lib-results.py"
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection),
                                     str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("malformed verdict line 2", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertFalse(output.exists())

    def test_converter_rejects_undecodable_inputs_typed(self):
        cases = (("verdicts", "cannot read structured records"),
                 ("sidecar", "missing or invalid JSON"))
        for name, needle in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as temporary:
                    temp = Path(temporary)
                    test_name = "inventory::privileged_tests::privileged_identity_kernel_sweep_cell_lp64"
                    selection = temp / "selection.txt"
                    verdicts = temp / "verdicts.tsv"
                    sidecar = temp / "sidecar.json"
                    output = temp / "out.json"
                    selection.write_text(test_name + "\n")
                    if name == "verdicts":
                        verdicts.write_bytes(f"{test_name}\tFAIL\t{sidecar}\n".encode() + b"\xff")
                    else:
                        verdicts.write_text(test_name + "\tFAIL\t" + str(sidecar) + "\n")
                    sidecar.write_bytes(b'{"branch": "\xff"}\n' if name == "sidecar"
                                        else b'{"cell": "X", "branch": "B"}\n')
                    converter = ROOT / "scripts/ci/privileged-lib-results.py"
                    result = subprocess.run([sys.executable, "-I", str(converter), str(selection),
                                             str(verdicts), str(output), "github"],
                                            capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(needle, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)

    def test_converter_rejects_bad_host_and_shapes_typed(self):
        converter = ROOT / "scripts/ci/privileged-lib-results.py"
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            selection = temp / "selection.txt"
            verdicts = temp / "verdicts.tsv"
            output = temp / "out.json"
            selection.write_text("X\n")
            verdicts.write_text("X\tPASS\n")
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection),
                                     str(verdicts), str(output), "mars"],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unknown host", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            verdicts.write_text("X\n")
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection),
                                     str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("malformed verdict line", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            selection.write_text("")
            verdicts.write_text("")
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection),
                                     str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("selection is empty or duplicated", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_converter_rejects_verdict_shape_violations_typed(self):
        converter = ROOT / "scripts/ci/privileged-lib-results.py"
        name = "inventory::privileged_tests::privileged_identity_kernel_sweep_cell_lp64"
        cases = (
            ("bad-verdict", f"{name}\tMAYBE\n", "verdict outside the closed"),
            ("sidecar-on-pass", f"{name}\tPASS\t/tmp/x.json\n", "passing verdict carries"),
            ("unmapped", ("NoSuchTestXYZ123\tPASS\n", "NoSuchTestXYZ123\n"),
             "no unambiguous Rust source path"),
        )
        for label, payload, needle in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as temporary:
                    temp = Path(temporary)
                    selection = temp / "selection.txt"
                    verdicts = temp / "verdicts.tsv"
                    output = temp / "out.json"
                    if label == "unmapped":
                        verdicts.write_text(payload[0])
                        selection.write_text(payload[1])
                    else:
                        selection.write_text(name + "\n")
                        verdicts.write_text(payload)
                    result = subprocess.run([sys.executable, "-I", str(converter), str(selection),
                                             str(verdicts), str(output), "github"],
                                            capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(needle, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)

    def test_converter_missing_selection_is_typed(self):
        converter = ROOT / "scripts/ci/privileged-lib-results.py"
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            verdicts = temp / "verdicts.tsv"
            output = temp / "out.json"
            verdicts.write_text("X\tPASS\n")
            result = subprocess.run([sys.executable, "-I", str(converter), str(temp / "absent.txt"),
                                     str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cannot read structured records", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_converter_maps_healthy_registry(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "scripts/ci").mkdir(parents=True)
            (temp / "tests").mkdir()
            shutil.copy2(ROOT / "scripts/ci/privileged-lib-results.py",
                         temp / "scripts/ci/privileged-lib-results.py")
            shutil.copy2(ROOT / "scripts/check-known-failing.py",
                         temp / "scripts/check-known-failing.py")
            shutil.copy2(ROOT / "scripts/check-ignored-tests.py",
                         temp / "scripts/check-ignored-tests.py")
            (temp / "tests/ignored-tests.json").write_text(
                '{"schema": "p11scope/ignored-tests/v1", "sites": ['
                '{"file": "src/b.rs", "path": "X"}]}\n',
                encoding="utf-8")
            selection = temp / "selection.txt"
            verdicts = temp / "verdicts.tsv"
            output = temp / "out.json"
            selection.write_text("X\n")
            verdicts.write_text("X\tPASS\n")
            converter = temp / "scripts/ci/privileged-lib-results.py"
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection), str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            document = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(document["results"][0]["path"], "src/b.rs")

    def token_index_case(self, label, base):
        temp = Path(tempfile.mkdtemp(prefix="known-failing-token-index-"))
        self.addCleanup(shutil.rmtree, temp, True)
        (temp / "scripts/ci").mkdir(parents=True)
        shutil.copy2(ROOT / "scripts/ci/privileged-lib-results.py",
                     temp / "scripts/ci/privileged-lib-results.py")
        shutil.copy2(ROOT / "scripts/check-ignored-tests.py",
                     temp / "scripts/check-ignored-tests.py")
        (temp / base).mkdir()
        (temp / base / "zzz_bad.rs").write_bytes(b"fn broken_\xff() {}\n")
        (temp / base / "good.rs").write_text("fn ExampleToken() {}\n", encoding="utf-8")
        return load_script(temp / "scripts/ci/privileged-lib-results.py", label)

    def test_undecodable_src_rust_source_is_reported(self):
        module = self.token_index_case("privileged_token_index_src", "src")
        index, problems = module.rust_token_index()
        self.assertEqual(index.get("ExampleToken"), {"src/good.rs"})
        self.assertEqual(problems, ["cannot read Rust source src/zzz_bad.rs: 'utf-8' codec can't decode "
                                    "byte 0xff in position 10: invalid start byte"])

    def test_undecodable_tests_rust_source_is_reported(self):
        module = self.token_index_case("privileged_token_index_tests", "tests")
        index, problems = module.rust_token_index()
        self.assertEqual(index.get("ExampleToken"), {"tests/good.rs"})
        self.assertEqual(problems, ["cannot read Rust source tests/zzz_bad.rs: 'utf-8' codec can't decode "
                                    "byte 0xff in position 10: invalid start byte"])

    def test_undecodable_crates_rust_source_is_reported(self):
        module = self.token_index_case("privileged_token_index_crates", "crates")
        index, problems = module.rust_token_index()
        self.assertEqual(index.get("ExampleToken"), {"crates/good.rs"})
        self.assertEqual(problems, ["cannot read Rust source crates/zzz_bad.rs: 'utf-8' codec can't decode "
                                    "byte 0xff in position 10: invalid start byte"])

    def token_index_blocked_case(self, label, base):
        temp = Path(tempfile.mkdtemp(prefix="known-failing-token-blocked-"))
        self.addCleanup(shutil.rmtree, temp, True)
        (temp / "scripts/ci").mkdir(parents=True)
        shutil.copy2(ROOT / "scripts/ci/privileged-lib-results.py",
                     temp / "scripts/ci/privileged-lib-results.py")
        shutil.copy2(ROOT / "scripts/check-ignored-tests.py",
                     temp / "scripts/check-ignored-tests.py")
        (temp / base / "blocked").mkdir(parents=True)
        (temp / base / "ok.rs").write_text("fn ExampleToken() {}\n", encoding="utf-8")
        (temp / base / "blocked/x.rs").write_text("fn ExampleToken() {}\n", encoding="utf-8")
        return temp, load_script(temp / "scripts/ci/privileged-lib-results.py", label)

    def blocked_scandir(self, temp):
        real_scandir = os.scandir

        def guarded(path, *args, **kwargs):
            if Path(path).name == "blocked" and str(temp) in str(path):
                raise PermissionError(13, "Permission denied", str(path))
            return real_scandir(path, *args, **kwargs)

        return guarded

    def test_unreadable_src_directory_is_reported(self):
        temp, module = self.token_index_blocked_case("privileged_token_blocked_src", "src")
        with mock.patch("os.scandir", side_effect=self.blocked_scandir(temp)):
            index, problems = module.rust_token_index()
        self.assertEqual(index.get("ExampleToken"), {"src/ok.rs"})
        self.assertEqual(problems, [f"cannot scan directory {temp}/src/blocked: Permission denied"])

    def test_unreadable_tests_directory_is_reported(self):
        temp, module = self.token_index_blocked_case("privileged_token_blocked_tests", "tests")
        with mock.patch("os.scandir", side_effect=self.blocked_scandir(temp)):
            index, problems = module.rust_token_index()
        self.assertEqual(index.get("ExampleToken"), {"tests/ok.rs"})
        self.assertEqual(problems, [f"cannot scan directory {temp}/tests/blocked: Permission denied"])

    def test_unreadable_crates_directory_is_reported(self):
        temp, module = self.token_index_blocked_case("privileged_token_blocked_crates", "crates")
        with mock.patch("os.scandir", side_effect=self.blocked_scandir(temp)):
            index, problems = module.rust_token_index()
        self.assertEqual(index.get("ExampleToken"), {"crates/ok.rs"})
        self.assertEqual(problems, [f"cannot scan directory {temp}/crates/blocked: Permission denied"])

    def token_index_dangling_case(self, label, base):
        temp = Path(tempfile.mkdtemp(prefix="known-failing-token-dangling-"))
        self.addCleanup(shutil.rmtree, temp, True)
        (temp / "scripts/ci").mkdir(parents=True)
        shutil.copy2(ROOT / "scripts/ci/privileged-lib-results.py",
                     temp / "scripts/ci/privileged-lib-results.py")
        shutil.copy2(ROOT / "scripts/check-ignored-tests.py",
                     temp / "scripts/check-ignored-tests.py")
        (temp / base).mkdir()
        (temp / base / "good.rs").write_text("fn ExampleToken() {}\n", encoding="utf-8")
        os.symlink(temp / base / "gone.rs", temp / base / "zzz_dangling.rs")
        return load_script(temp / "scripts/ci/privileged-lib-results.py", label)

    def test_dangling_src_rust_link_is_reported(self):
        module = self.token_index_dangling_case("privileged_token_dangling_src", "src")
        index, problems = module.rust_token_index()
        self.assertEqual(index.get("ExampleToken"), {"src/good.rs"})
        self.assertEqual(len(problems), 1)
        self.assertIn("cannot read Rust source src/zzz_dangling.rs", problems[0])

    def test_dangling_tests_rust_link_is_reported(self):
        module = self.token_index_dangling_case("privileged_token_dangling_tests", "tests")
        index, problems = module.rust_token_index()
        self.assertEqual(index.get("ExampleToken"), {"tests/good.rs"})
        self.assertEqual(len(problems), 1)
        self.assertIn("cannot read Rust source tests/zzz_dangling.rs", problems[0])

    def test_dangling_crates_rust_link_is_reported(self):
        module = self.token_index_dangling_case("privileged_token_dangling_crates", "crates")
        index, problems = module.rust_token_index()
        self.assertEqual(index.get("ExampleToken"), {"crates/good.rs"})
        self.assertEqual(len(problems), 1)
        self.assertIn("cannot read Rust source crates/zzz_dangling.rs", problems[0])

    def test_hidden_duplicate_token_refuses_conversion(self):
        temp = Path(tempfile.mkdtemp(prefix="known-failing-token-flip-"))
        self.addCleanup(shutil.rmtree, temp, True)
        (temp / "scripts/ci").mkdir(parents=True)
        (temp / "tests").mkdir()
        shutil.copy2(ROOT / "scripts/ci/privileged-lib-results.py",
                     temp / "scripts/ci/privileged-lib-results.py")
        shutil.copy2(ROOT / "scripts/check-known-failing.py",
                     temp / "scripts/check-known-failing.py")
        shutil.copy2(ROOT / "scripts/check-ignored-tests.py",
                     temp / "scripts/check-ignored-tests.py")
        (temp / "tests/ignored-tests.json").write_text(
            '{"schema": "p11scope/ignored-tests/v1", "sites": []}\n', encoding="utf-8")
        (temp / "src/blocked").mkdir(parents=True)
        (temp / "src/visible.rs").write_text("fn ExampleToken() {}\n", encoding="utf-8")
        (temp / "src/blocked/hidden.rs").write_text("fn ExampleToken() {}\n", encoding="utf-8")
        selection = temp / "selection.txt"
        verdicts = temp / "verdicts.tsv"
        output = temp / "out.json"
        selection.write_text("ExampleToken\n", encoding="utf-8")
        verdicts.write_text("ExampleToken\tPASS\n", encoding="utf-8")
        module = load_script(temp / "scripts/ci/privileged-lib-results.py",
                             "privileged_token_flip")
        with mock.patch("os.scandir", side_effect=self.blocked_scandir(temp)):
            code = module.main([str(selection), str(verdicts), str(output), "github"])
        self.assertEqual(code, 1)
        self.assertFalse(output.exists())

    def test_blocked_directory_never_greens_conversion(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "scripts/ci").mkdir(parents=True)
            (temp / "tests").mkdir()
            shutil.copy2(ROOT / "scripts/ci/privileged-lib-results.py",
                         temp / "scripts/ci/privileged-lib-results.py")
            shutil.copy2(ROOT / "scripts/check-known-failing.py",
                         temp / "scripts/check-known-failing.py")
            shutil.copy2(ROOT / "scripts/check-ignored-tests.py",
                         temp / "scripts/check-ignored-tests.py")
            (temp / "tests/ignored-tests.json").write_text(
                '{"schema": "p11scope/ignored-tests/v1", "sites": []}\n', encoding="utf-8")
            (temp / "src/blocked").mkdir(parents=True)
            (temp / "src/visible.rs").write_text("fn ExampleToken() {}\n", encoding="utf-8")
            (temp / "src/blocked/hidden.rs").write_text("fn ExampleToken() {}\n", encoding="utf-8")
            selection = temp / "selection.txt"
            verdicts = temp / "verdicts.tsv"
            output = temp / "out.json"
            selection.write_text("ExampleToken\n", encoding="utf-8")
            verdicts.write_text("ExampleToken\tPASS\n", encoding="utf-8")
            converter = temp / "scripts/ci/privileged-lib-results.py"
            command = [sys.executable, "-I", str(converter), str(selection),
                       str(verdicts), str(output), "github"]
            control = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(control.returncode, 0, control.stdout)
            self.assertIn("no unambiguous Rust source path", control.stderr)
            os.chmod(temp / "src/blocked", 0)
            try:
                try:
                    os.listdir(temp / "src/blocked")
                    listable = True
                except OSError:
                    listable = False
                blocked = subprocess.run(command, capture_output=True, text=True)
            finally:
                os.chmod(temp / "src/blocked", 0o755)
            self.assertNotEqual(blocked.returncode, 0, blocked.stdout)
            self.assertNotIn("Traceback", blocked.stderr)
            if listable:
                self.assertIn("no unambiguous Rust source path", blocked.stderr)
            else:
                self.assertIn("cannot scan directory", blocked.stderr)

    def test_undecodable_rust_source_refuses_conversion(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "scripts/ci").mkdir(parents=True)
            (temp / "tests").mkdir()
            shutil.copy2(ROOT / "scripts/ci/privileged-lib-results.py",
                         temp / "scripts/ci/privileged-lib-results.py")
            shutil.copy2(ROOT / "scripts/check-known-failing.py",
                         temp / "scripts/check-known-failing.py")
            shutil.copy2(ROOT / "scripts/check-ignored-tests.py",
                         temp / "scripts/check-ignored-tests.py")
            (temp / "tests/ignored-tests.json").write_text(
                '{"schema": "p11scope/ignored-tests/v1", "sites": ['
                '{"file": "src/a.rs", "path": "X"}]}\n', encoding="utf-8")
            (temp / "src").mkdir()
            (temp / "src/bad.rs").write_bytes(b"fn broken_\xff() {}\n")
            selection = temp / "selection.txt"
            verdicts = temp / "verdicts.tsv"
            output = temp / "out.json"
            selection.write_text("X\n", encoding="utf-8")
            verdicts.write_text("X\tPASS\n", encoding="utf-8")
            converter = temp / "scripts/ci/privileged-lib-results.py"
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection),
                                     str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("cannot read Rust source src/bad.rs", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertFalse(output.exists())

    def test_converter_refuses_duplicate_key_registry(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "scripts/ci").mkdir(parents=True)
            (temp / "tests").mkdir()
            shutil.copy2(ROOT / "scripts/ci/privileged-lib-results.py",
                         temp / "scripts/ci/privileged-lib-results.py")
            shutil.copy2(ROOT / "scripts/check-known-failing.py",
                         temp / "scripts/check-known-failing.py")
            (temp / "tests/ignored-tests.json").write_text(
                '{"schema": "p11scope/ignored-tests/v1", "sites": ['
                '{"file": "src/a.rs", "path": "X", "file": "src/b.rs"}]}\n',
                encoding="utf-8")
            test_name = "X"
            selection = temp / "selection.txt"
            verdicts = temp / "verdicts.tsv"
            output = temp / "out.json"
            selection.write_text(test_name + "\n")
            verdicts.write_text(test_name + "\tPASS\n")
            converter = temp / "scripts/ci/privileged-lib-results.py"
            result = subprocess.run([sys.executable, "-I", str(converter), str(selection), str(verdicts), str(output), "github"],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cannot read ignored-test registry", result.stderr)


class ProducerMutationSweepTests(unittest.TestCase):
    def record(self, results, name, original_ok, mutant_ok):
        if original_ok and not mutant_ok:
            results["killed"] += 1
        else:
            results["failures"].append(f"{name}(original={original_ok},mutant={mutant_ok})")

    def mutate_source(self, path, old, new):
        source = path.read_text(encoding="utf-8")
        self.assertIn(old, source)
        return source.replace(old, new, 1)

    def python_suite_fragment(self, script_source, suite_body, temp):
        suite = temp / "test_probe.py"
        fragment = temp / "fragment.json"
        script = temp / "typed-python-suite.py"
        suite.write_text(suite_body, encoding="utf-8")
        script.write_text(script_source, encoding="utf-8")
        result = subprocess.run([sys.executable, "-I", str(script), str(suite), str(fragment)],
                                capture_output=True, text=True)
        if not fragment.exists():
            return None, result
        return json.loads(fragment.read_text()), result

    def test_producer_and_discovery_mutation_sweep(self):
        results = {"killed": 0, "failures": []}

        # Python process integrity: accepting every exit code erases the
        # pass-then-nonzero-exit proof.
        runner_source = (ROOT / "scripts/run-python-suites.py").read_text(encoding="utf-8")
        runner_mutant = self.mutate_source(ROOT / "scripts/run-python-suites.py",
                                           "and ((process_exit == 1) == failure_present)", "and True")
        for label, source in (("original", runner_source), ("mutant", runner_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "run-python-suites.py"
                script.write_text(source, encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-known-failing.py", temp / "check-known-failing.py")
                module = load_script(script, f"runner_{label}")
                fragment = temp / "fragment.json"
                write_json(fragment, {
                    "schema": "p11scope/python-suite-fragment/v1",
                    "path": "tests/python/test_sample.py", "invocation": [], "process_exit": 1,
                    "complete": True,
                    "selection": [{"test": "Sample.test_pass"}],
                    "results": [{"test": "Sample.test_pass", "state": "passed", "signature": None}],
                    "suite_events": [],
                })
                output = temp / "merged.json"
                problems = module.merge_typed_fragments([(fragment, "test_sample.py", [])], output, "github")
                rows = {row_["test"]: row_ for row_ in json.loads(output.read_text())["results"]}
                ok = bool(problems) and rows["<suite-process>"]["state"] == "failed"
                if label == "original":
                    original_ok = ok
                else:
                    mutant_ok = ok
        self.record(results, "python-process-exit", original_ok, mutant_ok)

        # Outer-observed exit must equal the fragment's self-report: a
        # teardown crash never reaches the fragment, so dropping the
        # equality reopens the green-on-crash hole.
        crash_mutant = self.mutate_source(ROOT / "scripts/run-python-suites.py",
                                          "and observed_returncode == process_exit", "and True")
        for label, source in (("original", runner_source), ("mutant", crash_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "run-python-suites.py"
                script.write_text(source, encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-known-failing.py", temp / "check-known-failing.py")
                module = load_script(script, f"runner_crash_{label}")
                fragment = temp / "fragment.json"
                write_json(fragment, {
                    "schema": "p11scope/python-suite-fragment/v1",
                    "path": "tests/python/test_sample.py", "invocation": [], "process_exit": 0,
                    "complete": True,
                    "selection": [{"test": "Sample.test_pass"}],
                    "results": [{"test": "Sample.test_pass", "state": "passed", "signature": None}],
                    "suite_events": [],
                })
                output = temp / "merged.json"
                problems = module.merge_typed_fragments([(fragment, "test_sample.py", [], 139)], output, "github")
                rows = {row_["test"]: row_ for row_ in json.loads(output.read_text())["results"]}
                ok = bool(problems) and rows["<suite-process>"]["state"] == "failed"
                if label == "original":
                    original_ok = ok
                else:
                    mutant_ok = ok
        self.record(results, "python-outer-exit", original_ok, mutant_ok)

        # Typed stream default: the merge labels the plain stream
        # python-suite; a bogus default breaks the closed runner
        # vocabulary at judgment.
        runner_default_mutant = self.mutate_source(
            ROOT / "scripts/run-python-suites.py",
            'def merge_typed_fragments(fragment_specs, output, host, runner="python-suite"):',
            'def merge_typed_fragments(fragment_specs, output, host, runner="bogus-runner"):')
        for label, source in (("original", runner_source), ("mutant", runner_default_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "run-python-suites.py"
                script.write_text(source, encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-known-failing.py", temp / "check-known-failing.py")
                module = load_script(script, f"runner_default_{label}")
                fragment = temp / "fragment.json"
                write_json(fragment, {
                    "schema": "p11scope/python-suite-fragment/v1",
                    "path": "tests/python/test_sample.py", "invocation": [], "process_exit": 0,
                    "complete": True,
                    "selection": [{"test": "Sample.test_pass"}],
                    "results": [{"test": "Sample.test_pass", "state": "passed", "signature": None}],
                    "suite_events": [],
                })
                output = temp / "merged.json"
                module.merge_typed_fragments([(fragment, "test_sample.py", [])], output, "github")
                ok = json.loads(output.read_text())["runner"] == "python-suite"
                if label == "original":
                    original_ok = ok
                else:
                    mutant_ok = ok
        self.record(results, "python-runner-default", original_ok, mutant_ok)

        # Outer absorption: nonzero suite outcomes covered by the ledger
        # return success; dropping the absorption return turns a covered
        # strict failure back into red.
        absorb_mutant = self.mutate_source(
            ROOT / "scripts/run-python-suites.py",
            '                print("run-python-suites: nonzero suite outcomes are exactly covered by the typed known-failing ledger")\n'
            '                return []',
            '                print("run-python-suites: nonzero suite outcomes are exactly covered by the typed known-failing ledger")')
        for label, source in (("original", runner_source), ("mutant", absorb_mutant)):
            absorb_fixture = fixture(self)
            (absorb_fixture.root / "scripts/run-python-suites.py").write_text(
                source, encoding="utf-8")
            shutil.copy2(ROOT / "scripts/check-known-failing.py",
                         absorb_fixture.root / "scripts/check-known-failing.py")
            absorb_fixture.registry()
            # Borrow a production-registered suite name so the file-based
            # RUN proof holds; only the file content is tiny and failing.
            absorb_suite = absorb_fixture.root / "tests/python/test_known_failing.py"
            absorb_suite.parent.mkdir(parents=True, exist_ok=True)
            absorb_suite.write_text(
                "import unittest\n"
                "class TypedFailure(AssertionError):\n"
                "    def __init__(self):\n"
                "        super().__init__('raw prose')\n"
                "        self.p11scope_signature = {'cell': 'X', 'branch': 'B'}\n"
                "class Sample(unittest.TestCase):\n"
                "    def test_x(self): raise TypedFailure()\n"
                "if __name__ == '__main__': unittest.main()\n", encoding="utf-8")
            absorb_runner = load_script(
                absorb_fixture.root / "scripts/run-python-suites.py",
                f"python_suite_runner_absorb_{label}")
            absorb_runner.RUN = [("test_known_failing.py", [])]
            absorb_fixture.rows([row(runner="python-suite-strict-browser",
                                    path="tests/python/test_known_failing.py")])
            absorb_merged = absorb_fixture.root / "merged.json"
            absorb_env = {"PATH": os.environ.get("PATH", ""),
                          "P11SCOPE_KNOWN_FAILING_RESULTS": str(absorb_merged),
                          "P11SCOPE_KNOWN_FAILING_HOST": "github",
                          "P11SCOPE_KNOWN_FAILING_RUNNER": "python-suite-strict-browser"}
            with mock.patch.dict(os.environ, absorb_env, clear=True):
                ok = absorb_runner.run_suites(set()) == []
                if label == "original":
                    original_ok = ok
                else:
                    mutant_ok = ok
        self.record(results, "python-absorb-covered", original_ok, mutant_ok)

        # Fragment admission is exact-typed: a boolean process_exit must not
        # pass as the integer 1 via isinstance.
        bool_mutant = self.mutate_source(ROOT / "scripts/run-python-suites.py",
                                         "and type(fragment.get(\"process_exit\")) is int",
                                         "and isinstance(fragment.get(\"process_exit\"), int)")
        for label, source in (("original", runner_source), ("mutant", bool_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "run-python-suites.py"
                script.write_text(source, encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-known-failing.py", temp / "check-known-failing.py")
                module = load_script(script, f"runner_bool_{label}")
                fragment = temp / "fragment.json"
                write_json(fragment, {
                    "schema": "p11scope/python-suite-fragment/v1",
                    "path": "tests/python/test_sample.py", "invocation": [], "process_exit": True,
                    "complete": True,
                    "selection": [{"test": "Sample.test_x"}],
                    "results": [{"test": "Sample.test_x", "state": "failed",
                                 "signature": {"cell": "X", "branch": "B"}}],
                    "suite_events": [],
                })
                output = temp / "merged.json"
                problems = module.merge_typed_fragments([(fragment, "test_sample.py", [], 1)], output, "github")
                rows = {row_["test"]: row_ for row_ in json.loads(output.read_text())["results"]}
                ok = bool(problems) and rows["<suite-process>"]["state"] == "failed"
                if label == "original":
                    original_ok = ok
                else:
                    mutant_ok = ok
        self.record(results, "python-fragment-bool-exit", original_ok, mutant_ok)

        # Fragment admission rejects duplicate keys: plain json.loads keeps
        # the last one and would launder a contradictory process_exit.
        dup_mutant = self.mutate_source(ROOT / "scripts/run-python-suites.py",
                                        "fragment, _load_problems = checker.strict_json(text, str(fragment_path))",
                                        "fragment = json.loads(text)")
        for label, source in (("original", runner_source), ("mutant", dup_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "run-python-suites.py"
                script.write_text(source, encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-known-failing.py", temp / "check-known-failing.py")
                module = load_script(script, f"runner_dup_{label}")
                fragment = temp / "fragment.json"
                fragment.write_text(
                    '{"schema": "p11scope/python-suite-fragment/v1", '
                    '"path": "tests/python/test_sample.py", "invocation": [], '
                    '"process_exit": 0, "process_exit": 1, "complete": true, '
                    '"selection": [{"test": "Sample.test_x"}], '
                    '"results": [{"test": "Sample.test_x", "state": "failed", '
                    '"signature": {"cell": "X", "branch": "B"}}], "suite_events": []}\n',
                    encoding="utf-8")
                output = temp / "merged.json"
                problems = module.merge_typed_fragments([(fragment, "test_sample.py", [], 1)], output, "github")
                rows = {row_["test"]: row_ for row_ in json.loads(output.read_text())["results"]}
                ok = bool(problems) and rows["<suite-process>"]["state"] == "failed"
                if label == "original":
                    original_ok = ok
                else:
                    mutant_ok = ok
        self.record(results, "python-fragment-dup-keys", original_ok, mutant_ok)

        # Every merge admission clause is killed individually: each mutant
        # drops exactly one exactness or invalid-marking clause, and its
        # malformed input merges clean only under the mutant.
        clause_cases = [
            ("python-event-state-closed",
             'and event.get("state") in SUITE_EVENT_STATES', "and True",
             [{"test": "Sample.test_pass"}],
             [{"test": "Sample.test_pass", "state": "passed", "signature": None}],
             [{"event": "tearDownModule", "state": "eror",
               "signature": {"branch": "error"}}],
             0),
            ("python-event-signature-shape",
             'and (event.get("signature") is None\n'
             '                         or type(event.get("signature")) is dict)):',
             "and True):",
             [{"test": "Sample.test_pass"}],
             [{"test": "Sample.test_pass", "state": "passed", "signature": None}],
             [{"event": "tearDownModule", "state": "error", "signature": "oops"}],
             1),
            ("python-event-keys",
             'set(event) == {"event", "state", "signature"}', "True",
             [{"test": "Sample.test_pass"}],
             [{"test": "Sample.test_pass", "state": "passed", "signature": None}],
             [{"event": "tearDownModule", "state": "error",
               "signature": {"branch": "error"}, "extra": 1}],
             1),
            ("python-event-invalid",
             'if event["state"] in event_failure_states:\n'
             "                    failure_present = True\n"
             "            else:\n"
             "                invalid = True",
             'if event["state"] in event_failure_states:\n'
             "                    failure_present = True\n"
             "            else:",
             [{"test": "Sample.test_pass"}],
             [{"test": "Sample.test_pass", "state": "passed", "signature": None}],
             [{"broken": 1}],
             0),
            ("python-selection-keys",
             'set(item) == {"test"}', "True",
             [{"test": "Sample.test_x", "extra": 1}],
             [{"test": "Sample.test_x", "state": "failed",
               "signature": {"cell": "X", "branch": "B"}}],
             [],
             1),
            ("python-selection-invalid",
             'selection.append({"path": suite_path, "test": item["test"], "invocation": invocation})\n'
             "            else:\n"
             "                invalid = True",
             'selection.append({"path": suite_path, "test": item["test"], "invocation": invocation})\n'
             "            else:",
             [{"broken": 1}],
             [{"test": "Sample.test_x", "state": "failed",
               "signature": {"cell": "X", "branch": "B"}}],
             [],
             1),
            ("python-result-keys",
             'set(item) != {"test", "state", "signature"}', "False",
             [{"test": "Sample.test_x"}],
             [{"test": "Sample.test_x", "state": "failed",
               "signature": {"cell": "X", "branch": "B"}, "extra": 1}],
             [],
             1),
            ("python-selection-test-nonempty",
             'and type(item.get("test")) is str and item["test"]',
             'and type(item.get("test")) is str',
             [{"test": ""}],
             [],
             [],
             0),
            ("python-result-test-nonempty",
             'or type(item.get("test")) is not str or not item["test"]',
             'or type(item.get("test")) is not str',
             [{"test": "Sample.test_x"}],
             [{"test": "", "state": "failed",
               "signature": {"cell": "X", "branch": "B"}}],
             [],
             1),
            ("python-result-state-nonempty",
             'or type(item.get("state")) is not str or not item["state"]',
             'or type(item.get("state")) is not str',
             [{"test": "Sample.test_x"}],
             [{"test": "Sample.test_x", "state": "",
               "signature": {"cell": "X", "branch": "B"}}],
             [],
             0),
            ("python-event-name-nonempty",
             'and type(event.get("event")) is str and event["event"]',
             'and type(event.get("event")) is str',
             [{"test": "Sample.test_pass"}],
             [{"test": "Sample.test_pass", "state": "passed", "signature": None}],
             [{"event": "", "state": "error",
               "signature": {"branch": "error"}}],
             1),
            ("python-result-invalid",
             "                invalid = True\n"
             "                complete = False\n"
             "                continue",
             "                complete = False\n"
             "                continue",
             [{"test": "Sample.test_x"}],
             [{"broken": 1}],
             [],
             0),
        ]
        for index, (name, old, new, selection, outcome, events, exit_code) in enumerate(clause_cases):
            self.assertIn(old, runner_source, name)
            mutant_source = runner_source.replace(old, new, 1)
            clause_outcomes = {}
            for label, source in (("original", runner_source), ("mutant", mutant_source)):
                with tempfile.TemporaryDirectory() as temporary:
                    temp = Path(temporary)
                    script = temp / "run-python-suites.py"
                    script.write_text(source, encoding="utf-8")
                    shutil.copy2(ROOT / "scripts/check-known-failing.py",
                                 temp / "check-known-failing.py")
                    module = load_script(script, f"runner_clause_{index}_{label}")
                    fragment = temp / "fragment.json"
                    write_json(fragment, {
                        "schema": "p11scope/python-suite-fragment/v1",
                        "path": "tests/python/test_sample.py", "invocation": [],
                        "process_exit": exit_code, "complete": True,
                        "selection": selection, "results": outcome,
                        "suite_events": events,
                    })
                    output = temp / "merged.json"
                    problems = module.merge_typed_fragments(
                        [(fragment, "test_sample.py", [], exit_code)], output, "github")
                    rows = {row_["test"]: row_ for row_ in json.loads(output.read_text())["results"]}
                    clause_outcomes[label] = (
                        bool(problems) and rows["<suite-process>"]["state"] == "failed")
            self.record(results, name, clause_outcomes["original"], clause_outcomes["mutant"])

        # Suite-event states must be exact strings before set membership:
        # unhashable states are typed fragment_invalid, never a crash.
        state_str_mutant = self.mutate_source(ROOT / "scripts/run-python-suites.py",
                                              'and type(event.get("state")) is str\n'
                                              '                    and event.get("state") in SUITE_EVENT_STATES',
                                              'and event.get("state") in SUITE_EVENT_STATES')
        outcomes = {}
        for label, source in (("original", runner_source), ("mutant", state_str_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "run-python-suites.py"
                script.write_text(source, encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-known-failing.py",
                             temp / "check-known-failing.py")
                module = load_script(script, f"runner_state_str_{label}")
                fragment = temp / "fragment.json"
                write_json(fragment, {
                    "schema": "p11scope/python-suite-fragment/v1",
                    "path": "tests/python/test_sample.py", "invocation": [],
                    "process_exit": 0, "complete": True,
                    "selection": [{"test": "Sample.test_pass"}],
                    "results": [{"test": "Sample.test_pass", "state": "passed",
                                 "signature": None}],
                    "suite_events": [{"event": "tearDownModule", "state": [],
                                      "signature": {"branch": "error"}}],
                })
                output = temp / "merged.json"
                try:
                    problems = module.merge_typed_fragments(
                        [(fragment, "test_sample.py", [], 0)], output, "github")
                    rows = {row_["test"]: row_ for row_ in json.loads(output.read_text())["results"]}
                    ok = bool(problems) and rows["<suite-process>"]["state"] == "failed"
                except TypeError:
                    ok = False
                if label == "original":
                    original_ok = ok
                else:
                    mutant_ok = ok
        self.record(results, "python-event-state-str", original_ok, mutant_ok)

        # Python module terminal events must reach the typed fragment.
        typed_source = (ROOT / "scripts/typed-python-suite.py").read_text(encoding="utf-8")
        typed_mutant = self.mutate_source(ROOT / "scripts/typed-python-suite.py",
                                          '"suite_events": RECORDER.suite_events,', '"suite_events": [],')
        teardown_body = ("import unittest\nclass Sample(unittest.TestCase):\n def test_pass(self): pass\n"
                         "def tearDownModule(): raise AssertionError('x')\nunittest.main()\n")
        outcomes = {}
        for label, source in (("original", typed_source), ("mutant", typed_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                data, _run = self.python_suite_fragment(source, teardown_body, Path(temporary))
                outcomes[label] = bool(data and data.get("suite_events"))
        self.record(results, "python-suite-events", outcomes["original"], outcomes["mutant"])

        # A unittest-owned typed exception signature must not be degraded to
        # broad oracle/exception-type tokens.
        typed_mutant = self.mutate_source(ROOT / "scripts/typed-python-suite.py",
                                          "if custom is not None:", "if False:")
        custom_body = ("import unittest\nclass TypedFailure(AssertionError):\n"
                       " def __init__(self):\n  super().__init__('x')\n"
                       "  self.p11scope_signature={'cell':'X','branch':'exact_branch'}\n"
                       "class Sample(unittest.TestCase):\n def test_fail(self): raise TypedFailure()\nunittest.main()\n")
        outcomes = {}
        for label, source in (("original", typed_source), ("mutant", typed_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                data, _run = self.python_suite_fragment(source, custom_body, Path(temporary))
                signature = data["results"][0]["signature"] if data and data.get("results") else None
                outcomes[label] = signature == {"cell": "X", "branch": "exact_branch"}
        self.record(results, "python-custom-signature", outcomes["original"], outcomes["mutant"])

        # Cell nonqualifying rows are honest not_applicable evidence, never passes.
        cell_source = (ROOT / "scripts/ci/check-cell-results.py").read_text(encoding="utf-8")
        cell_mutant = self.mutate_source(ROOT / "scripts/ci/check-cell-results.py",
                                         'state = "not_applicable"', 'state = "passed"')
        outcomes = {}
        for label, source in (("original", cell_source), ("mutant", cell_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                (temp / "scripts/qualify-public-cli.sh").write_text("#!/bin/sh\n", encoding="utf-8")
                (temp / "scripts/ci/result_row.py").write_text(RESULT_ROW.read_text(encoding="utf-8"), encoding="utf-8")
                script = temp / "scripts/ci/check-cell-results.py"
                script.write_text(source, encoding="utf-8")
                rows_path = temp / "results.jsonl"
                rows_path.write_text(json.dumps({"cell": "smoke", "pass": False, "detail": "smoke",
                                                 "qualification": "nonqualifying"}) + "\n", encoding="utf-8")
                output = temp / "typed.json"
                run = subprocess.run([sys.executable, "-I", str(script), str(rows_path),
                                      "--allow-nonqualifying", "smoke", "--known-failing-results", str(output),
                                      "--known-failing-runner", "cell:scripts/qualify-public-cli.sh",
                                      "--known-failing-host", "github"], capture_output=True, text=True)
                state = None
                if output.exists():
                    state = json.loads(output.read_text())["results"][0]["state"]
                outcomes[label] = state == "not_applicable"
        self.record(results, "cell-nonqualifying-state", outcomes["original"], outcomes["mutant"])

        # A failed cell's exact branch sidecar must not be degraded to the
        # broad cell/qualification pair.
        cell_mutant = self.mutate_source(ROOT / "scripts/ci/check-cell-results.py",
            'signature = sidecar if sidecar is not None else {"cell": cell, "qualification": qualification}',
            'signature = {"cell": cell, "qualification": qualification}')
        outcomes = {}
        for label, source in (("original", cell_source), ("mutant", cell_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                (temp / "scripts/qualify-public-cli.sh").write_text("#!/bin/sh\n", encoding="utf-8")
                (temp / "scripts/ci/result_row.py").write_text(RESULT_ROW.read_text(encoding="utf-8"), encoding="utf-8")
                script = temp / "scripts/ci/check-cell-results.py"
                script.write_text(source, encoding="utf-8")
                rows_path = temp / "results.jsonl"
                rows_path.write_text(json.dumps({"cell": "a", "pass": False, "detail": "d", "qualification": "qualified", "run_id": "run-1"}) + "\n", encoding="utf-8")
                signature = {"cell": "a", "branch": "sign_not_attributed"}
                (temp / "a.typed-failure.json").write_text(json.dumps({"cell": "a", "run_id": "run-1", "signature": signature}) + "\n", encoding="utf-8")
                output = temp / "typed.json"
                subprocess.run([sys.executable, "-I", str(script), str(rows_path), "--require", "a",
                                "--known-failing-results", str(output), "--known-failing-runner",
                                "cell:scripts/qualify-public-cli.sh", "--known-failing-host", "github"],
                               capture_output=True, text=True)
                emitted = json.loads(output.read_text())["results"][0]["signature"] if output.exists() else None
                outcomes[label] = emitted == signature
        self.record(results, "cell-branch-sidecar", outcomes["original"], outcomes["mutant"])

        # Cell rows are admitted strictly: duplicate keys must fail the
        # row instead of collapsing (a failed cell rewritten as a pass).
        cell_mutant = self.mutate_source(ROOT / "scripts/ci/check-cell-results.py",
                                         "row, row_problems = checker.strict_json(line, f\"line {number}\")",
                                         "row, row_problems = json.loads(line), []")
        outcomes = {}
        for label, source in (("original", cell_source), ("mutant", cell_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                (temp / "scripts/qualify-public-cli.sh").write_text("#!/bin/sh\n", encoding="utf-8")
                (temp / "scripts/ci/result_row.py").write_text(RESULT_ROW.read_text(encoding="utf-8"), encoding="utf-8")
                script = temp / "scripts/ci/check-cell-results.py"
                script.write_text(source, encoding="utf-8")
                rows_path = temp / "results.jsonl"
                rows_path.write_text('{"cell":"a","pass":false,"pass":true,'
                                     '"qualification":"qualified","detail":"d"}\n', encoding="utf-8")
                run = subprocess.run([sys.executable, "-I", str(script), str(rows_path), "--require", "a"],
                                     capture_output=True, text=True)
                outcomes[label] = run.returncode != 0
        self.record(results, "cell-row-dup-keys", outcomes["original"], outcomes["mutant"])

        # Cell sidecars are admitted strictly: contradictory duplicate
        # envelope keys must fail instead of collapsing to one.
        cell_mutant = self.mutate_source(ROOT / "scripts/ci/check-cell-results.py",
                                         "value, _load_problems = checker.strict_json(text, str(path))",
                                         "value = json.loads(text)")
        outcomes = {}
        for label, source in (("original", cell_source), ("mutant", cell_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                (temp / "scripts/qualify-public-cli.sh").write_text("#!/bin/sh\n", encoding="utf-8")
                (temp / "scripts/ci/result_row.py").write_text(RESULT_ROW.read_text(encoding="utf-8"), encoding="utf-8")
                script = temp / "scripts/ci/check-cell-results.py"
                script.write_text(source, encoding="utf-8")
                rows_path = temp / "results.jsonl"
                rows_path.write_text(json.dumps({"cell": "a", "pass": False, "detail": "d",
                                                 "qualification": "qualified", "run_id": "run-1"}) + "\n", encoding="utf-8")
                (temp / "a.typed-failure.json").write_text(
                    '{"cell":"a","run_id":"run-1","signature":{"cell":"a","branch":"x"},'
                    '"signature":{"cell":"a","branch":"y"}}\n', encoding="utf-8")
                output = temp / "typed.json"
                run = subprocess.run([sys.executable, "-I", str(script), str(rows_path), "--require", "a",
                                      "--known-failing-results", str(output),
                                      "--known-failing-runner", "cell:scripts/qualify-public-cli.sh",
                                      "--known-failing-host", "github"],
                                     capture_output=True, text=True)
                outcomes[label] = run.returncode != 0 and not output.exists()
        self.record(results, "cell-sidecar-dup-keys", outcomes["original"], outcomes["mutant"])

        # The shared registry loader rejects duplicate keys: restoring
        # plain loads collapses them back into one mapping.
        helper_source = (ROOT / "scripts/check-known-failing.py").read_text(encoding="utf-8")
        helper_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    registry, load_problems = strict_json(text, str(path))",
            "    registry, load_problems = json.loads(text), []")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", helper_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                registry = temp / "ignored-tests.json"
                registry.write_text(
                    '{"schema": "p11scope/ignored-tests/v1", "sites": ['
                    '{"file": "a.rs", "path": "X", "file": "b.rs"}]}\n', encoding="utf-8")
                module = load_script(script, f"registry_helper_{label}")
                _files, problems = module.load_ignored_registry(registry)
                outcomes[label] = problems != []
        self.record(results, "ignored-registry-dup-keys", outcomes["original"], outcomes["mutant"])

        # The shared registry loader requires an object with a sites list:
        # dropping the shape guard crashes on null or non-list sites.
        shape_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    if load_problems or type(registry) is not dict or type(registry.get(\"sites\")) is not list:",
            "    if load_problems:")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", shape_mutant)):
            label_ok = True
            for index, content in enumerate(("null\n",
                                            '{"schema": "p11scope/ignored-tests/v1", "sites": null}\n',
                                            '{"schema": "p11scope/ignored-tests/v1", "sites": 0}\n')):
                with tempfile.TemporaryDirectory() as temporary:
                    temp = Path(temporary)
                    script = temp / "check-known-failing.py"
                    script.write_text(source, encoding="utf-8")
                    registry = temp / "ignored-tests.json"
                    registry.write_text(content, encoding="utf-8")
                    module = load_script(script, f"registry_shape_{index}_{label}")
                    try:
                        _files, problems = module.load_ignored_registry(registry)
                    except (AttributeError, TypeError):
                        label_ok = False
                        break
                    label_ok = label_ok and problems != []
            outcomes[label] = label_ok
        self.record(results, "ignored-registry-shape", outcomes["original"], outcomes["mutant"])

        # The cell emitter surfaces registry problems instead of mapping
        # on: dropping the propagation silently falls back to runner paths.
        propagate_mutant = self.mutate_source(ROOT / "scripts/ci/check-cell-results.py",
                                              "    test_files, registry_problems = ignored_test_files()\n"
                                              "    if registry_problems:\n"
                                              "        return \"; \".join(registry_problems)",
                                              "    test_files, registry_problems = ignored_test_files()")
        outcomes = {}
        for label, source in (("original", cell_source), ("mutant", propagate_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                (temp / "scripts/qualify-public-cli.sh").write_text("#!/bin/sh\n", encoding="utf-8")
                (temp / "scripts/ci/result_row.py").write_text(RESULT_ROW.read_text(encoding="utf-8"), encoding="utf-8")
                (temp / "tests").mkdir()
                (temp / "tests/ignored-tests.json").write_text("null\n", encoding="utf-8")
                script = temp / "scripts/ci/check-cell-results.py"
                script.write_text(source, encoding="utf-8")
                rows_path = temp / "results.jsonl"
                rows_path.write_text(json.dumps({"cell": "a", "pass": True, "detail": "d",
                                                 "qualification": "qualified"}) + "\n", encoding="utf-8")
                output = temp / "typed.json"
                run = subprocess.run([sys.executable, "-I", str(script), str(rows_path), "--require", "a",
                                      "--known-failing-results", str(output),
                                      "--known-failing-runner", "cell:scripts/qualify-public-cli.sh",
                                      "--known-failing-host", "github"],
                                     capture_output=True, text=True)
                outcomes[label] = run.returncode != 0 and not output.exists()
        self.record(results, "cell-emit-registry-propagate", outcomes["original"], outcomes["mutant"])

        # A null cell row must be a typed row-shape refusal: restoring the
        # None-sentinel check silently skips it and greens the run.
        row_null_mutant = self.mutate_source(ROOT / "scripts/ci/check-cell-results.py",
                                             "if row is checker.PARSE_FAILED:",
                                             "if row is None:")
        outcomes = {}
        for label, source in (("original", cell_source), ("mutant", row_null_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                (temp / "scripts/qualify-public-cli.sh").write_text("#!/bin/sh\n", encoding="utf-8")
                (temp / "scripts/ci/result_row.py").write_text(RESULT_ROW.read_text(encoding="utf-8"), encoding="utf-8")
                script = temp / "scripts/ci/check-cell-results.py"
                script.write_text(source, encoding="utf-8")
                rows_path = temp / "results.jsonl"
                rows_path.write_text(json.dumps({"cell": "good", "pass": True, "detail": "d",
                                                 "qualification": "qualified"}) + "\nnull\n", encoding="utf-8")
                run = subprocess.run([sys.executable, "-I", str(script), str(rows_path), "--require", "good"],
                                     capture_output=True, text=True)
                outcomes[label] = run.returncode != 0
        self.record(results, "cell-row-null", outcomes["original"], outcomes["mutant"])

        # Privileged sidecars must drive the failed-row signature and remain
        # strictly typed.
        privileged_source = (ROOT / "scripts/ci/privileged-lib-results.py").read_text(encoding="utf-8")
        privileged_mutants = {
            "privileged-sidecar-ignored": self.mutate_source(
                ROOT / "scripts/ci/privileged-lib-results.py", "if len(parts) == 3:", "if False:"),
            "privileged-invalid-sidecar-accepted": self.mutate_source(
                ROOT / "scripts/ci/privileged-lib-results.py", "    if problems:\n", "    if False:\n"),
        }

        def privileged_behavior(source, sidecar_text):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "tests").mkdir()
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-ignored-tests.py", temp / "scripts/check-ignored-tests.py")
                shutil.copy2(ROOT / "tests/ignored-tests.json", temp / "tests/ignored-tests.json")
                script = temp / "scripts/ci/privileged-lib-results.py"
                script.write_text(source, encoding="utf-8")
                name = "inventory::privileged_tests::privileged_identity_kernel_sweep_cell_lp64"
                selection = temp / "selection.txt"; verdicts = temp / "verdicts.tsv"
                sidecar = temp / "sidecar.json"; output = temp / "out.json"
                selection.write_text(name + "\n", encoding="utf-8")
                sidecar.write_text(sidecar_text, encoding="utf-8")
                verdicts.write_text(name + "\tFAIL\t" + str(sidecar) + "\n", encoding="utf-8")
                run = subprocess.run([sys.executable, "-I", str(script), str(selection), str(verdicts), str(output), "github"],
                                     capture_output=True, text=True)
                return run, (json.loads(output.read_text()) if output.exists() else None)

        valid_sidecar = '{"cell":"X","branch":"exactly_one_module"}\n'
        original_run, original_doc = privileged_behavior(privileged_source, valid_sidecar)
        mutant_run, mutant_doc = privileged_behavior(privileged_mutants["privileged-sidecar-ignored"], valid_sidecar)
        original_ok = (original_run.returncode == 0 and original_doc["results"][0]["signature"] ==
                       {"cell": "X", "branch": "exactly_one_module"})
        mutant_ok = (mutant_run.returncode == 0 and mutant_doc["results"][0]["signature"] ==
                     {"cell": "X", "branch": "exactly_one_module"})
        self.record(results, "privileged-sidecar-ignored", original_ok, mutant_ok)

        invalid_sidecar = '{"branch":"raw prose with spaces"}\n'
        original_run, _doc = privileged_behavior(privileged_source, invalid_sidecar)
        mutant_run, mutant_doc = privileged_behavior(privileged_mutants["privileged-invalid-sidecar-accepted"], invalid_sidecar)
        original_ok = original_run.returncode != 0
        mutant_ok = mutant_run.returncode != 0 or mutant_doc is None
        self.record(results, "privileged-invalid-sidecar-accepted", original_ok, mutant_ok)

        # Privileged sidecars are admitted strictly: contradictory duplicate
        # branches must fail instead of collapsing to one.
        dup_sidecar = '{"cell":"X","branch":"x","branch":"y"}\n'
        sidecar_mutant = self.mutate_source(
            ROOT / "scripts/ci/privileged-lib-results.py",
            "value, _load_problems = checker.strict_json(text, str(path))",
            "value = json.loads(text)")
        original_run, _doc = privileged_behavior(privileged_source, dup_sidecar)
        mutant_run, _doc = privileged_behavior(sidecar_mutant, dup_sidecar)
        self.record(results, "privileged-sidecar-dup-keys",
                    original_run.returncode != 0, mutant_run.returncode != 0)

        # The privileged registry read is strict: a duplicate-key registry
        # fails instead of collapsing to one mapping.
        propagate_mutant = self.mutate_source(
            ROOT / "scripts/ci/privileged-lib-results.py",
            "    if registry_problems:\n"
            "        print(f\"privileged-lib-results: cannot read ignored-test registry: {'; '.join(registry_problems)}\", file=sys.stderr)\n"
            "        return 1",
            "    if False:\n"
            "        print(f\"privileged-lib-results: cannot read ignored-test registry: {'; '.join(registry_problems)}\", file=sys.stderr)\n"
            "        return 1")
        outcomes = {}
        for label, source in (("original", privileged_source), ("mutant", propagate_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "tests").mkdir()
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-ignored-tests.py", temp / "scripts/check-ignored-tests.py")
                (temp / "tests/ignored-tests.json").write_text("null\n", encoding="utf-8")
                os.symlink(ROOT / "src", temp / "src")
                script = temp / "scripts/ci/privileged-lib-results.py"
                script.write_text(source, encoding="utf-8")
                name = "attach::inventory::activation::privileged_tests::privileged_task4_inventory_n2048_lp64"
                selection = temp / "selection.txt"; verdicts = temp / "verdicts.tsv"; output = temp / "out.json"
                selection.write_text(name + "\n", encoding="utf-8")
                verdicts.write_text(name + "\tPASS\n", encoding="utf-8")
                run = subprocess.run([sys.executable, "-I", str(script), str(selection), str(verdicts), str(output), "github"],
                                     capture_output=True, text=True)
                outcomes[label] = run.returncode != 0
        self.record(results, "privileged-registry-propagate", outcomes["original"], outcomes["mutant"])

        # The shared loader lets missing files raise so each caller applies
        # its own missing-file policy visibly; swallowing the raise back
        # into an empty mapping hides absence from the loud consumer.
        missing_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    except FileNotFoundError:\n        raise",
            "    except FileNotFoundError:\n        return {}, []")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", missing_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                module = load_script(script, f"registry_missing_{label}")
                try:
                    module.load_ignored_registry(temp / "absent.json")
                    outcomes[label] = False
                except FileNotFoundError:
                    outcomes[label] = True
        self.record(results, "ignored-registry-missing", outcomes["original"], outcomes["mutant"])

        # Unreadable registries are typed problems, not silent empty maps.
        unreadable_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    except (OSError, UnicodeDecodeError) as exc:\n"
            "        return {}, [f\"{path}: cannot read ignored-test registry: {exc}\"]",
            "    except OSError:\n"
            "        return {}, []")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", unreadable_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                blocked = temp / "ignored-tests.json"
                blocked.mkdir()
                module = load_script(script, f"registry_unreadable_{label}")
                _files, problems = module.load_ignored_registry(blocked)
                outcomes[label] = problems != []
        self.record(results, "ignored-registry-unreadable", outcomes["original"], outcomes["mutant"])

        # Undecodable registries are typed problems, never tracebacks.
        undecodable_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    except (OSError, UnicodeDecodeError) as exc:\n"
            "        return {}, [f\"{path}: cannot read ignored-test registry: {exc}\"]",
            "    except OSError as exc:\n"
            "        return {}, [f\"{path}: cannot read ignored-test registry: {exc}\"]")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", undecodable_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                bad = temp / "ignored-tests.json"
                bad.write_bytes(b'{"sites": [\xff]}\n')
                module = load_script(script, f"registry_undecodable_{label}")
                try:
                    _files, problems = module.load_ignored_registry(bad)
                except UnicodeDecodeError:
                    outcomes[label] = False
                else:
                    outcomes[label] = problems != []
        self.record(results, "ignored-registry-undecodable", outcomes["original"], outcomes["mutant"])

        # The static list loader types undecodable files instead of
        # raising: dropping UnicodeDecodeError reopens the traceback.
        list_decode_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    except (OSError, UnicodeDecodeError) as exc:\n"
            "        return [], [f\"{path}: cannot read known-failing list: {exc}\"]",
            "    except OSError as exc:\n"
            "        return [], [f\"{path}: cannot read known-failing list: {exc}\"]")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", list_decode_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                bad = temp / "known-failing.json"
                bad.write_bytes(b'{"rows": [\xff]}\n')
                module = load_script(script, f"list_undecodable_{label}")
                try:
                    _rows, problems = module.load_list(bad)
                except UnicodeDecodeError:
                    outcomes[label] = False
                else:
                    outcomes[label] = problems != []
        self.record(results, "static-list-undecodable", outcomes["original"], outcomes["mutant"])

        # The known-issue registry loader types undecodable files as
        # present-but-broken instead of raising.
        issue_decode_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    except (OSError, UnicodeDecodeError) as exc:\n"
            "        return True, {}, [f\"known-issue registry: cannot read {path}: {exc}\"]",
            "    except OSError as exc:\n"
            "        return True, {}, [f\"known-issue registry: cannot read {path}: {exc}\"]")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", issue_decode_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                (temp / "docs").mkdir()
                (temp / "docs/known-limitations.md").write_bytes(b'# t\xff\n')
                module = load_script(script, f"issue_undecodable_{label}")
                try:
                    _present, _registry, problems = module.load_issue_registry(temp)
                except UnicodeDecodeError:
                    outcomes[label] = False
                else:
                    outcomes[label] = problems != []
        self.record(results, "issue-registry-undecodable", outcomes["original"], outcomes["mutant"])

        # The ignored cross-check validator types undecodable files
        # instead of raising.
        validator_decode_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    except (OSError, UnicodeDecodeError) as exc:\n"
            "        return [f\"{path}: cannot read ignored-test registry: {exc}\"]",
            "    except OSError as exc:\n"
            "        return [f\"{path}: cannot read ignored-test registry: {exc}\"]")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", validator_decode_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                (temp / "tests").mkdir()
                (temp / "tests/ignored-tests.json").write_bytes(b'{"sites": [\xff]}\n')
                module = load_script(script, f"validator_undecodable_{label}")
                try:
                    problems = module.validate_ignored_known_failing(temp, [])
                except UnicodeDecodeError:
                    outcomes[label] = False
                else:
                    outcomes[label] = problems != []
        self.record(results, "ignored-validator-undecodable", outcomes["original"], outcomes["mutant"])

        # The cell fallback on a missing registry is deliberate and pinned:
        # re-raising instead breaks registry-less runner-path operation.
        fallback_mutant = self.mutate_source(
            ROOT / "scripts/ci/check-cell-results.py",
            "    except FileNotFoundError:\n"
            "        # Registry-less trees keep the runner-path fallback; every other\n"
            "        # read failure is a typed problem the caller must surface.\n"
            "        return {}, []",
            "    except FileNotFoundError:\n"
            "        raise")
        outcomes = {}
        for label, source in (("original", cell_source), ("mutant", fallback_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                (temp / "scripts/ci/result_row.py").write_text(RESULT_ROW.read_text(encoding="utf-8"), encoding="utf-8")
                script = temp / "scripts/ci/check-cell-results.py"
                script.write_text(source, encoding="utf-8")
                module = load_script(script, f"cell_fallback_{label}")
                try:
                    outcomes[label] = module.ignored_test_files() == ({}, [])
                except FileNotFoundError:
                    outcomes[label] = False
        self.record(results, "cell-missing-fallback", outcomes["original"], outcomes["mutant"])

        # The privileged converter fails loud on a missing registry: falling
        # back silently would let the token index green the run instead.
        priv_missing_mutant = self.mutate_source(
            ROOT / "scripts/ci/privileged-lib-results.py",
            "    try:\n"
            "        files, registry_problems = checker_module().load_ignored_registry(ROOT / \"tests/ignored-tests.json\")\n"
            "    except FileNotFoundError as error:\n"
            "        print(f\"privileged-lib-results: cannot read ignored-test registry: {error}\", file=sys.stderr)\n"
            "        return 1",
            "    try:\n"
            "        files, registry_problems = checker_module().load_ignored_registry(ROOT / \"tests/ignored-tests.json\")\n"
            "    except FileNotFoundError:\n"
            "        files, registry_problems = {}, []")
        outcomes = {}
        for label, source in (("original", privileged_source), ("mutant", priv_missing_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-ignored-tests.py", temp / "scripts/check-ignored-tests.py")
                os.symlink(ROOT / "src", temp / "src")
                script = temp / "scripts/ci/privileged-lib-results.py"
                script.write_text(source, encoding="utf-8")
                name = "attach::inventory::activation::privileged_tests::privileged_task4_inventory_n2048_lp64"
                selection = temp / "selection.txt"; verdicts = temp / "verdicts.tsv"; output = temp / "out.json"
                selection.write_text(name + "\n", encoding="utf-8")
                verdicts.write_text(name + "\tPASS\n", encoding="utf-8")
                run = subprocess.run([sys.executable, "-I", str(script), str(selection), str(verdicts), str(output), "github"],
                                     capture_output=True, text=True)
                outcomes[label] = run.returncode != 0
        self.record(results, "privileged-missing-loud", outcomes["original"], outcomes["mutant"])

        # An undecodable fragment is fragment_invalid, never a traceback.
        fragment_decode_mutant = self.mutate_source(
            ROOT / "scripts/run-python-suites.py",
            "        except (OSError, UnicodeDecodeError):\n"
            "            fragment = None",
            "        except OSError:\n"
            "            fragment = None")
        outcomes = {}
        for label, source in (("original", runner_source), ("mutant", fragment_decode_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "run-python-suites.py"
                script.write_text(source, encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-known-failing.py", temp / "check-known-failing.py")
                module = load_script(script, f"runner_fragment_decode_{label}")
                fragment = temp / "fragment.json"
                fragment.write_bytes(b'{"process_exit": \xff}\n')
                output = temp / "merged.json"
                try:
                    problems = module.merge_typed_fragments(
                        [(fragment, "test_sample.py", [], 1)], output, "github")
                    rows = {row_["test"]: row_ for row_ in json.loads(output.read_text())["results"]}
                    outcomes[label] = bool(problems) and rows["<suite-process>"]["state"] == "failed"
                except UnicodeDecodeError:
                    outcomes[label] = False
        self.record(results, "merge-fragment-decode", outcomes["original"], outcomes["mutant"])

        # An undecodable toolchain file fails discovery closed, never a traceback.
        toolchain_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "        toolchain = toolchain_file.read_text(encoding=\"utf-8\").strip()\n"
            "    except (OSError, UnicodeDecodeError):\n"
            "        return False",
            "        toolchain = toolchain_file.read_text(encoding=\"utf-8\").strip()\n"
            "    except OSError:\n"
            "        return False")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", toolchain_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                (temp / ".release-rust-version").write_bytes(b"1.99.1\xff\n")
                module = load_script(script, f"checker_toolchain_{label}")
                try:
                    outcomes[label] = module.cargo_list_probe(temp, {"path": "tests/x.rs"}) is False
                except UnicodeDecodeError:
                    outcomes[label] = False
        self.record(results, "toolchain-decode", outcomes["original"], outcomes["mutant"])

        # An undecodable suite registry fails registration closed, never a traceback.
        registry_read_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    except (OSError, UnicodeDecodeError):\n        return None",
            "    except OSError:\n        return None")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", registry_read_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                (temp / "scripts").mkdir()
                (temp / "scripts/run-python-suites.py").write_bytes(b"RUN = [\xff\n")
                module = load_script(script, f"checker_registry_read_{label}")
                probe_row = {"path": "tests/python/test_sample.py", "runner": "python-suite"}
                try:
                    outcomes[label] = module.python_suite_registered(temp, probe_row) is False
                except UnicodeDecodeError:
                    outcomes[label] = False
        self.record(results, "registry-read-decode", outcomes["original"], outcomes["mutant"])

        # The registry is parsed as data, never executed: restoring
        # empty-namespace exec crashes on the production file's
        # module-global top level instead of registering its members.
        registry_exec_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    try:\n        tree = ast.parse(text)\n    except SyntaxError:\n        return None",
            "    namespace = {}\n"
            "    exec(compile(text, str(registry_path), \"exec\"), namespace)\n"
            "    tree = ast.parse(text)")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", registry_exec_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                (temp / "scripts").mkdir()
                shutil.copy2(ROOT / "scripts/run-python-suites.py",
                             temp / "scripts/run-python-suites.py")
                module = load_script(script, f"checker_registry_noexec_{label}")
                probe_row = {"path": "tests/python/test_cell_results.py",
                             "runner": "python-suite", "invocation": []}
                try:
                    outcomes[label] = module.python_suite_registered(temp, probe_row) is True
                except NameError:
                    outcomes[label] = False
        self.record(results, "registry-no-exec", outcomes["original"], outcomes["mutant"])

        # An undecodable drift driver reads as missing, never a traceback.
        driver_mutant = self.mutate_source(
            ROOT / "scripts/run-python-suites.py",
            "        except (FileNotFoundError, OSError, UnicodeDecodeError):",
            "        except FileNotFoundError:")
        outcomes = {}
        for label, source in (("original", runner_source), ("mutant", driver_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "run-python-suites.py"
                script.write_text(source, encoding="utf-8")
                (temp / "driver").mkdir()
                (temp / "driver/bad.py").write_bytes(b"x = \xff\n")
                module = load_script(script, f"runner_driver_{label}")
                try:
                    outcomes[label] = module.read_driver(temp)("driver/bad.py") is None
                except UnicodeDecodeError:
                    outcomes[label] = False
        self.record(results, "driver-decode", outcomes["original"], outcomes["mutant"])

        # Promoted curated tests outside the ignored registry are mapped by
        # the Rust-source fallback; disabling it recreates the shard failure.
        fallback_mutant = privileged_source.replace("if len(candidates) == 1:", "if False:", 1)
        outcomes = {}
        for label, source in (("original", privileged_source), ("mutant", fallback_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "tests").mkdir()
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-ignored-tests.py", temp / "scripts/check-ignored-tests.py")
                shutil.copy2(ROOT / "tests/ignored-tests.json", temp / "tests/ignored-tests.json")
                os.symlink(ROOT / "src", temp / "src")
                script = temp / "scripts/ci/privileged-lib-results.py"
                script.write_text(source, encoding="utf-8")
                name = "attach::inventory::activation::privileged_tests::privileged_task4_inventory_n2048_lp64"
                selection = temp / "selection.txt"; verdicts = temp / "verdicts.tsv"; output = temp / "out.json"
                selection.write_text(name + "\n", encoding="utf-8")
                verdicts.write_text(name + "\tPASS\n", encoding="utf-8")
                run = subprocess.run([sys.executable, "-I", str(script), str(selection), str(verdicts), str(output), "github"],
                                     capture_output=True, text=True)
                outcomes[label] = run.returncode == 0
        self.record(results, "privileged-promoted-source-fallback", outcomes["original"], outcomes["mutant"])

        # Rust terse-list parsing and the pinned cargo wrapper are executable
        # discovery controls, not incidental implementation details.
        checker_source = CHECKER.read_text(encoding="utf-8")
        rust_mutants = {
            "rust-terse-parser": checker_source.replace('line[: -len(": test")].strip()', 'line[:-5].strip()', 1),
            "rust-cargo-wrapper": checker_source.replace('str(cargo_wrapper), f"+{toolchain}"', '"cargo", f"+{toolchain}"', 1),
        }

        def rust_probe_ok(source):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                try:
                    module = load_script(script, "checker_mutant")
                except Exception:
                    return False
                root = temp / "root"; (root / "scripts").mkdir(parents=True)
                (root / ".release-rust-version").write_text("1.99.1\n", encoding="utf-8")
                wrapper = root / "scripts/cargo.sh"
                wrapper.write_text("#!/bin/sh\n", encoding="utf-8"); wrapper.chmod(0o755)
                artifact = {"reason": "compiler-artifact", "executable": "/tmp/libtest",
                            "target": {"test": True, "name": "inventory_command"}}
                def fake_run(command, **kwargs):
                    del kwargs
                    if command[0].endswith("cargo.sh"):
                        return subprocess.CompletedProcess(command, 0, json.dumps(artifact) + "\n", "")
                    if command[:3] == ["/tmp/libtest", "--list", "--format"]:
                        return subprocess.CompletedProcess(command, 0, "inventory::privileged_tests::example_cell: test\n", "")
                    raise AssertionError(command)
                rust_row = row(path="tests/inventory_command.rs", test="inventory::privileged_tests::example_cell",
                               runner="privileged-lib")
                try:
                    with mock.patch.object(module.subprocess, "run", side_effect=fake_run):
                        return module.cargo_list_probe(root, rust_row)
                except Exception:
                    return False

        for name, mutant in rust_mutants.items():
            self.record(results, name, rust_probe_ok(checker_source), rust_probe_ok(mutant))

        # Legacy declaration exemptions are runner-scoped statically as well as
        # at result-evaluation time.
        legacy_mutant = checker_source.replace(
            "legacy_always = set(LEGACY_CELL_EXPECTED) if runner == PUBLIC_CLI_RUNNER else set()",
            "legacy_always = set(LEGACY_CELL_EXPECTED)", 1)
        outcomes = {}
        for label, source in (("original", checker_source), ("mutant", legacy_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                checker = temp / "check-known-failing.py"
                checker.write_text(source, encoding="utf-8")
                f = fixture(self)
                (f.root / ".github/workflows/main.yml").write_text(
                    "jobs:\n  test:\n    steps:\n      - run: |\n"
                    "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" \\\n"
                    "            --expected-failure profile-cgroup \\\n"
                    "            --known-failing-results \"$out/kf.json\" \\\n"
                    "            --known-failing-runner cell:scripts/ci/run-run-tree.sh \\\n"
                    "            --known-failing-host github\n", encoding="utf-8")
                run = subprocess.run([sys.executable, "-I", str(checker), "--root", str(f.root)],
                                     capture_output=True, text=True)
                outcomes[label] = run.returncode != 0
        self.record(results, "legacy-declaration-scope", outcomes["original"], outcomes["mutant"])

        # --require is presence evidence and may overlap an outcome class;
        # only outcome classes themselves are mutually exclusive.
        cell_order_mutant = cell_source.replace(
            "        for cell in selection_order:\n            if cell in selected_seen:\n                continue\n",
            "        for cell in selection_order:\n            if cell in selected_seen:\n                problems.append(f\"typed selection overlap: {cell}\")\n                continue\n",
            1)
        outcomes = {}
        for label, source in (("original", cell_source), ("mutant", cell_order_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                (temp / "scripts/qualify-public-cli.sh").write_text("#!/bin/sh\n", encoding="utf-8")
                (temp / "scripts/ci/result_row.py").write_text(RESULT_ROW.read_text(encoding="utf-8"), encoding="utf-8")
                (temp / "tests").mkdir()
                (temp / "tests/known-failing.json").write_text('{"schema":"p11scope/known-failing/v1","rows":[]}\n', encoding="utf-8")
                (temp / ".github/workflows").mkdir(parents=True)
                (temp / ".github/workflows/main.yml").write_text("jobs: {}\n", encoding="utf-8")
                script = temp / "scripts/ci/check-cell-results.py"
                script.write_text(source, encoding="utf-8")
                rows_path = temp / "results.jsonl"
                rows_path.write_text(json.dumps({"cell": "smoke", "pass": False, "detail": "smoke",
                                                 "qualification": "nonqualifying"}) + "\n", encoding="utf-8")
                output = temp / "typed.json"
                run = subprocess.run([sys.executable, "-I", str(script), str(rows_path),
                                      "--require", "smoke", "--allow-nonqualifying", "smoke",
                                      "--known-failing-results", str(output),
                                      "--known-failing-runner", "cell:scripts/qualify-public-cli.sh",
                                      "--known-failing-host", "github"], capture_output=True, text=True)
                outcomes[label] = run.returncode == 0
        self.record(results, "cell-require-orthogonal-selection", outcomes["original"], outcomes["mutant"])

        # Repeated declarations for one runner/results stream compare every
        # selection category, not only the two legacy outcome lists.
        repeated_mutant = checker_source.replace(
            'for key in ("expected", "intermittent", "required", "nonqualifying", "require_file")):',
            'for key in ("expected", "intermittent")):', 1)

        def repeated_declaration_refused(source):
            with tempfile.TemporaryDirectory() as temporary:
                checker = Path(temporary) / "check-known-failing.py"
                checker.write_text(source, encoding="utf-8")
                f = fixture(self)
                f.shell_cell(declarations=False)

                def invocation(option):
                    return (
                        "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
                        + option
                        + " --known-failing-results \"$out/kf.json\""
                        + " --known-failing-runner cell:scripts/ci/cells.sh"
                        + " --known-failing-host github\n"
                    )

                (f.root / ".github/workflows/main.yml").write_text(
                    "jobs:\n  test:\n    steps:\n      - run: |\n"
                    + invocation("--require alpha") + invocation("--require beta"), encoding="utf-8")
                run = subprocess.run([sys.executable, "-I", str(checker), "--root", str(f.root)],
                                     capture_output=True, text=True)
                return run.returncode != 0

        self.record(results, "workflow-repeated-selection-categories",
                    repeated_declaration_refused(checker_source), repeated_declaration_refused(repeated_mutant))

        # The workflow parser preserves the provider matrix shell array
        # expansion point; dropping it loses the suite=no nonqualifying row.
        array_mutant = checker_source.replace(
            '            option_sequence.append(("array-expansion", array_match.group(1)))',
            '            pass', 1)
        outcomes = {}
        for label, source in (("original", checker_source), ("mutant", array_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                script = Path(temporary) / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                module = load_script(script, f"workflow_parser_{label}")
                invocations, scan_problems = module.workflow_invocations(ROOT)
                provider = [item for item in invocations
                            if item["runner"] == "cell:scripts/ci/provider-matrix-cell.sh"
                            and item["job"] == "installed-cells"]
                outcomes[label] = (not scan_problems and len(provider) == 3 and
                                   sum(("array-expansion", "allow_extra") in item["option_sequence"]
                                       for item in provider) == 1)
        self.record(results, "workflow-array-expansion-loss", outcomes["original"], outcomes["mutant"])

        # Dynamic require-file inventory is consumed into the typed
        # selection; dropping it recreates the vng paranoid-bonus failure.
        require_file_mutant = cell_source.replace(
            "                required.append(line)\n                selection_order.append(line)\n",
            "                pass\n", 1)
        outcomes = {}
        for label, source in (("original", cell_source), ("mutant", require_file_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "scripts/check-known-failing.py").write_text(CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                (temp / "scripts/qualify-public-cli.sh").write_text("#!/bin/sh\n", encoding="utf-8")
                (temp / "scripts/ci/result_row.py").write_text(RESULT_ROW.read_text(encoding="utf-8"), encoding="utf-8")
                (temp / "tests").mkdir()
                (temp / "tests/known-failing.json").write_text('{"schema":"p11scope/known-failing/v1","rows":[]}\n', encoding="utf-8")
                (temp / ".github/workflows").mkdir(parents=True)
                (temp / ".github/workflows/main.yml").write_text("jobs: {}\n", encoding="utf-8")
                script = temp / "scripts/ci/check-cell-results.py"
                script.write_text(source, encoding="utf-8")
                rows_path = temp / "results.jsonl"
                rows_path.write_text(json.dumps({"cell": "bonus", "pass": True, "detail": "ok",
                                                 "qualification": "qualified"}) + "\n", encoding="utf-8")
                require_file = temp / "dynamic.txt"
                require_file.write_text("bonus\n", encoding="utf-8")
                output = temp / "typed.json"
                run = subprocess.run([sys.executable, "-I", str(script), str(rows_path),
                                      "--require-file", str(require_file),
                                      "--known-failing-results", str(output),
                                      "--known-failing-runner", "cell:scripts/qualify-public-cli.sh",
                                      "--known-failing-host", "github"], capture_output=True, text=True)
                outcomes[label] = run.returncode == 0
        self.record(results, "cell-require-file-consumption", outcomes["original"], outcomes["mutant"])

        # Both public-cli minimal checker sites must consume the dynamic
        # inventory file; dropping either one is caught by the workflow contract.
        workflow_text = (ROOT / ".github/workflows/privileged-kernels.yml").read_text(encoding="utf-8")
        flag = '--require-file "$out/minimal-cells/dynamic-selection.txt"'
        workflow_mutant = workflow_text.replace(flag, "", 1)
        self.record(results, "workflow-dynamic-require-file",
                    workflow_text.count(flag) == 2, workflow_mutant.count(flag) == 2)

        artifact_flag = "cli-out/minimal-cells/known-failing-results.json"
        artifact_mutant = workflow_text.replace(artifact_flag, "", 1)
        self.record(results, "workflow-minimal-typed-artifact",
                    artifact_flag in workflow_text and "cli-out/minimal-cells/dynamic-selection.txt" in workflow_text,
                    artifact_flag in artifact_mutant and "cli-out/minimal-cells/dynamic-selection.txt" in artifact_mutant)

        # A setUpClass skip marks its scope skipped instead of leaving
        # not_run gaps; dropping the class branch recreates the red job.
        class_skip_mutant = self.mutate_source(ROOT / "scripts/typed-python-suite.py",
            'elif qualified in skipped_classes:', 'elif False:')
        class_skip_body = ("import unittest\nclass Skipped(unittest.TestCase):\n"
                           " @classmethod\n def setUpClass(cls): raise unittest.SkipTest('x')\n"
                           " def test_a(self): pass\n"
                           "class Lively(unittest.TestCase):\n def test_b(self): pass\nunittest.main()\n")
        outcomes = {}
        for label, source in (("original", typed_source), ("mutant", class_skip_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                data, _run = self.python_suite_fragment(source, class_skip_body, Path(temporary))
                outcomes[label] = bool(data and data.get("complete"))
        self.record(results, "python-class-skip", outcomes["original"], outcomes["mutant"])

        # A setUpModule skip marks its module's selected tests
        # module-skipped; dropping the module branch leaves the run
        # incomplete.
        module_skip_mutant = self.mutate_source(ROOT / "scripts/typed-python-suite.py",
                                                "if module in skipped_modules:", "if False:")
        module_skip_body = ("import unittest\ndef setUpModule(): raise unittest.SkipTest('x')\n"
                            "class Probe(unittest.TestCase):\n def test_a(self): pass\nunittest.main()\n")
        outcomes = {}
        for label, source in (("original", typed_source), ("mutant", module_skip_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                data, _run = self.python_suite_fragment(source, module_skip_body, Path(temporary))
                outcomes[label] = bool(data and data.get("complete"))
        self.record(results, "python-module-skip", outcomes["original"], outcomes["mutant"])

        # Class-scope matching compares the qualified module.Class: a
        # helper-module skip must not mark a same-named __main__ class.
        # Comparing bare class names marks both and hides the not_run gap.
        qualified_mutant = self.mutate_source(ROOT / "scripts/typed-python-suite.py",
            'elif qualified in skipped_classes:',
            'elif qualified.rsplit(".", 1)[-1] in {name.rsplit(".", 1)[-1] for name in skipped_classes}:')
        helper_body = ("import unittest\nclass Broken(unittest.TestCase):\n"
                       " @classmethod\n def setUpClass(cls): raise unittest.SkipTest('x')\n"
                       " def test_h(self): pass\n")
        qualified_body = ("import unittest\nimport helper_mod\nclass Broken(unittest.TestCase):\n"
                          " @classmethod\n def setUpClass(cls): raise RuntimeError('x')\n"
                          " def test_a(self): pass\n"
                          "def load_tests(loader, tests, ignore):\n"
                          " suite = unittest.TestSuite()\n"
                          " suite.addTests(loader.loadTestsFromTestCase(helper_mod.Broken))\n"
                          " suite.addTests(loader.loadTestsFromTestCase(Broken))\n"
                          " return suite\nunittest.main()\n")
        outcomes = {}
        for label, source in (("original", typed_source), ("mutant", qualified_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "helper_mod.py").write_text(helper_body, encoding="utf-8")
                data, _run = self.python_suite_fragment(source, qualified_body, temp)
                outcomes[label] = bool(data) and data.get("complete") is False
        self.record(results, "python-class-qualified", outcomes["original"], outcomes["mutant"])

        # Scope marking must never swallow an error: a setUpClass error
        # stays not_run and incomplete, never scope-skipped.
        error_swallow_mutant = self.mutate_source(ROOT / "scripts/typed-python-suite.py",
                                                  'if state == "skipped":', 'if True:')
        error_body = ("import unittest\nclass Probe(unittest.TestCase):\n"
                      " @classmethod\n def setUpClass(cls): raise RuntimeError('x')\n"
                      " def test_a(self): pass\nunittest.main()\n")
        outcomes = {}
        for label, source in (("original", typed_source), ("mutant", error_swallow_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                data, _run = self.python_suite_fragment(source, error_body, Path(temporary))
                outcomes[label] = bool(data) and data.get("complete") is False
        self.record(results, "python-scope-error-not-swallowed", outcomes["original"], outcomes["mutant"])

        # Repeated declarations for one runner/results stream also
        # compare the dynamic require-file inventory, not only the four
        # inline selection categories.
        require_file_repeated_mutant = checker_source.replace(
            'for key in ("expected", "intermittent", "required", "nonqualifying", "require_file")):',
            'for key in ("expected", "intermittent", "required", "nonqualifying")):', 1)

        def require_file_declaration_refused(source):
            with tempfile.TemporaryDirectory() as temporary:
                checker = Path(temporary) / "check-known-failing.py"
                checker.write_text(source, encoding="utf-8")
                f = fixture(self)
                f.shell_cell(declarations=False)

                def invocation(option):
                    return (
                        "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
                        + option
                        + " --known-failing-results \"$out/kf.json\""
                        + " --known-failing-runner cell:scripts/ci/cells.sh"
                        + " --known-failing-host github\n"
                    )

                (f.root / ".github/workflows/main.yml").write_text(
                    "jobs:\n  test:\n    steps:\n      - run: |\n"
                    + invocation("--require-file /tmp/a.txt") + invocation("--require-file /tmp/b.txt"),
                    encoding="utf-8")
                run = subprocess.run([sys.executable, "-I", str(checker), "--root", str(f.root)],
                                     capture_output=True, text=True)
                return run.returncode != 0

        self.record(results, "workflow-repeated-require-file",
                    require_file_declaration_refused(checker_source),
                    require_file_declaration_refused(require_file_repeated_mutant))

        # A dynamic require-file inventory alone is a nonempty typed
        # selection; ignoring it recreates the false empty-selection
        # refusal for file-only checker invocations.
        require_file_empty_mutant = checker_source.replace('or invocation["require_file"]', 'or []', 1)
        outcomes = {}
        for label, source in (("original", checker_source), ("mutant", require_file_empty_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                checker = Path(temporary) / "check-known-failing.py"
                checker.write_text(source, encoding="utf-8")
                f = fixture(self)
                f.shell_cell(declarations=False)
                (f.root / ".github/workflows/main.yml").write_text(
                    "jobs:\n  test:\n    steps:\n      - run: |\n"
                    "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
                    "--require-file /tmp/dynamic-selection.txt"
                    " --known-failing-results \"$out/kf.json\""
                    " --known-failing-runner cell:scripts/ci/cells.sh"
                    " --known-failing-host github\n",
                    encoding="utf-8")
                run = subprocess.run([sys.executable, "-I", str(checker), "--root", str(f.root)],
                                     capture_output=True, text=True)
                outcomes[label] = run.returncode == 0
        self.record(results, "workflow-require-file-empty-selection", outcomes["original"], outcomes["mutant"])

        # Both workflow extensions are scanned: dropping .yaml blinds
        # the declaration scan to yaml workflows.
        yaml_body = ("jobs:\n  test:\n    steps:\n      - run: |\n"
                     "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
                     "--expected-failure yaml-cell"
                     " --known-failing-results \"$out/kf.json\""
                     " --known-failing-runner cell:scripts/ci/cells.sh"
                     " --known-failing-host github\n")
        yaml_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            'if path.suffix not in (".yml", ".yaml") or not path.is_file():',
            'if path.suffix != ".yml" or not path.is_file():')
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", yaml_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                (temp / ".github/workflows").mkdir(parents=True)
                (temp / ".github/workflows/main.yaml").write_text(yaml_body, encoding="utf-8")
                module = load_script(script, f"workflow_yaml_{label}")
                invocations, _problems = module.workflow_invocations(temp)
                outcomes[label] = len(invocations) == 1
        self.record(results, "workflow-yaml-glob", outcomes["original"], outcomes["mutant"])

        # Unknown workflow directory entries are refused, never skipped.
        unknown_entry_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            '            problems.append(f"{path}: unknown workflow directory entry: '
            'only .yml and .yaml files are workflows")\n            continue',
            "            continue")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", unknown_entry_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                (temp / ".github/workflows").mkdir(parents=True)
                (temp / ".github/workflows/main.yml").write_text("jobs: {}\n", encoding="utf-8")
                (temp / ".github/workflows/README.txt").write_text("notes\n", encoding="utf-8")
                module = load_script(script, f"workflow_unknown_{label}")
                _invocations, problems = module.workflow_invocations(temp)
                outcomes[label] = problems != []
        self.record(results, "workflow-unknown-entry", outcomes["original"], outcomes["mutant"])

        # Unreadable Rust sources refuse the privileged conversion
        # instead of silently shrinking the token set.
        privileged_text = (ROOT / "scripts/ci/privileged-lib-results.py").read_text(encoding="utf-8")
        rs_mutant = self.mutate_source(
            ROOT / "scripts/ci/privileged-lib-results.py",
            "            except (OSError, UnicodeDecodeError) as exc:\n"
            '                problems.append(f"cannot read Rust source {path.relative_to(ROOT).as_posix()}: {exc}")\n'
            "                continue",
            "            except (OSError, UnicodeDecodeError):\n"
            "                continue")
        outcomes = {}
        for label, source in (("original", privileged_text), ("mutant", rs_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                shutil.copy2(ROOT / "scripts/check-ignored-tests.py",
                             temp / "scripts/check-ignored-tests.py")
                (temp / "src").mkdir()
                (temp / "src/bad.rs").write_bytes(b"fn broken_\xff() {}\n")
                script = temp / "scripts/ci/privileged-lib-results.py"
                script.write_text(source, encoding="utf-8")
                module = load_script(script, f"privileged_rs_{label}")
                _index, problems = module.rust_token_index()
                outcomes[label] = problems != []
        self.record(results, "privileged-rs-unreadable", outcomes["original"], outcomes["mutant"])

        # An unwritable typed-results path fails the run with a named
        # label instead of a traceback.
        merge_text = (ROOT / "scripts/run-python-suites.py").read_text(encoding="utf-8")
        merge_write_mutant = self.mutate_source(
            ROOT / "scripts/run-python-suites.py",
            "    except OSError as exc:\n"
            '        print(f"run-python-suites: cannot write typed results {output}: {exc}", file=sys.stderr)\n'
            "        return None",
            "    except LookupError as exc:\n"
            '        print(f"run-python-suites: cannot write typed results {output}: {exc}", file=sys.stderr)\n'
            "        return None")
        outcomes = {}
        for label, source in (("original", merge_text), ("mutant", merge_write_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "run-python-suites.py"
                script.write_text(source, encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-known-failing.py", temp / "check-known-failing.py")
                blocked = temp / "out.json"
                blocked.mkdir()
                module = load_script(script, f"merge_write_{label}")
                try:
                    outcomes[label] = module.merge_typed_fragments([], blocked, "github") is None
                except OSError:
                    outcomes[label] = False
        self.record(results, "merge-output-write", outcomes["original"], outcomes["mutant"])

        # Every RUN entry is validated before any lookup: skipping one
        # clause lets a trailing malformed entry hide behind a match.
        clause_cases = (
            ("registry-entry-shape",
             "        if not isinstance(item, (list, tuple)) or len(item) != 2:\n            return None",
             "RUN = [('test_sample.py', []), 123]\n"),
            ("registry-entry-name",
             "        if not isinstance(entry, str) or not entry:\n            return None",
             "RUN = [('test_sample.py', []), ('', [])]\n"),
            ("registry-entry-args",
             "        if not isinstance(args, (list, tuple)):\n            return None",
             "RUN = [('test_sample.py', []), ('x.py', 5)]\n"),
            ("registry-entry-argtype",
             "        if not all(isinstance(arg, str) for arg in args):\n            return None",
             "RUN = [('test_sample.py', []), ('x.py', ['ok', 1])]\n"),
        )
        for mutant_name, old, body in clause_cases:
            clause_mutant = self.mutate_source(
                ROOT / "scripts/check-known-failing.py", old,
                old.replace("return None", "continue"))
            outcomes = {}
            for label, source in (("original", helper_source), ("mutant", clause_mutant)):
                with tempfile.TemporaryDirectory() as temporary:
                    temp = Path(temporary)
                    script = temp / "check-known-failing.py"
                    script.write_text(source, encoding="utf-8")
                    (temp / "scripts").mkdir()
                    (temp / "scripts/run-python-suites.py").write_text(body, encoding="utf-8")
                    module = load_script(script, f"checker_clause_{label}_{mutant_name}")
                    probe_row = {"path": "tests/python/test_sample.py",
                                 "runner": "python-suite", "invocation": []}
                    outcomes[label] = module.python_suite_registered(temp, probe_row) is False
            self.record(results, mutant_name, outcomes["original"], outcomes["mutant"])

        # A syntax-broken registry refuses registration instead of
        # raising: dropping the parse boundary reopens the traceback.
        parse_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    try:\n        tree = ast.parse(text)\n    except SyntaxError:\n        return None",
            "    try:\n        tree = ast.parse(text)\n    except LookupError:\n        return None")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", parse_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                (temp / "scripts").mkdir()
                (temp / "scripts/run-python-suites.py").write_text(
                    "RUN = " + "[" * 10000 + "]" * 10000 + "\n", encoding="utf-8")
                module = load_script(script, f"checker_parse_{label}")
                probe_row = {"path": "tests/python/test_sample.py",
                             "runner": "python-suite", "invocation": []}
                try:
                    outcomes[label] = module.python_suite_registered(temp, probe_row) is False
                except SyntaxError:
                    outcomes[label] = False
        self.record(results, "registry-parse-decode", outcomes["original"], outcomes["mutant"])

        # Absurdly nested JSON is an invalid document, never a crash.
        recursion_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    except (json.JSONDecodeError, DuplicateKeyError, ValueError, RecursionError) as exc:",
            "    except (json.JSONDecodeError, DuplicateKeyError, ValueError) as exc:")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", recursion_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                module = load_script(script, f"checker_recursion_{label}")
                try:
                    data, problems = module.strict_json(
                        "[" * 1000000 + "]" * 1000000, "deep")
                except RecursionError:
                    outcomes[label] = False
                else:
                    outcomes[label] = data is module.PARSE_FAILED and problems != []
        self.record(results, "strict-json-recursion", outcomes["original"], outcomes["mutant"])

        # Absurdly nested workflows are unparsable documents, never crashes.
        yaml_recursion_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "        except (OSError, UnicodeDecodeError, yaml.YAMLError, RecursionError) as exc:",
            "        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", yaml_recursion_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                (temp / ".github/workflows").mkdir(parents=True)
                deep = "".join("  " * i + "k%d:\n" % i for i in range(600))
                (temp / ".github/workflows/main.yml").write_text(
                    deep + "  " * 600 + "v\n", encoding="utf-8")
                module = load_script(script, f"workflow_recursion_{label}")
                try:
                    _invocations, problems = module.workflow_invocations(temp)
                except RecursionError:
                    outcomes[label] = False
                else:
                    outcomes[label] = problems != []
        self.record(results, "workflow-yaml-recursion", outcomes["original"], outcomes["mutant"])

        # An unlistable workflow directory is a typed problem, never
        # an escaped PermissionError.
        listing_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "    try:\n"
            "        entries = sorted(workflow_dir.iterdir())\n"
            "    except OSError as exc:\n"
            "        return [], [f\"{workflow_dir}: cannot list workflow directory: {exc}\"]",
            "    entries = sorted(workflow_dir.iterdir())")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", listing_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                (temp / ".github/workflows").mkdir(parents=True)
                (temp / ".github/workflows/main.yml").write_text("jobs: {}\n", encoding="utf-8")
                module = load_script(script, f"workflow_listing_{label}")
                real_scandir = os.scandir

                def guarded(path, *args, **kwargs):
                    if str(path).endswith(".github/workflows"):
                        raise PermissionError(13, "Permission denied", str(path))
                    return real_scandir(path, *args, **kwargs)

                with mock.patch("os.scandir", side_effect=guarded):
                    try:
                        _invocations, problems = module.workflow_invocations(temp)
                    except PermissionError:
                        outcomes[label] = False
                    else:
                        outcomes[label] = problems != []
        self.record(results, "workflow-dir-listing", outcomes["original"], outcomes["mutant"])

        # Malformed ignored-registry sites refuse the whole mapping
        # instead of being skipped into partial evidence.
        site_shape_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "        if not isinstance(site, dict) or not isinstance(site.get(\"file\"), str) or not isinstance(site.get(\"path\"), str):\n"
            "            return {}, [f\"{path}: ignored-test registry site {index} must have string file and path\"]",
            "        if not isinstance(site, dict) or not isinstance(site.get(\"file\"), str) or not isinstance(site.get(\"path\"), str):\n"
            "            continue")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", site_shape_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                registry = temp / "ignored-tests.json"
                registry.write_text(
                    '{"schema": "p11scope/ignored-tests/v1", "sites": ['
                    '{"file": "src/a.rs", "path": "X"}, {"file": 1, "path": "Y"}]}\n',
                    encoding="utf-8")
                module = load_script(script, f"ignored_shape_{label}")
                _files, problems = module.load_ignored_registry(registry)
                outcomes[label] = problems != []
        self.record(results, "ignored-site-shape", outcomes["original"], outcomes["mutant"])

        # Ambiguous ignored-registry paths refuse the whole mapping
        # instead of collapsing to one claimant.
        site_ambiguous_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "        if site[\"path\"] in files and files[site[\"path\"]] != site[\"file\"]:\n"
            "            return {}, [f\"{path}: ignored-test registry path {site['path']!r} is claimed by more than one file\"]",
            "        pass")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", site_ambiguous_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                registry = temp / "ignored-tests.json"
                registry.write_text(
                    '{"schema": "p11scope/ignored-tests/v1", "sites": ['
                    '{"file": "src/a.rs", "path": "X"}, '
                    '{"file": "src/b.rs", "path": "X"}]}\n',
                    encoding="utf-8")
                module = load_script(script, f"ignored_ambiguous_{label}")
                _files, problems = module.load_ignored_registry(registry)
                outcomes[label] = problems != []
        self.record(results, "ignored-site-ambiguous", outcomes["original"], outcomes["mutant"])

        # Rust scan problems refuse the privileged conversion instead
        # of being ignored into a shrunken token set.
        scan_propagate_mutant = self.mutate_source(
            ROOT / "scripts/ci/privileged-lib-results.py",
            "    index, index_problems = rust_token_index()\n"
            "    if index_problems:\n"
            "        print(f\"privileged-lib-results: {'; '.join(index_problems)}\", file=sys.stderr)\n"
            "        return 1",
            "    index, index_problems = rust_token_index()")
        outcomes = {}
        for label, source in (("original", privileged_source), ("mutant", scan_propagate_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                (temp / "scripts/ci").mkdir(parents=True)
                (temp / "tests").mkdir()
                (temp / "scripts/check-known-failing.py").write_text(
                    CHECKER.read_text(encoding="utf-8"), encoding="utf-8")
                shutil.copy2(ROOT / "scripts/check-ignored-tests.py",
                             temp / "scripts/check-ignored-tests.py")
                (temp / "tests/ignored-tests.json").write_text(
                    '{"schema": "p11scope/ignored-tests/v1", "sites": ['
                    '{"file": "src/a.rs", "path": "X"}]}\n', encoding="utf-8")
                (temp / "src").mkdir()
                (temp / "src/zzz_bad.rs").write_bytes(b"fn broken_\xff() {}\n")
                script = temp / "scripts/ci/privileged-lib-results.py"
                script.write_text(source, encoding="utf-8")
                selection = temp / "selection.txt"
                verdicts = temp / "verdicts.tsv"
                output = temp / "out.json"
                selection.write_text("X\n", encoding="utf-8")
                verdicts.write_text("X\tPASS\n", encoding="utf-8")
                run = subprocess.run([sys.executable, "-I", str(script), str(selection),
                                      str(verdicts), str(output), "github"],
                                     capture_output=True, text=True)
                outcomes[label] = run.returncode != 0
        self.record(results, "privileged-scan-propagate", outcomes["original"], outcomes["mutant"])

        # An unlistable suite directory is itself a typed scan
        # problem: dropping it reopens the empty-registry false green.
        suite_listing_mutant = self.mutate_source(
            ROOT / "scripts/run-python-suites.py",
            "    present, scan_problems = present_suites(root)\n"
            "    return scan_problems + registry_problems(",
            "    present, _scan_problems = present_suites(root)\n"
            "    return registry_problems(")
        scan_text = (ROOT / "scripts/run-python-suites.py").read_text(encoding="utf-8")
        outcomes = {}
        for label, source in (("original", scan_text), ("mutant", suite_listing_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "run-python-suites.py"
                script.write_text(source, encoding="utf-8")
                module = load_script(script, f"suite_listing_{label}")
                module.RUN = []
                module.DRIVEN = {}
                module.EXCLUDED = {}
                (temp / "tests/python").mkdir(parents=True)
                (temp / "tests/python/test_hidden.py").write_text("x = 1\n", encoding="utf-8")
                real_scandir = os.scandir

                def guarded(path, *args, **kwargs):
                    if str(path).rstrip("/").endswith("tests/python"):
                        raise PermissionError(13, "Permission denied", str(path).rstrip("/"))
                    return real_scandir(path, *args, **kwargs)

                with mock.patch("os.scandir", side_effect=guarded):
                    problems = module.check(temp)
                outcomes[label] = problems != []
        self.record(results, "suite-dir-listing", outcomes["original"], outcomes["mutant"])

        # Every gate entry point turns operational exceptions into
        # typed refusals: dropping one family reopens tracebacks.
        entry_tools = (
            ("checker", "scripts/check-known-failing.py"),
            ("runner", "scripts/run-python-suites.py"),
            ("wrapper", "scripts/typed-python-suite.py"),
            ("cell", "scripts/ci/check-cell-results.py"),
            ("privileged", "scripts/ci/privileged-lib-results.py"),
            ("inventory", "scripts/check-ignored-tests.py"),
        )
        for tool, relative in entry_tools:
            tool_source = (ROOT / relative).read_text(encoding="utf-8")
            guard_mutant = self.mutate_source(
                ROOT / relative,
                "    except (OSError, RecursionError, TypeError, ValueError, KeyError, UnicodeError) as exc:",
                "    except (OSError, RecursionError, TypeError, ValueError, UnicodeError) as exc:")
            outcomes = {}
            for label, source in (("original", tool_source), ("mutant", guard_mutant)):
                with tempfile.TemporaryDirectory() as temporary:
                    temp = Path(temporary)
                    script = temp / "tool.py"
                    script.write_text(source, encoding="utf-8")
                    module = load_script(script, f"entry_guard_{tool}_{label}")
                    with mock.patch.object(module, "main", side_effect=KeyError("boom")):
                        stream = io.StringIO()
                        with contextlib.redirect_stderr(stream):
                            try:
                                code = module.entry([])
                            except KeyError:
                                outcomes[label] = False
                            else:
                                outcomes[label] = code == 1
            self.record(results, f"entry-guard-{tool}", outcomes["original"], outcomes["mutant"])

        # The typed nesting depth is a refused policy, not an
        # accident: dropping it unbounds validation and comparison.
        depth_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "        if depth > MAX_TYPED_DEPTH:\n"
            "            problems.append(f\"{path} exceeds the maximum typed nesting depth of {MAX_TYPED_DEPTH}\")\n"
            "            continue",
            "        pass")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", depth_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                module = load_script(script, f"signature_depth_{label}")
                node = "A"
                for index in range(1000):
                    node = {"branch": "B", f"n{index}": node}
                problems = module.signature_problems(node)
                outcomes[label] = any("maximum typed nesting depth" in problem
                                      for problem in problems)
        self.record(results, "signature-depth-limit", outcomes["original"], outcomes["mutant"])

        equality_mutant = self.mutate_source(
            ROOT / "scripts/check-known-failing.py",
            "        if depth > MAX_TYPED_DEPTH:\n"
            "            return False",
            "        pass")
        outcomes = {}
        for label, source in (("original", helper_source), ("mutant", equality_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                temp = Path(temporary)
                script = temp / "check-known-failing.py"
                script.write_text(source, encoding="utf-8")
                module = load_script(script, f"equality_depth_{label}")
                node = "A"
                for index in range(500):
                    node = {"branch": "B", f"n{index}": node}
                outcomes[label] = module.json_exact_equal(node, node) is False
        self.record(results, "equality-depth-limit", outcomes["original"], outcomes["mutant"])

        total = 86
        self.assertEqual(results["failures"], [],
                         f"surviving producer mutants: {results['failures']}; killed {results['killed']}/{total}")
        print(f"known-failing producer mutation sweep: {results['killed']}/{total} killed")


class ShapeGuardMutationTests(unittest.TestCase):
    def test_shape_guards_own_their_typed_refusals(self):
        source = CHECKER.read_text(encoding="utf-8")
        good = [{"path": "tests/python/test_sample.py", "test": "Sample.test_x"}]
        cases = [
            ("selection-shape",
             "if not isinstance(raw_selection, list) or not raw_selection:",
             result_doc(good, selection={}), "selection must be a nonempty"),
            ("results-shape",
             "if not isinstance(raw_results, list):",
             {**result_doc(good), "results": {}}, "results must be a list"),
        ]
        for name, guard, doc, needle in cases:
            self.assertIn(guard, source, name)
            with tempfile.TemporaryDirectory() as temporary:
                mutant = Path(temporary) / "check-known-failing.py"
                mutant.write_text(source.replace(guard, "if False:", 1), encoding="utf-8")
                f = fixture(self)
                path = f.results_file(doc)
                reference = subprocess.run([sys.executable, "-I", str(CHECKER), "--root", str(f.root),
                                            "--results", str(path)], capture_output=True, text=True)
                mutated = subprocess.run([sys.executable, "-I", str(mutant), "--root", str(f.root),
                                          "--results", str(path)], capture_output=True, text=True)
                self.assertNotEqual(reference.returncode, 0, name)
                self.assertIn(needle, reference.stderr, name)
                self.assertNotIn("Traceback", reference.stderr, name)
                self.assertNotIn(needle, mutated.stderr, name)


#: Source mutations over scripts/check-known-failing.py. Each entry maps
#: a mutant name to an (old, new) source replacement; the sweep kills a
#: mutant when its malicious input flips the checker verdict. The row-
#: identity site table below references these names, and the closure
#: test fails when a referenced name is missing here.
CHECKER_MUTATIONS = {
    "complete-record": ('if data.get("complete") is not True:', 'if False:'),
    "complete-nonbool": ('if data.get("complete") is not True:', 'if False:'),
    "empty-selection": ('if not isinstance(raw_selection, list) or not raw_selection:', 'if not isinstance(raw_selection, list):'),
    "missing-result": ('if missing_results:\n        problems.append', 'if False:\n        problems.append'),
    "outside-selection": ('if missing_selection:\n        problems.append', 'if False:\n        problems.append'),
    "exact-types": ('if type(left) is not type(right):', 'if False:'),
    "stale-row": ('if result["state"] == "passed" and row["mode"] == "always":', 'if False:'),
    "unlisted-failure": ('if key in listed_keys or result["state"] == "passed" or result["state"] in NEUTRAL_STATES:', 'if True:'),
    "typed-string": ('return isinstance(value, str) and TYPED_STRING_RE.fullmatch(value) is not None', 'return isinstance(value, str)'),
    "required-provenance": ('if not isinstance(raw["reason"], str) or not raw["reason"].strip() or any(\n            ord(character) < 32 or ord(character) == 127 for character in raw["reason"]):', 'if False:'),
    "result-pass-null": ('if raw["signature"] is not None:', 'if False:'),
    "workflow-runner": ('if invocation["runner"] is None or not valid_runner(invocation["runner"]):', 'if False:'),
    "duplicate-result": ('            if key in results:\n                problems.append', '            if False:\n                problems.append'),
    "signature-branch-required": ('if isinstance(raw["signature"], dict) and "branch" not in raw["signature"]:', 'if False:'),
    "host-limited-refused": ("if limited and raw.get(\"runner\") != \"host-matrix\":\n            problems.append", "if False:\n            problems.append"),
    "release-needs-registry": ('if (root / "docs/releases/v0.7.2.md").is_file() and not registry_present:', 'if False:'),
    "cell-equality-runner": ('if isinstance(raw["runner"], str) and (raw["runner"].startswith("cell:") or raw["runner"] == "host-matrix") and raw["cell"] != raw["test"]:', 'if False:'),
    "cell-equality-signature": ('if isinstance(raw["signature"], dict) and "cell" in raw["signature"] and raw["signature"]["cell"] != raw["cell"]:', 'if False:'),
    "privileged-lib-refused": ('if raw["runner"] == "privileged-lib":', 'if False:'),
    "runner-vocabulary": ('if not valid_runner(raw["runner"]):', 'if False:'),
    "results-discovery-skip": ('discover_executables=args.results is None', 'discover_executables=True'),
    "generic-branch-refused": ('if isinstance(raw.get("signature"), dict) and type(raw["signature"].get("branch")) is str \\\n            and raw["signature"].get("branch") in GENERIC_SIGNATURE_BRANCHES:', 'if False:'),
    "target-release-expiry": ('if release_is_final(root, row["target"]):', 'if False:'),
    "draft-marker-recognized": ('return all(line.strip() != RELEASE_DRAFT_MARKER',
                                 'return any(line.strip() != RELEASE_DRAFT_MARKER'),
    "strict-registration-required": ('PYTHON_SUITE_RUNNERS = {"python-suite", "python-suite-strict-browser"}',
                                     'PYTHON_SUITE_RUNNERS = {"python-suite"}'),
    "suite-runner-github-judge": ('if raw.get("runner") in PYTHON_SUITE_RUNNERS and "github" not in raw["hosts"]:',
                                  'if False:'),
    "bogus-host-refused": ('if not isinstance(host, str) or host not in HOSTS:', 'if False:'),
    "cell-judge-runner": ('if invocation.get("runner") != row["runner"]:', 'if False:'),
    "unparsable-checker-mention": ('if ("check-cell-results.py" in executable_script\n                            or "run-cell-script.sh" in executable_script):', 'if False:'),
    "list-null-refused": ('data, problems = strict_json(text, str(path))\n    if data is PARSE_FAILED:\n        return [], problems',
                          'data, problems = strict_json(text, str(path))\n    if data is None:\n        return [], problems'),
    "registry-null-refused": ('data, problems = strict_json(section[start:end].strip(), "known-issue registry")\n    if data is PARSE_FAILED:',
                              'data, problems = strict_json(section[start:end].strip(), "known-issue registry")\n    if data is None:'),
    "ignored-null-refused": ('data, problems = strict_json(text, str(path))\n    if data is PARSE_FAILED:\n        return problems',
                             'data, problems = strict_json(text, str(path))\n    if data is None:\n        return problems'),
    "signature-branch-string": ('if isinstance(raw.get("signature"), dict) and "branch" in raw["signature"] \\\n            and type(raw["signature"].get("branch")) is not str:', 'if False:'),
    "host-matrix-pinned-cell": ('        if raw.get("test") not in HOST_MATRIX_CELLS:',
                                  '        if False:'),
    "host-matrix-pinned-driver": ('        elif raw.get("test") in HOST_MATRIX_CELLS and isinstance(raw.get("driver"), dict) \\\n                and raw["driver"].get("name") != HOST_MATRIX_CELLS[raw["test"]]:',
                                  '        elif False:'),
    "host-matrix-pinned-sha": ('        elif raw.get("test") in HOST_MATRIX_CELLS and isinstance(raw.get("driver"), dict) \\\n                and raw["driver"].get("name") == HOST_MATRIX_CELLS[raw["test"]] \\\n                and raw["driver"].get("sha256") != HOST_MATRIX_DRIVERS[HOST_MATRIX_CELLS[raw["test"]]]:',
                               '        elif False:'),
    "host-matrix-hosts-subset": ('        elif any(host not in HOST_MATRIX_HOSTS for host in hosts if isinstance(host, str)):',
                                 '        elif False:'),
    "host-matrix-unknown-last-green": ('    if raw.get("runner") == "host-matrix" and raw.get("last_green_sha") == "unknown":',
                                       '    if True:'),
    "identity-kind-host-requires-driver": ('identity = "driver" if host_matrix else "path"',
                                           'identity = "path"'),
    "identity-message-guards-triple": ('    unknown = sorted(keys - allowed)\n'
                                       '    if unknown:\n'
                                       '        problems.append(f"{label}: unknown fields: {\', \'.join(unknown)}")\n'
                                       '    if host_matrix:\n'
                                       '        if "path" in raw:\n'
                                       '            problems.append(f"{label}: host-matrix rows must not carry path: the driver is external")\n'
                                       '        problems.extend(driver_problems(raw["driver"], label))\n'
                                       '    else:\n'
                                       '        if "driver" in raw:\n'
                                       '            problems.append(f"{label}: only host-matrix rows may carry driver: repo rows are identified by path")',
                                       '    unknown = []\n'
                                       '    if unknown:\n'
                                       '        problems.append(f"{label}: unknown fields: {\', \'.join(unknown)}")\n'
                                       '    if host_matrix:\n'
                                       '        if False:\n'
                                       '            problems.append(f"{label}: host-matrix rows must not carry path: the driver is external")\n'
                                       '        problems.extend(driver_problems(raw["driver"], label))\n'
                                       '    else:\n'
                                       '        if False:\n'
                                       '            problems.append(f"{label}: only host-matrix rows may carry driver: repo rows are identified by path")'),
    "driver-structure-refused": ('if not isinstance(value, dict) or set(value) != {"name", "sha256"}:',
                                 'if False:'),
    "row-location-kind-switch": ('    if row.get("runner") == "host-matrix":\n'
                                 '        return (row.get("driver") or {}).get("name")',
                                 '    if False:\n'
                                 '        return (row.get("driver") or {}).get("name")'),
    "static-host-skip": ('        if row["runner"] == "host-matrix":\n'
                         '            # External driver identity, not a repo path: the pinned',
                         '        if False:\n'
                         '            # External driver identity, not a repo path: the pinned'),
    "ignored-probe-get-guard": ('        if any((row.get("path") or "").endswith(".rs") for row in rows):',
                                '        if any(row["path"].endswith(".rs") for row in rows):'),
    "ignored-wanted-get-guard": ('    wanted = {(row["path"], row["test"]) for row in rows\n'
                                 '              if (row.get("path") or "").endswith(".rs")}',
                                 '    wanted = {(row["path"], row["test"]) for row in rows\n'
                                 '              if row["path"].endswith(".rs")}'),
    "result-selection-kind-switch": ('        if host_matrix:\n'
                                     '            if not isinstance(raw, dict) or set(raw) != HOST_MATRIX_SELECTION_FIELDS:',
                                     '        if False:\n'
                                     '            if not isinstance(raw, dict) or set(raw) != HOST_MATRIX_SELECTION_FIELDS:'),
    "result-results-kind-switch": ('        if host_matrix:\n'
                                   '            if not isinstance(raw, dict) or set(raw) != HOST_MATRIX_RESULT_FIELDS:',
                                   '        if False:\n'
                                   '            if not isinstance(raw, dict) or set(raw) != HOST_MATRIX_RESULT_FIELDS:'),
    "result-wrong-sha-refused": ('        elif value.get("sha256") != HOST_MATRIX_DRIVERS[value["name"]]:',
                                 '        elif False:'),
    "result-identity-kind-switch": ('    if host_matrix:\n        driver = entry.get("driver")',
                                    '    if False:\n        driver = entry.get("driver")'),
}


CHECKER_GREEN_TO_RED = {
    "results-discovery-skip", "draft-marker-recognized",
    "identity-kind-host-requires-driver", "row-location-kind-switch",
    "static-host-skip", "ignored-probe-get-guard",
    "ignored-wanted-get-guard", "result-selection-kind-switch",
    "result-results-kind-switch", "result-identity-kind-switch",
}

#: Verdict-equivalent identity mutants: (old, new, catcher needle). Each
#: single message guard is redundant at the verdict level by design
#: (defense in depth): disabling it must leave the malicious input red,
#: refused by the named catching guard (or the typed-refusal gate for
#: the KeyError shape), never green and never a traceback. The triple
#: mutant above proves the host/repo message guards plus the
#: unknown-fields check are jointly load-bearing.
CHECKER_EQUIVALENT_MUTANTS = {
    "equiv-host-path-message": ('        if "path" in raw:\n            problems.append',
                                '        if False:\n            problems.append',
                                "unknown fields"),
    "equiv-repo-driver-message": ('        if "driver" in raw:\n            problems.append',
                                  '        if False:\n            problems.append',
                                  "unknown fields"),
    "equiv-unknown-fields": ('    unknown = sorted(keys - allowed)',
                              '    unknown = []',
                              "must not carry path"),
    "equiv-driver-name-format": ('    if not valid_relative_path(value["name"]):',
                                 '    if False:',
                                 "must name its pinned driver"),
    "equiv-driver-sha-format": ('    if not isinstance(value["sha256"], str) or not SHA256_RE.fullmatch(value["sha256"]):',
                                '    if False:',
                                "must match the pinned rehearsal bytes"),
    "equiv-result-unknown-driver": ('        if value["name"] not in HOST_MATRIX_DRIVERS:',
                                    '        if False:',
                                    "internal refusal"),
}


def mutant_pass_item(name="Sample.test_control"):
    return {"path": "tests/python/test_sample.py", "test": name,
            "state": "passed", "signature": None}


MUTANT_CELL2_DRIVER = {
    "name": "basic-matrix/cell2",
    "sha256": "abd3fb5238442ffbf52fb7354b51facc733c66ffa7dd3dec5230af90a7cde04c",
}
MUTANT_CELL2_SIGNATURE = {"cell": "cell2", "branch": "MISMATCH", "spy_total": 4}


def mutant_host_row(**changes):
    """A valid host-matrix ledger row for mutation cases (cell2)."""
    base = row(test="cell2", cell="cell2", runner="host-matrix",
               driver=dict(MUTANT_CELL2_DRIVER),
               signature=dict(MUTANT_CELL2_SIGNATURE),
               hosts=["fedora"], last_green_sha="unknown")
    del base["path"]
    base.update(changes)
    return base


def mutant_host_doc(driver=None, signature=None):
    """A host-matrix result document matching `mutant_host_row`."""
    return result_doc([{
        "driver": dict(driver or MUTANT_CELL2_DRIVER),
        "test": "cell2",
        "signature": dict(signature or MUTANT_CELL2_SIGNATURE),
    }], runner="host-matrix", host="fedora")


def checker_mutant_case(name, case):
    """Build input that violates exactly the invariant named by the mutant."""
    f = fixture(case)
    if name == "complete-record":
        doc = result_doc([mutant_pass_item()])
        doc["complete"] = False
        return f, doc
    if name == "complete-nonbool":
        doc = result_doc([mutant_pass_item()])
        doc["complete"] = 1
        return f, doc
    if name == "empty-selection":
        return f, result_doc([], selection=[])
    if name == "missing-result":
        doc = result_doc([mutant_pass_item()])
        doc["results"] = []
        return f, doc
    if name == "outside-selection":
        doc = result_doc([mutant_pass_item()])
        doc["results"].append({**mutant_pass_item("Other.test"), "invocation": []})
        return f, doc
    if name == "exact-types":
        f.registry()
        f.python_suite()
        f.rows([row(signature={"cell": "X", "branch": "B", "count": 1})])
        return f, result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x",
                            "signature": {"cell": "X", "branch": "B", "count": True}}])
    if name == "stale-row":
        f.registry()
        f.python_suite()
        f.rows([row()])
        return f, result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_x",
                            "state": "passed", "signature": None}])
    if name == "unlisted-failure":
        return f, result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_control"}])
    if name in ("typed-string", "required-provenance"):
        f.registry()
        f.python_suite()
        bad = row(signature={"cell": "X", "branch": "raw log prose"}) if name == "typed-string" else row()
        if name == "required-provenance":
            bad["reason"] = "bad\nlog text"
        f.rows([bad])
        return f, None
    if name == "signature-branch-required":
        f.registry()
        f.python_suite()
        generic = row(signature={"cell": "X", "oracle": "unittest"})
        f.rows([generic])
        return f, None
    if name == "result-pass-null":
        item = mutant_pass_item()
        item["signature"] = {"branch": "B"}
        return f, result_doc([item])
    if name == "workflow-runner":
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n"
            "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" --require x \\\n"
            "            --known-failing-results \"$out/kf.json\" \\\n"
            "            --known-failing-host github\n", encoding="utf-8")
        return f, None
    if name == "duplicate-result":
        doc = result_doc([mutant_pass_item()])
        doc["results"].append({**mutant_pass_item(), "invocation": []})
        return f, doc
    if name == "host-limited-refused":
        f.registry()
        f.python_suite()
        f.rows([row(hosts=["github", "fedora-sm1"])])
        return f, None
    if name == "release-needs-registry":
        f.release_doc()
        return f, None
    if name == "cell-equality-runner":
        f.registry()
        f.shell_cell()
        f.rows([row(path="scripts/ci/cells.sh", test="mt-exact",
                    runner="cell:scripts/ci/cells.sh")])
        return f, None
    if name == "cell-equality-signature":
        f.registry()
        f.python_suite()
        f.rows([row(signature={"cell": "OTHER", "branch": "B"})])
        return f, None
    if name == "privileged-lib-refused":
        f.registry()
        f.python_suite()
        (f.root / "scripts/run-privileged-lib-tests.sh").write_text(
            "EXPECTED_FAILURE_TESTS=(\n"
            "discovery::engine::tests::exit_loader_balanced_benign_transaction_needs_no_terminal_truncation\n"
            "inventory::privileged_tests::privileged_identity_kernel_sweep_cell_lp64\n"
            "inventory::privileged_tests::privileged_identity_kernel_multipass_reuse_lp64\n"
            "forced_cells::file_change::privileged_forced_file_change_keeps_the_program_named\n"
            ")\n"
            "KNOWN_FAILING_TYPED_TESTS=(\nSample.test_x\n)\n", encoding="utf-8")
        f.rows([row(runner="privileged-lib")])
        return f, None
    if name == "runner-vocabulary":
        f.registry()
        f.python_suite()
        f.rows([row(runner="bogus-runner")])
        return f, None
    if name == "results-discovery-skip":
        f.registry()
        f.python_suite()
        f.rows([row(test="Sample.test_missing")])
        return f, result_doc([{"path": "tests/python/test_sample.py", "test": "Sample.test_missing"}])
    if name == "generic-branch-refused":
        f.registry()
        f.python_suite()
        f.rows([row(signature={"branch": "failed", "exception": "AssertionError",
                                "oracle": "unittest"})])
        return f, None
    if name == "target-release-expiry":
        f.registry()
        f.python_suite()
        f.rows([row(target="0.7.3")])
        target_doc = f.root / "docs/releases/v0.7.3.md"
        target_doc.parent.mkdir(parents=True, exist_ok=True)
        target_doc.write_text("# p11scope v0.7.3\n", encoding="utf-8")
        return f, None
    if name == "strict-registration-required":
        f.registry()
        f.python_suite()
        other = f.root / "tests/python/test_other.py"
        other.write_text(
            "import unittest\n"
            "class Other(unittest.TestCase):\n"
            "    def test_y(self): pass\n"
            "if __name__ == '__main__': unittest.main()\n", encoding="utf-8")
        f.rows([row(runner="python-suite-strict-browser",
                    path="tests/python/test_other.py", test="Other.test_y")])
        return f, None
    if name == "suite-runner-github-judge":
        f.registry()
        f.python_suite()
        f.rows([row(runner="python-suite-strict-browser", hosts=["vng"])])
        return f, None
    if name == "draft-marker-recognized":
        f.registry()
        f.python_suite()
        f.rows([row(target="0.8.0")])
        target_doc = f.root / "docs/releases/v0.8.0.md"
        target_doc.parent.mkdir(parents=True, exist_ok=True)
        target_doc.write_text(
            "# p11scope v0.8.0 (draft notes)\n\nStatus: draft (not released)\n\n## [Unreleased]\n",
            encoding="utf-8")
        return f, None
    if name == "bogus-host-refused":
        f.registry()
        f.shell_cell(declarations=False)
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n"
            "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
            "--require mt-exact"
            " --known-failing-results \"$out/kf.json\""
            " --known-failing-runner cell:scripts/ci/cells.sh"
            " --known-failing-host bogus-host\n",
            encoding="utf-8")
        f.rows([row(path="scripts/ci/cells.sh", test="mt-exact", cell="mt-exact",
                    runner="cell:scripts/ci/cells.sh",
                    signature={"cell": "mt-exact", "branch": "B"})])
        return f, None
    if name == "cell-judge-runner":
        f.registry()
        f.shell_cell(declarations=False)
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n"
            "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl\" "
            "--require mt-exact"
            " --known-failing-results \"$out/kf.json\""
            " --known-failing-runner cell:scripts/ci/cells.sh"
            " --known-failing-host github\n",
            encoding="utf-8")
        other = f.root / "scripts/ci/other.sh"
        other.write_text(
            "#!/bin/sh\nif [ \"$1\" = --list-cells ]; then echo mt-exact; exit 0; fi\nexit 0\n",
            encoding="utf-8")
        other.chmod(0o755)
        f.rows([row(path="scripts/ci/other.sh", test="mt-exact", cell="mt-exact",
                    runner="cell:scripts/ci/other.sh",
                    signature={"cell": "mt-exact", "branch": "B"})])
        return f, None
    if name == "unparsable-checker-mention":
        (f.root / ".github/workflows/main.yml").write_text(
            "jobs:\n  test:\n    steps:\n      - run: |\n"
            "          python3 -I scripts/ci/check-cell-results.py \"$out/results.jsonl --require x\n",
            encoding="utf-8")
        return f, None
    if name == "list-null-refused":
        (f.root / "tests/known-failing.json").write_text("null\n", encoding="utf-8")
        return f, None
    if name == "registry-null-refused":
        (f.root / "docs/known-limitations.md").write_text(
            "# Known limitations\n\n## Known limitations in 0.7.2\n\n"
            "<!-- p11scope-known-issues-v1\nnull\n-->\n",
            encoding="utf-8")
        return f, None
    if name == "ignored-null-refused":
        (f.root / "tests/ignored-tests.json").write_text("null\n", encoding="utf-8")
        return f, None
    if name == "signature-branch-string":
        f.registry()
        f.python_suite()
        f.rows([row(signature={"cell": "X", "branch": []})])
        return f, None
    if name in ("host-matrix-pinned-cell", "host-matrix-pinned-driver",
                "host-matrix-pinned-sha", "host-matrix-hosts-subset"):
        f.registry()
        base = row(test="cell2",
                   cell="cell2", runner="host-matrix",
                   driver={"name": "basic-matrix/cell2",
                           "sha256": "abd3fb5238442ffbf52fb7354b51facc733c66ffa7dd3dec5230af90a7cde04c"},
                   signature={"cell": "cell2", "branch": "MISMATCH",
                              "spy_total": 4},
                   hosts=["fedora"], last_green_sha="unknown")
        del base["path"]
        if name == "host-matrix-pinned-cell":
            base["test"] = base["cell"] = "cell2-TYPO"
            base["signature"] = {"cell": "cell2-TYPO",
                                 "branch": "MISMATCH"}
        elif name == "host-matrix-pinned-driver":
            base["driver"] = {
                "name": "basic-matrix/cell1",
                "sha256": "611a01b703b5e7a35d474d08b611f22f45756983dcc50b618cfc2f238954539c"}
        elif name == "host-matrix-pinned-sha":
            base["driver"]["sha256"] = \
                "611a01b703b5e7a35d474d08b611f22f45756983dcc50b618cfc2f238954539c"
        elif name == "host-matrix-hosts-subset":
            base["hosts"] = ["github"]
        f.rows([base])
        return f, None
    if name == "host-matrix-unknown-last-green":
        f.registry()
        f.python_suite()
        f.rows([row(last_green_sha="bogus")])
        return f, None
    if name in ("identity-kind-host-requires-driver", "static-host-skip",
                "ignored-wanted-get-guard"):
        f.registry()
        f.rows([mutant_host_row()])
        return f, None
    if name == "ignored-probe-get-guard":
        f.registry()
        f.rows([mutant_host_row()])
        (f.root / "tests/ignored-tests.json").unlink()
        return f, None
    if name == "identity-message-guards-triple":
        f.registry()
        f.python_suite()
        host_bad = mutant_host_row(path="docs/qualification/release-matrix.md")
        repo_bad = row(driver=dict(MUTANT_CELL2_DRIVER))
        f.rows([host_bad, repo_bad])
        return f, None
    if name == "driver-structure-refused":
        f.registry()
        driver = dict(MUTANT_CELL2_DRIVER)
        driver["extra"] = 1
        f.rows([mutant_host_row(driver=driver)])
        return f, None
    if name in ("row-location-kind-switch", "result-selection-kind-switch",
                "result-results-kind-switch", "result-identity-kind-switch"):
        f.registry()
        f.rows([mutant_host_row()])
        return f, mutant_host_doc()
    if name == "result-wrong-sha-refused":
        f.registry()
        f.rows([mutant_host_row()])
        driver = dict(MUTANT_CELL2_DRIVER)
        driver["sha256"] = "0" * 64
        return f, mutant_host_doc(driver=driver)
    if name in ("equiv-host-path-message", "equiv-unknown-fields"):
        f.registry()
        f.rows([mutant_host_row(path="docs/qualification/release-matrix.md")])
        return f, None
    if name == "equiv-repo-driver-message":
        f.registry()
        f.python_suite()
        f.rows([row(driver=dict(MUTANT_CELL2_DRIVER))])
        return f, None
    if name == "equiv-driver-name-format":
        f.registry()
        driver = dict(MUTANT_CELL2_DRIVER)
        driver["name"] = "../evil"
        f.rows([mutant_host_row(driver=driver)])
        return f, None
    if name == "equiv-driver-sha-format":
        f.registry()
        driver = dict(MUTANT_CELL2_DRIVER)
        driver["sha256"] = "not-a-digest"
        f.rows([mutant_host_row(driver=driver)])
        return f, None
    if name == "equiv-result-unknown-driver":
        f.registry()
        f.rows([mutant_host_row()])
        driver = dict(MUTANT_CELL2_DRIVER)
        driver["name"] = "basic-matrix/cell9"
        return f, mutant_host_doc(driver=driver)
    raise AssertionError(name)


class ResultIdentityHelperTests(unittest.TestCase):
    def test_result_identity_rejects_mixed_and_missing_identity(self):
        driver = {"name": "basic-matrix/cell2", "sha256": "s" * 64}
        with self.assertRaises(AssertionError):
            result_identity({"path": "x", "driver": driver})
        with self.assertRaises(AssertionError):
            result_identity({"test": "y"})
        self.assertEqual(result_identity({"driver": driver}), {"driver": driver})
        self.assertEqual(result_identity({"path": "x"}), {"path": "x"})


class CellEmitterGateTests(unittest.TestCase):
    def test_cell_emitter_refuses_host_matrix_runner(self):
        module = load_script(ROOT / "scripts/ci/check-cell-results.py",
                             "check_cell_results_identity_gate")
        with tempfile.TemporaryDirectory() as temporary:
            refusal = module.emit_known_failing_results(
                [], Path(temporary) / "out.json",
                "host-matrix", "github", ["cell2"])
        self.assertEqual(refusal,
                         "known-failing runner for cell results must be cell:<script>")


#: Every tracked file that names tests/known-failing.json, with the site
#: ids that classify its use. The closure test re-derives this set with
#: a repo grep and fails on any drift: a new reader must be tabled with
#: its guard and killing test before it can land.
LEDGER_READER_FILES = {
    "docs/testing/known-failing.md": ("doc-contract",),
    "scripts/check-known-failing.py": ("ck-identity", "ck-host-path",
                                       "ck-unknown-fields", "ck-repo-driver",
                                       "ck-driver-structure", "ck-driver-name",
                                       "ck-driver-sha", "ck-pinned-cell",
                                       "ck-pinned-driver", "ck-pinned-sha",
                                       "ck-row-location", "ck-static-skip",
                                       "ck-ignored-probe", "ck-ignored-wanted",
                                       "ck-result-selection", "ck-result-results",
                                       "ck-result-unknown-driver",
                                       "ck-result-wrong-sha",
                                       "ck-result-identity-key",
                                       "ck-downstream-path-readers",
                                       "ck-key-algebra"),
    "scripts/run-privileged-lib-tests.sh": ("run-privileged",),
    "tests/prearm_witness_cli/part_001.rs": ("witness-predicate-row",),
    "tests/python/test_browser_cells.py": ("browser-signature",),
    "tests/python/test_cell_results.py": ("cell-witness-row",),
    "tests/python/test_known_failing.py": ("kf-result-identity", "kf-hygiene",
                                           "kf-live-driver-assertions",
                                           "kf-live-browser-row"),
    "tests/python/test_privileged_tests_workflow.py": ("mirror-kind-host",
                                                       "mirror-kind-repo",
                                                       "mirror-runner-switch",
                                                       "mirror-staging",
                                                       "mirror-path-filter"),
    "tests/python/test_typed_filing_e2e.py": ("typed-filing-results-path",),
}

#: Row-identity consumer sites: every code point that branches on the
#: path/driver identity kind (or deliberately does not). Kinds:
#: kind-switch (must fail closed; killed by a verdict-flip mutant),
#: message-guard (defense-in-depth message; verdict-equivalent by a
#: named catcher), producer-guard/test-switch (non-checker gates with
#: unit killing tests), consumer/assertion (identity-aware but
#: branchless), agnostic/scaffolding/delegation/doc (no identity
#: branch; the reason says why none is needed). The closure test pins
#: each guard string, each referenced mutant name and each killing
#: test, and the reverse check fails when an identity mutant has no
#: site. Workflows name no ledger file (pinned by the repo grep).
ROW_IDENTITY_SITES = (
    {"id": "ck-identity", "file": "scripts/check-known-failing.py",
     "symbol": "validate_row", "kind": "kind-switch",
     "guard": 'identity = "driver" if host_matrix else "path"',
     "reason": "host-matrix rows require driver, repo rows require path",
     "mutants": ("identity-kind-host-requires-driver",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_missing_driver_is_refused",)},
    {"id": "ck-host-path", "file": "scripts/check-known-failing.py",
     "symbol": "validate_row", "kind": "message-guard",
     "guard": "host-matrix rows must not carry path",
     "reason": "verdict level is the unknown-fields check (see triple mutant)",
     "mutants": ("equiv-host-path-message", "identity-message-guards-triple"),
     "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_path_is_refused",)},
    {"id": "ck-unknown-fields", "file": "scripts/check-known-failing.py",
     "symbol": "validate_row", "kind": "kind-switch",
     "guard": "unknown = sorted(keys - allowed)",
     "reason": "any second identity key is refused at the verdict level",
     "mutants": ("equiv-unknown-fields", "identity-message-guards-triple"),
     "mirror_mutants": (),
     "tests": ("MutationSweepTests.test_source_mutation_sweep",)},
    {"id": "ck-repo-driver", "file": "scripts/check-known-failing.py",
     "symbol": "validate_row", "kind": "message-guard",
     "guard": "only host-matrix rows may carry driver",
     "reason": "verdict level is the unknown-fields check (see triple mutant)",
     "mutants": ("equiv-repo-driver-message", "identity-message-guards-triple"),
     "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_repo_row_driver_is_refused",)},
    {"id": "ck-driver-structure", "file": "scripts/check-known-failing.py",
     "symbol": "driver_problems", "kind": "kind-switch",
     "guard": "driver must be an object with exactly name and sha256",
     "reason": "a driver value is exactly {name, sha256}",
     "mutants": ("driver-structure-refused",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_malformed_driver_is_refused",)},
    {"id": "ck-driver-name", "file": "scripts/check-known-failing.py",
     "symbol": "driver_problems", "kind": "message-guard",
     "guard": "driver name must be a clean external driver name",
     "reason": "verdict level is the pinned-driver check: only clean pinned names pass it",
     "mutants": ("equiv-driver-name-format",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_bad_driver_name_is_refused",)},
    {"id": "ck-driver-sha", "file": "scripts/check-known-failing.py",
     "symbol": "driver_problems", "kind": "message-guard",
     "guard": "driver sha256 must be a 64-hex digest",
     "reason": "verdict level is the pinned-sha check: only a pinned 64-hex digest passes it",
     "mutants": ("equiv-driver-sha-format",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_nonhex_driver_sha_is_refused",)},
    {"id": "ck-pinned-cell", "file": "scripts/check-known-failing.py",
     "symbol": "validate_row", "kind": "kind-switch",
     "guard": "host-matrix cell id is not in the pinned rehearsal cell list",
     "reason": "cells are pinned to the rehearsal list",
     "mutants": ("host-matrix-pinned-cell",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_typo_cell_is_refused",)},
    {"id": "ck-pinned-driver", "file": "scripts/check-known-failing.py",
     "symbol": "validate_row", "kind": "kind-switch",
     "guard": "host-matrix row driver must name its pinned driver",
     "reason": "the driver name is pinned per cell",
     "mutants": ("host-matrix-pinned-driver",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_wrong_driver_is_refused",)},
    {"id": "ck-pinned-sha", "file": "scripts/check-known-failing.py",
     "symbol": "validate_row", "kind": "kind-switch",
     "guard": "host-matrix row driver sha256 must match the pinned rehearsal bytes",
     "reason": "the driver digest is pinned to the rehearsed bytes",
     "mutants": ("host-matrix-pinned-sha",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_wrong_sha_is_refused",)},
    {"id": "ck-row-location", "file": "scripts/check-known-failing.py",
     "symbol": "row_location", "kind": "kind-switch",
     "guard": 'return (row.get("driver") or {}).get("name")',
     "reason": "match identity is the driver name for host-matrix rows, else the path",
     "mutants": ("row-location-kind-switch",), "mirror_mutants": (),
     "tests": ("ProductionHostMatrixLedgerTests.test_matching_host_matrix_failures_are_covered",)},
    {"id": "ck-static-skip", "file": "scripts/check-known-failing.py",
     "symbol": "validate_static", "kind": "kind-switch",
     "guard": "# External driver identity, not a repo path: the pinned",
     "reason": "host-matrix rows skip every repo-path probe below the skip",
     "mutants": ("static-host-skip",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_row_with_fedora_passes",)},
    {"id": "ck-ignored-probe", "file": "scripts/check-known-failing.py",
     "symbol": "validate_ignored_known_failing", "kind": "kind-switch",
     "guard": 'if any((row.get("path") or "").endswith(".rs") for row in rows):',
     "reason": ".get keeps pathless rows out of the missing-registry probe",
     "mutants": ("ignored-probe-get-guard",), "mirror_mutants": (),
     "tests": ("MutationSweepTests.test_source_mutation_sweep",)},
    {"id": "ck-ignored-wanted", "file": "scripts/check-known-failing.py",
     "symbol": "validate_ignored_known_failing", "kind": "kind-switch",
     "guard": 'if (row.get("path") or "").endswith(".rs")}',
     "reason": ".get keeps pathless rows out of the wanted Rust set",
     "mutants": ("ignored-wanted-get-guard",), "mirror_mutants": (),
     "tests": ("MutationSweepTests.test_source_mutation_sweep",)},
    {"id": "ck-result-selection", "file": "scripts/check-known-failing.py",
     "symbol": "validate_result_document", "kind": "kind-switch",
     "guard": "set(raw) != HOST_MATRIX_SELECTION_FIELDS",
     "reason": "host-matrix selection entries carry driver/test/invocation",
     "mutants": ("result-selection-kind-switch",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_results_judgment_matches_signature",
               "StaticValidationTests.test_host_matrix_results_path_entries_are_refused",)},
    {"id": "ck-result-results", "file": "scripts/check-known-failing.py",
     "symbol": "validate_result_document", "kind": "kind-switch",
     "guard": "set(raw) != HOST_MATRIX_RESULT_FIELDS",
     "reason": "host-matrix result entries carry driver/test/invocation/state/signature",
     "mutants": ("result-results-kind-switch",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_results_judgment_matches_signature",)},
    {"id": "ck-result-unknown-driver", "file": "scripts/check-known-failing.py",
     "symbol": "result_driver_problems", "kind": "message-guard",
     "guard": "unknown host-matrix driver",
     "reason": "verdict level is the typed-refusal gate: the pin lookup KeyErrors first",
     "mutants": ("equiv-result-unknown-driver",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_results_unknown_driver_is_refused",)},
    {"id": "ck-result-wrong-sha", "file": "scripts/check-known-failing.py",
     "symbol": "result_driver_problems", "kind": "kind-switch",
     "guard": 'elif value.get("sha256") != HOST_MATRIX_DRIVERS[value["name"]]:',
     "reason": "result digests are pinned exactly like row digests",
     "mutants": ("result-wrong-sha-refused",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_results_wrong_sha_is_refused",)},
    {"id": "ck-result-identity-key", "file": "scripts/check-known-failing.py",
     "symbol": "result_identity_key", "kind": "kind-switch",
     "guard": 'driver = entry.get("driver")',
     "reason": "host-matrix entries key on the driver name, else on the path",
     "mutants": ("result-identity-kind-switch",), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_results_judgment_matches_signature",)},
    {"id": "ck-downstream-path-readers", "file": "scripts/check-known-failing.py",
     "symbol": "test_exists/python_suite_registered/candidate", "kind": "agnostic",
     "guard": 'candidate = root / row["path"]',
     "reason": "repo-only: host-matrix rows never reach these readers (ck-static-skip); "
               "a row that did would KeyError into the typed-refusal gate",
     "mutants": (), "mirror_mutants": (),
     "tests": ("StaticValidationTests.test_host_matrix_row_with_fedora_passes",)},
    {"id": "ck-key-algebra", "file": "scripts/check-known-failing.py",
     "symbol": "evaluate_results/row_key/host_applies", "kind": "agnostic",
     "guard": "listed_keys = {row_key(row) for row in applicable}",
     "reason": "operates on abstract match keys and test ids; no path/driver branch, "
               "so identity changes cannot alter its verdicts",
     "mutants": (), "mirror_mutants": (),
     "tests": ("ProductionHostMatrixLedgerTests.test_matching_host_matrix_failures_are_covered",)},
    {"id": "mirror-kind-host", "file": "tests/python/test_privileged_tests_workflow.py",
     "symbol": "ledger_row_kind", "kind": "kind-switch",
     "guard": "mirror refuses malformed host-matrix row",
     "reason": "a host-matrix row with a path (or without a driver) refuses, never skips",
     "mutants": (), "mirror_mutants": ("host-guard-off",),
     "tests": ("LedgerRowKindTests.test_host_matrix_row_with_path_is_refused",
               "LedgerRowKindTests.test_host_matrix_row_without_driver_is_refused",
               "LedgerRowKindTests.test_kind_switch_mutation_sweep")},
    {"id": "mirror-kind-repo", "file": "tests/python/test_privileged_tests_workflow.py",
     "symbol": "ledger_row_kind", "kind": "kind-switch",
     "guard": "mirror refuses row with unknown identity kind",
     "reason": "a repo row with both or neither identity refuses, never skips",
     "mutants": (), "mirror_mutants": ("repo-guard-off",),
     "tests": ("LedgerRowKindTests.test_repo_row_with_both_identities_is_refused",
               "LedgerRowKindTests.test_repo_row_with_neither_identity_is_refused",
               "LedgerRowKindTests.test_kind_switch_mutation_sweep")},
    {"id": "mirror-runner-switch", "file": "tests/python/test_privileged_tests_workflow.py",
     "symbol": "ledger_row_kind", "kind": "kind-switch",
     "guard": 'if row.get("runner") == "host-matrix":',
     "reason": "the runner selects the identity arm; labels select staging",
     "mutants": (),
     "mirror_mutants": ("runner-switch-false", "runner-switch-true",
                        "external-label", "repo-label"),
     "tests": ("LedgerRowKindTests.test_valid_external_row_is_external",
               "LedgerRowKindTests.test_valid_repo_row_is_repo",
               "LedgerRowKindTests.test_kind_switch_mutation_sweep")},
    {"id": "mirror-staging", "file": "tests/python/test_privileged_tests_workflow.py",
     "symbol": "privileged_runner_mirror", "kind": "consumer",
     "guard": 'if ledger_row_kind(row) == "external":',
     "reason": "consumes the kind switch: external rows stage nothing; a staging "
               "mutant KeyErrors on row[path] across the six live external rows, "
               "so every boundary test kills it (report control run)",
     "mutants": (), "mirror_mutants": (),
     "tests": ("PrivilegedLibTypedRunnerBoundaryTests.test_mirror_refuses_rows_with_unknown_identity_kind",)},
    {"id": "mirror-path-filter", "file": "tests/python/test_privileged_tests_workflow.py",
     "symbol": "test_pipeline_refuses_a_missing_row_target_path", "kind": "consumer",
     "guard": 'if "path" in row',
     "reason": "external rows never reach row[path]; a filter mutant KeyErrors on "
               "the live external rows, so the twin kills it",
     "mutants": (), "mirror_mutants": (),
     "tests": ("PrivilegedLibTypedRunnerBoundaryTests.test_pipeline_refuses_a_missing_row_target_path",)},
    {"id": "browser-signature", "file": "tests/python/test_browser_cells.py",
     "symbol": "_ledger_row_signature", "kind": "agnostic",
     "guard": 'matches = [row["signature"] for row in ledger["rows"]',
     "reason": "matches on the test id and returns the signature; never reads "
               "path or driver, so identity changes cannot alter its result",
     "mutants": (), "mirror_mutants": (),
     "tests": ("BrowserCells.test_ff_nomod_learned_first_use_raises_ledger_signature",
               "BrowserCells.test_ff_nomod_mid_flight_skip_raises_ledger_signature",
               "BrowserCells.test_ff_nomod_both_known_skips_raise_ledger_signature")},
    {"id": "kf-result-identity", "file": "tests/python/test_known_failing.py",
     "symbol": "result_identity", "kind": "scaffolding",
     "guard": "if has_driver == has_path:",
     "reason": "test-only result builder; a mixed or missing identity raises "
               "instead of emitting an untyped entry",
     "mutants": (), "mirror_mutants": (),
     "tests": ("ResultIdentityHelperTests.test_result_identity_rejects_mixed_and_missing_identity",)},
    {"id": "kf-hygiene", "file": "tests/python/test_known_failing.py",
     "symbol": "check_ledger_row_identity", "kind": "test-switch",
     "guard": 'if row.get("runner") == "host-matrix":',
     "reason": "contract-test kind switch over the live ledger; unit-killed, "
               "no product mutant applies",
     "mutants": (), "mirror_mutants": (),
     "tests": ("LiveLedgerHygieneTests.test_row_identity_helper_refuses_malformed_shapes",
               "LiveLedgerHygieneTests.test_no_row_references_a_path_outside_the_repo")},
    {"id": "kf-live-driver-assertions", "file": "tests/python/test_known_failing.py",
     "symbol": "ProductionHostMatrixLedgerTests", "kind": "assertion",
     "guard": 'self.assertEqual(row["driver"],',
     "reason": "pins the live driver identities against the rehearsal fixture; "
               "a drifted digest fails the assertion",
     "mutants": (), "mirror_mutants": (),
     "tests": ("ProductionHostMatrixLedgerTests.test_oracle_field_mutations_kill_per_site",
               "ProductionHostMatrixLedgerTests.test_fixture_drivers_pin_names_shas_and_cells")},
    {"id": "kf-live-browser-row", "file": "tests/python/test_known_failing.py",
     "symbol": "ProductionBrowserLedgerTests.production_rows", "kind": "assertion",
     "guard": 'self.assertEqual(row["path"], "tests/python/test_browser_cells.py")',
     "reason": "pins the one live repo row to its suite path; a re-identified "
               "row fails the assertion",
     "mutants": (), "mirror_mutants": (),
     "tests": ("ProductionBrowserLedgerTests.test_matching_browser_failure_is_covered",)},
    {"id": "cell-witness-row", "file": "tests/python/test_cell_results.py",
     "symbol": "WitnessKnownFailingTests.ki46_signature", "kind": "assertion",
     "guard": 'if record["test"] == cls.WITNESS_CELL:',
     "reason": "pins the witness end-to-end tests to the committed KI-46 row "
               "signature; a re-identified row fails the lookup",
     "mutants": (), "mirror_mutants": (),
     "tests": ("WitnessKnownFailingTests.test_exact_shape_is_known_failing",)},
    {"id": "witness-predicate-row", "file": "tests/prearm_witness_cli/part_001.rs",
     "symbol": "committed_ki46_signature", "kind": "assertion",
     "guard": '.expect("KI-46 row")',
     "reason": "pins the predicate unit test to the committed KI-46 row "
               "signature; a re-identified row fails the lookup",
     "mutants": (), "mirror_mutants": (),
     "tests": ("ki46_exact_shape_reports_the_committed_signature",)},
    {"id": "run-privileged", "file": "scripts/run-privileged-lib-tests.sh",
     "symbol": "typed judgment invocation", "kind": "delegation",
     "guard": 'python3 -I "$REPO_ROOT/scripts/check-known-failing.py" --results',
     "reason": "the ledger mention is comment-only; judgment runs in the "
               "checker subprocess, which owns every identity guard",
     "mutants": (), "mirror_mutants": (),
     "tests": ("PrivilegedLibTypedRunnerBoundaryTests.test_pipeline_refuses_a_missing_row_target_path",)},
    {"id": "cell-emitter", "file": "scripts/ci/check-cell-results.py",
     "symbol": "emit_known_failing_results", "kind": "producer-guard",
     "guard": "known-failing runner for cell results must be cell:<script>",
     "reason": "the path-only result emitter refuses non-cell runners, so it "
               "can never produce a host-matrix identity",
     "mutants": (), "mirror_mutants": (),
     "tests": ("CellEmitterGateTests.test_cell_emitter_refuses_host_matrix_runner",)},
    {"id": "workflows", "file": ".github/workflows", "symbol": "(no direct reads)",
     "kind": "delegation",
     "guard": "known-failing.json", "absent": True,
     "reason": "no workflow reads the ledger file (pinned by the repo grep); "
               "workflows consume it through the checker subprocess",
     "mutants": (), "mirror_mutants": (),
     "tests": ("StaticWiringTests.test_scripts_job_runs_static_checker_before_suites",)},
    {"id": "doc-contract", "file": "docs/testing/known-failing.md",
     "symbol": "(prose contract)", "kind": "doc",
     "guard": "never both, never neither",
     "reason": "normative prose; enforced by the ck-* checker sites, not executable",
     "mutants": (), "mirror_mutants": (),
     "tests": ()},
    {"id": "typed-filing-results-path", "file": "tests/python/test_typed_filing_e2e.py",
     "symbol": "TypedFilingRunBindingTests.check", "kind": "agnostic",
     "guard": '"--known-failing-results", str(tmp / "known-failing.json")',
     "reason": "temp output path for the checker's typed results in a scratch "
               "dir; never reads the repo ledger or branches on row identity, "
               "so identity changes cannot alter its verdicts",
     "mutants": (), "mirror_mutants": (),
     "tests": ("TypedFilingRunBindingTests.test_green_typed_filing_passes_the_checker",)},
)

#: Mutant-name prefixes in the row-identity class. The reverse check
#: fails when a class mutant has no site; host-scope mutants
#: (hosts-subset, unknown-last-green) and null-admission mutants
#: (result-pass-null, ignored-null-refused) are outside the identity
#: class even though their names share a stem.
IDENTITY_MUTANT_PREFIXES = ("identity-", "driver-", "row-location-",
                             "static-host-", "ignored-probe-",
                             "ignored-wanted-", "result-selection-",
                             "result-results-", "result-wrong-",
                             "result-identity-", "equiv-",
                             "host-matrix-pinned-")


class RowIdentityConsumerClosureTests(unittest.TestCase):
    def test_ledger_reader_inventory_matches_repo_grep(self):
        found = subprocess.run(
            ["git", "-C", str(ROOT), "grep", "-l", "-F", "-e",
             "known-failing.json", "--", "."],
            capture_output=True, text=True)
        self.assertIn(found.returncode, (0, 1),
                      f"repo grep failed: {found.stderr}")
        actual = {line for line in found.stdout.splitlines() if line}
        self.assertEqual(actual, set(LEDGER_READER_FILES),
                         "ledger reader inventory drifted: table a new reader "
                         "with its guard and killing test, or remove the read")
        self.assertFalse(any(path.startswith(".github/") for path in actual),
                         "workflows must consume the ledger through the checker")

    def test_site_table_is_well_formed(self):
        ids = [site["id"] for site in ROW_IDENTITY_SITES]
        self.assertEqual(len(ids), len(set(ids)), "duplicate site ids")
        tabled = {site for sites in LEDGER_READER_FILES.values() for site in sites}
        self.assertEqual(tabled - set(ids), set(),
                         "reader inventory names unknown site ids")
        self.assertEqual(set(ids) - tabled,
                         {"cell-emitter", "workflows"},
                         "every non-reader site needs an explicit reason to stay out of the grep table")
        for site in ROW_IDENTITY_SITES:
            with self.subTest(site["id"]):
                for key in ("id", "file", "symbol", "kind", "guard", "reason",
                            "mutants", "mirror_mutants", "tests"):
                    self.assertIn(key, site)
                if site["kind"] in ("kind-switch", "message-guard"):
                    self.assertTrue(site["mutants"] or site["mirror_mutants"],
                                    "a closing guard needs a mutant")
                elif site["kind"] != "doc":
                    self.assertTrue(site["tests"], "a non-doc site needs a killing test")

    def test_site_guards_exist(self):
        for site in ROW_IDENTITY_SITES:
            with self.subTest(site["id"]):
                if site["file"] == ".github/workflows":
                    found = subprocess.run(
                        ["git", "-C", str(ROOT), "grep", "-l", "-F", "-e",
                         site["guard"], "--", ".github"],
                        capture_output=True, text=True)
                    self.assertIn(found.returncode, (0, 1), found.stderr)
                    self.assertEqual(found.stdout.strip(), "",
                                     "workflows must not read the ledger file")
                    continue
                text = (ROOT / site["file"]).read_text(encoding="utf-8")
                self.assertIn(site["guard"], text,
                              f"guard moved or vanished in {site['file']}")

    def test_site_mutants_are_defined(self):
        checker_names = set(CHECKER_MUTATIONS) | set(CHECKER_EQUIVALENT_MUTANTS)
        workflow = load_script(ROOT / "tests/python/test_privileged_tests_workflow.py",
                               "kf_closure_workflow_mirror")
        mirror_names = set(workflow.MIRROR_KIND_MUTATIONS)
        for site in ROW_IDENTITY_SITES:
            with self.subTest(site["id"]):
                for name in site["mutants"]:
                    self.assertIn(name, checker_names, "undefined checker mutant")
                for name in site["mirror_mutants"]:
                    self.assertIn(name, mirror_names, "undefined mirror mutant")
        referenced = {name for site in ROW_IDENTITY_SITES for name in site["mutants"]}
        defined = {name for name in checker_names
                   if name.startswith(IDENTITY_MUTANT_PREFIXES)}
        self.assertEqual(defined - referenced, set(),
                         "identity mutants without a site")
        mirror_referenced = {name for site in ROW_IDENTITY_SITES
                             for name in site["mirror_mutants"]}
        self.assertEqual(mirror_names - mirror_referenced, set(),
                         "mirror mutants without a site")

    def test_site_killing_tests_exist(self):
        workflow_text = (ROOT / "tests/python/test_privileged_tests_workflow.py").read_text(
            encoding="utf-8")
        browser_text = (ROOT / "tests/python/test_browser_cells.py").read_text(
            encoding="utf-8")
        cell_text = (ROOT / "tests/python/test_cell_results.py").read_text(
            encoding="utf-8")
        typed_text = (ROOT / "tests/python/test_typed_filing_e2e.py").read_text(
            encoding="utf-8")
        witness_text = splitsources.read("tests/prearm_witness_cli.rs")
        for site in ROW_IDENTITY_SITES:
            for dotted in site["tests"]:
                with self.subTest(f"{site['id']}:{dotted}"):
                    cls, _, method = dotted.partition(".")
                    if site["file"] == "tests/python/test_known_failing.py":
                        owner = globals().get(cls)
                        self.assertTrue(callable(getattr(owner, method, None)),
                                        f"missing killing test {dotted}")
                    elif site["file"] == "tests/python/test_privileged_tests_workflow.py":
                        self.assertIn(f"def {method}(", workflow_text,
                                      f"missing killing test {dotted}")
                    elif site["file"] == "tests/python/test_browser_cells.py":
                        self.assertIn(f"def {method}(", browser_text,
                                      f"missing killing test {dotted}")
                    elif site["file"] == "tests/python/test_cell_results.py":
                        self.assertIn(f"def {method}(", cell_text,
                                      f"missing killing test {dotted}")
                    elif site["file"] == "tests/python/test_typed_filing_e2e.py":
                        self.assertIn(f"def {method}(", typed_text,
                                      f"missing killing test {dotted}")
                    elif site["file"] == "tests/prearm_witness_cli/part_001.rs":
                        self.assertIn(f"fn {method or cls}(", witness_text,
                                      f"missing killing test {dotted}")
                    elif site["file"] in ("scripts/ci/check-cell-results.py",
                                          "scripts/check-known-failing.py",
                                          "scripts/run-privileged-lib-tests.sh",
                                          ".github/workflows",
                                          "docs/testing/known-failing.md"):
                        owner = globals().get(cls)
                        if owner is not None:
                            self.assertTrue(callable(getattr(owner, method, None)),
                                            f"missing killing test {dotted}")
                        else:
                            self.assertIn(f"def {method}(", workflow_text,
                                          f"missing killing test {dotted}")
                    else:
                        self.fail(f"no resolver for {site['file']}")


class MutationSweepTests(unittest.TestCase):
    def test_source_mutation_sweep(self):
        source = CHECKER.read_text(encoding="utf-8")
        mutations = CHECKER_MUTATIONS
        green_to_red = CHECKER_GREEN_TO_RED
        killed = 0
        failures = []
        for name, (old, new) in mutations.items():
            self.assertIn(old, source, name)
            mutated = source.replace(old, new, 1)
            with tempfile.TemporaryDirectory() as temporary:
                mutant = Path(temporary) / "check-known-failing.py"
                mutant.write_text(mutated)
                f, doc = checker_mutant_case(name, self)
                command = [sys.executable, "-I", str(mutant), "--root", str(f.root)]
                if doc is not None:
                    command += ["--results", str(f.results_file(doc))]
                result = subprocess.run(command, capture_output=True, text=True)
                # A killing input is red under the real checker and green only
                # under the mutant, except for green_to_red mutants where the
                # real behavior is green and the mutant turns it red (the
                # results-discovery skip). That typed before/after pair proves
                # this contract test kills the exact check mutation; a mutant
                # that stays at the reference color here is not evidence about
                # the invariant itself.
                reference = subprocess.run([sys.executable, "-I", str(CHECKER), "--root", str(f.root)] +
                                           (["--results", str(f.results_file(doc))] if doc is not None else []),
                                           capture_output=True, text=True)
                if name in green_to_red:
                    killed_here = reference.returncode == 0 and result.returncode != 0
                else:
                    killed_here = reference.returncode != 0 and result.returncode == 0
                if killed_here:
                    killed += 1
                else:
                    failures.append(f"{name}(ref={reference.returncode},mutant={result.returncode})")
        self.assertEqual(failures, [], f"surviving mutants: {failures}; killed {killed}/{len(mutations)}")
        print(f"known-failing mutation sweep: {killed}/{len(mutations)} killed")

    def test_equivalent_identity_mutants_fail_closed(self):
        source = CHECKER.read_text(encoding="utf-8")
        failures = []
        for name, (old, new, catcher) in CHECKER_EQUIVALENT_MUTANTS.items():
            self.assertIn(old, source, name)
            mutated = source.replace(old, new, 1)
            with tempfile.TemporaryDirectory() as temporary:
                mutant = Path(temporary) / "check-known-failing.py"
                mutant.write_text(mutated)
                f, doc = checker_mutant_case(name, self)
                command = [sys.executable, "-I", str(mutant), "--root", str(f.root)]
                if doc is not None:
                    command += ["--results", str(f.results_file(doc))]
                result = subprocess.run(command, capture_output=True, text=True)
                reference = subprocess.run([sys.executable, "-I", str(CHECKER), "--root", str(f.root)] +
                                           (["--results", str(f.results_file(doc))] if doc is not None else []),
                                           capture_output=True, text=True)
                closed = (reference.returncode != 0 and result.returncode != 0
                          and catcher in result.stderr
                          and "Traceback" not in result.stderr)
                if not closed:
                    failures.append(f"{name}(ref={reference.returncode},mutant={result.returncode})")
        self.assertEqual(failures, [],
                         f"equivalent mutants that opened a hole: {failures}")
        print(f"known-failing equivalent mutants: "
              f"{len(CHECKER_EQUIVALENT_MUTANTS) - len(failures)}/{len(CHECKER_EQUIVALENT_MUTANTS)} fail closed")


if __name__ == "__main__":
    unittest.main()
