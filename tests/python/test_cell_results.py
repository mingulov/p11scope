#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Contract for the generic cell-script template.

scripts/ci/run-cell-script.sh runs one scripts/ci/<name>.sh cell script and
validates its results.jsonl with scripts/ci/check-cell-results.py. The
checker requires every row well formed, no qualified row failing, and the
expected-failure set exactly equal to the declared list (intermittent
failures may land as either a pass or a known-signature failure). Exit 77 from a
cell script (prerequisite missing) always fails the job.

Run: python3 -I tests/python/test_cell_results.py -v
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts" / "ci" / "check-cell-results.py"
RUNNER = ROOT / "scripts" / "ci" / "run-cell-script.sh"
WRAPPER = ROOT / "scripts" / "ci" / "public-cli-host.sh"


def load_script(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_checker(rows, *extra):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "results.jsonl"
        if rows is not None:
            with path.open("w", encoding="utf-8") as file:
                for row in rows:
                    if isinstance(row, str):
                        file.write(row + "\n")
                    else:
                        file.write(json.dumps(row) + "\n")
        result = subprocess.run(
            [sys.executable, "-I", str(CHECKER), str(path), *extra],
            capture_output=True, text=True, timeout=30)
        return result


def row(cell, passed, qualification="qualified", detail="ok", proof=None, run_id=None):
    row = {"cell": cell, "pass": passed,
           "qualification": qualification, "detail": detail}
    if proof is not None:
        row["proof"] = proof
    if run_id is not None:
        row["run_id"] = run_id
    return row


def envelope(cell, run_id, signature):
    return json.dumps({"cell": cell, "run_id": run_id,
                       "signature": signature}) + "\n"


def edge_proof(total=64017, callers=1):
    return {"edge_total": total, "caller_count": callers}


def info_proof(manufacturer="SoftHSM", major=2, minor=6, tokens=2,
               mechanisms=140, slots=2):
    return {"manufacturer": manufacturer, "library_major": major,
            "library_minor": minor, "token_rows": tokens,
            "mechanism_rows": mechanisms, "slots": slots}


class CheckCellResultsTests(unittest.TestCase):
    def test_qualified_pass_accepted(self):
        result = run_checker([row("a", True), row("b", True, "owned-provider-counts")])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_public_cli_qualified_kinds_accepted(self):
        result = run_checker([row("doctor", True, "command-contract", "rc=0"),
                              row("names-pid", True, "semantic-names",
                                  "six independent physical targets carry expected semantic names"),
                              row("verdict-pid", True, "verdict-consistency",
                                  "clean owned target verdict is consistent"),
                              row("run-prearm", True, "prearm-exactness", "held [] with 3/3 ledger"),
                              row("system", True, "owned-provider-counts-with-runner-noise",
                                  "counts match; disclosed runner noise"),
                              row("mt-system", True, "owned-provider-counts-with-ambient-gap",
                                  "counts match; disclosed honest ambient gap"),
                              row("counter-counts-system", True,
                                  "owned-provider-counts-with-partial-verdict",
                                  "counts match; disclosed PARTIAL gap")])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_owned_edge_usage_counts_accepted_with_proof(self):
        # The verdict decides over the typed proof record; the
        # detail sentence is human prose and is never parsed (its
        # content is deliberately unrelated here).
        result = run_checker([
            row("inventory-mt-pid", True, "owned-edge-usage-counts",
                "human detail, ignored by the verdict",
                proof=edge_proof(64017, 1)),
            row("inventory-mt-system", True, "owned-edge-usage-counts",
                "human detail, ignored by the verdict",
                proof=edge_proof(64065, 5)),
        ])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_owned_edge_usage_counts_rejects_bad_proof(self):
        cases = [
            None,
            "not-an-object",
            {},
            {"edge_total": 64017},
            {"edge_total": 64017, "caller_count": 1, "extra": 0},
            {"edge_total": 0, "caller_count": 1},
            {"edge_total": 64017, "caller_count": 0},
            {"edge_total": -1, "caller_count": 1},
            {"edge_total": True, "caller_count": 1},
            {"edge_total": "64017", "caller_count": 1},
        ]
        for proof in cases:
            with self.subTest(proof=proof):
                result = run_checker([row("inventory-mt-pid", True,
                                          "owned-edge-usage-counts",
                                          "human detail", proof=proof)])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("owned-edge-usage-counts proof", result.stderr)
                self.assertNotIn("inventory-mt-pid", result.stdout)

    def test_provider_info_exact_accepted_with_proof(self):
        # The verdict decides over the typed proof record; the
        # detail sentence is human prose and is never parsed (its
        # content is deliberately unrelated here).
        result = run_checker([
            row("inventory-provider-info-pid", True, "provider-info-exact",
                "human detail, ignored by the verdict",
                proof=info_proof()),
        ])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_provider_info_exact_rejects_bad_proof(self):
        good = info_proof()
        cases = [
            None,
            "not-an-object",
            {},
            dict(good, token_rows=0),
            dict(good, mechanism_rows=0),
            dict(good, slots=0),
            dict(good, token_rows=-1),
            dict(good, token_rows=True),
            dict(good, token_rows="2"),
            dict(good, manufacturer=""),
            dict(good, manufacturer=7),
            dict(good, library_major=256),
            dict(good, library_minor=-1),
            dict(good, extra=0),
            {key: value for key, value in good.items() if key != "slots"},
        ]
        for proof in cases:
            with self.subTest(proof=proof):
                result = run_checker([row("inventory-provider-info-pid", True,
                                          "provider-info-exact",
                                          "human detail", proof=proof)])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("provider-info-exact proof", result.stderr)
                self.assertNotIn("inventory-provider-info-pid", result.stdout)

    def test_proof_on_other_qualifications_refused(self):
        # Only the two exact-proof qualifications may carry proof;
        # any other row with a proof key is schema-invalid.
        result = run_checker([row("a", True, "qualified", "ok",
                                  proof=info_proof())])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("want no proof", result.stderr)

    def test_provider_info_exact_failure_rejected(self):
        result = run_checker([
            row("inventory-provider-info-pid", False, "provider-info-exact",
                "human detail, ignored by the verdict",
                proof=info_proof()),
        ])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failed qualified cell inventory-provider-info-pid", result.stderr)

    def test_owned_edge_usage_counts_failure_rejected(self):
        result = run_checker([
            row("inventory-mt-pid", False, "owned-edge-usage-counts",
                "human detail, ignored by the verdict",
                proof=edge_proof()),
        ])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failed qualified cell inventory-mt-pid", result.stderr)

    def test_66_discovery_gap_qualification_accepted(self):
        result = run_checker([row("select-endpoint-system", True,
                                  "owned-provider-counts-with-66-discovery-gap",
                                  "counts match; disclosed 6.6 discovery gap")])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_exit_ambient_gap_qualification_rejected(self):
        # The oracle no longer emits the exit-ambient label (an exit
        # excuse requires proof the process exited, and the ambiguous
        # mid-flight row fails closed): the checker's closed set
        # rejects it, like the retired burst label below.
        result = run_checker([row("counter-counts-system", True,
                                  "owned-provider-counts-with-exit-ambient-gap",
                                  "counts match; disclosed honest ambient exits: "
                                  "mid_flight_exits=3; discovery_skips=2")])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown qualification", result.stderr)

    def test_ambient_burst_qualification_rejected(self):
        # The oracle no longer emits the burst label (evidence-only
        # census since the pdg-harden holdouts): the checker's closed
        # set rejects it until the v0.8 re-arm.
        result = run_checker([row("system", True,
                                  "owned-provider-counts-with-ambient-burst",
                                  "counts match; disclosed ambient burst")])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown qualification", result.stderr)

    def test_qualified_failure_fails(self):
        result = run_checker([row("a", True), row("b", False, "command-contract")])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failed qualified cell b", result.stderr)

    def test_failed_qualification_fails(self):
        result = run_checker([row("a", False, "failed", "boom")])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failed qualified cell a", result.stderr)

    def test_nonqualifying_smoke_allowed(self):
        result = run_checker([row("a", True), row("smoke", False, "nonqualifying", "smoke")],
                             "--allow-nonqualifying", "smoke")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SMOKE smoke", result.stdout)

    def test_nonqualifying_pass_allowed(self):
        result = run_checker([row("smoke", True, "nonqualifying", "smoke passed")],
                             "--allow-nonqualifying", "smoke")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_nonqualifying_without_allow_list_fails(self):
        result = run_checker([row("smoke", False, "nonqualifying", "smoke")])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("nonqualifying cell not in allow list: smoke", result.stderr)

    def test_unknown_qualification_fails(self):
        result = run_checker([row("a", True, "skipped", "x")])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown qualification", result.stderr)

    def test_require_cells_must_be_present(self):
        result = run_checker([row("a", True)], "--require", "a", "--require", "b")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing required cells: b", result.stderr)
        result = run_checker([row("a", True), row("b", True)], "--require", "a", "--require", "b")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_require_duplicate_names_fail(self):
        result = run_checker([row("a", True)], "--require", "a", "--require", "a")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate --require names", result.stderr)

    def test_allow_nonqualifying_must_match_exactly(self):
        result = run_checker([row("a", True)], "--allow-nonqualifying", "smoke")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing nonqualifying", result.stderr)

    def test_expected_failures_must_match_declared_list(self):
        rows = [row("a", True), row("known", False, "expected-failure", "bug 1")]
        result = run_checker(rows, "--expected-failure", "known")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("EXPECTED-FAIL known", result.stdout)

    def test_undeclared_expected_failure_fails(self):
        rows = [row("known", False, "expected-failure", "bug 1")]
        result = run_checker(rows)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("undeclared expected failures: known", result.stderr)

    def test_missing_expected_failure_fails(self):
        result = run_checker([row("a", True)], "--expected-failure", "known")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing expected failures: known", result.stderr)

    def test_unexpected_pass_of_expected_failure_fails(self):
        rows = [row("known", True, "expected-failure", "fixed?")]
        result = run_checker(rows, "--expected-failure", "known")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected pass for expected failure known", result.stderr)

    def test_intermittent_failure_accepts_either_outcome(self):
        for outcome in (row("flaky", True),
                        row("flaky", False, "expected-failure", "bug 1: signature")):
            result = run_checker([row("a", True), outcome],
                                 "--intermittent-failure", "flaky=task/fix",
                                 "--require", "a")
            self.assertEqual(result.returncode, 0, (outcome, result.stderr))

    def test_intermittent_failure_never_masks_a_failure(self):
        for outcome, message in (
                (row("flaky", False, "failed", "rc=101 other"), "failed qualified cell flaky"),
                (row("flaky", True, "expected-failure", "UNEXPECTED PASS"),
                 "unexpected pass for expected failure flaky")):
            result = run_checker([outcome], "--intermittent-failure", "flaky=task/fix")
            self.assertNotEqual(result.returncode, 0, outcome)
            self.assertIn(message, result.stderr)

    def test_intermittent_failure_row_must_appear(self):
        result = run_checker([row("a", True)], "--intermittent-failure", "flaky=task/fix")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing intermittent cells: flaky", result.stderr)

    def test_intermittent_failure_names_are_exclusive(self):
        rows = [row("flaky", False, "expected-failure", "bug")]
        result = run_checker(rows, "--intermittent-failure", "flaky=task/fix",
                             "--expected-failure", "flaky")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cells declared both expected and intermittent: flaky", result.stderr)
        result = run_checker(rows, "--intermittent-failure", "flaky=task/fix",
                             "--intermittent-failure", "flaky=task/fix")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate --intermittent-failure declaration: flaky=task/fix",
                      result.stderr)

    def test_intermittent_failure_needs_a_named_lane(self):
        for value in ("flaky", "flaky=", "=task/fix", "flaky=bad lane",
                      "flaky=../escape"):
            result = run_checker([row("flaky", True)],
                                 "--intermittent-failure", value)
            with self.subTest(value=value):
                self.assertNotEqual(result.returncode, 0, value)
                self.assertIn("intermittent cell needs a named lane", result.stderr)

    def test_intermittent_failure_accepts_two_lanes_for_one_cell(self):
        outcome = row("flaky", False, "expected-failure", "bug 1: signature")
        result = run_checker([row("a", True), outcome],
                             "--intermittent-failure", "flaky=task/one",
                             "--intermittent-failure", "flaky=task/two")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("flaky=task/one+task/two", result.stdout)

    def test_malformed_rows_fail(self):
        # Each malformed shape is refused with its exact typed
        # error, never a bare nonzero exit or a traceback.
        cases = [
            (["not json"], "invalid JSON"),
            ([json.dumps(["a", True])], "row is not an object"),
            ([json.dumps("a")], "row is not an object"),
            ([json.dumps(42)], "row is not an object"),
            ([json.dumps({"cell": "a", "pass": True})],
             "row must have exactly cell/pass/qualification/detail"),
            ([json.dumps({"cell": "a", "pass": True, "qualification": "qualified",
                          "detail": "ok", "extra": 1})],
             "row must have exactly cell/pass/qualification/detail"),
            ([json.dumps({"cell": "", "pass": True, "qualification": "qualified", "detail": "x"})],
             "cell must be a nonempty string"),
            ([json.dumps({"cell": 1, "pass": True, "qualification": "qualified", "detail": "x"})],
             "cell must be a nonempty string"),
            ([json.dumps({"cell": None, "pass": True, "qualification": "qualified", "detail": "x"})],
             "cell must be a nonempty string"),
            ([json.dumps({"cell": "a", "pass": 1, "qualification": "qualified", "detail": "x"})],
             "pass must be a boolean"),
            ([json.dumps({"cell": "a", "pass": True, "qualification": "", "detail": "x"})],
             "qualification must be a nonempty string"),
            ([json.dumps({"cell": "a", "pass": True, "qualification": 1, "detail": "x"})],
             "qualification must be a nonempty string"),
            ([json.dumps({"cell": "a", "pass": True, "qualification": "qualified", "detail": 1})],
             "detail must be a string"),
        ]
        for case, message in cases:
            with self.subTest(case=case):
                result = run_checker(case)
                self.assertNotEqual(result.returncode, 0, case)
                self.assertIn(message, result.stderr, case)

    def test_duplicate_row_keys_fail(self):
        line = ('{"cell":"a","pass":false,"pass":true,'
                '"qualification":"qualified","detail":"d"}')
        result = run_checker([line], "--require", "a")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid JSON", result.stderr)

    def test_null_and_scalar_rows_are_rejected_typed(self):
        good = {"cell": "good", "pass": True, "qualification": "qualified", "detail": "d"}
        for line in ("null", "0", "[]", "true"):
            with self.subTest(line=line):
                result = run_checker([json.dumps(good), line], "--require", "good")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("row is not an object", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_duplicate_cells_fail(self):
        result = run_checker([row("a", True), row("a", True)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate cell a", result.stderr)

    def test_proof_null_is_refused_everywhere(self):
        # An explicit JSON null is a present proof, never absence:
        # refused on plain qualifications and on exact-proof ones
        # alike (null is not an object).
        plain = dict(row("a", True, "qualified", "ok"))
        plain["proof"] = None
        result = run_checker([plain], "--require", "a")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("want no proof", result.stderr)
        self.assertNotIn("PASS a", result.stdout)
        exact = dict(
            row(
                "inventory-provider-info-pid",
                True,
                "provider-info-exact",
                "human detail",
                proof=info_proof(),
            )
        )
        exact["proof"] = None
        result = run_checker([exact])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must be an object", result.stderr)

    def test_duplicate_scalar_keys_refused(self):
        # The lossy-collapse repro: the first boolean must not be
        # silently replaced before the typed verdict is judged.
        line = (
            '{"cell":"a","pass":false,"pass":true,'
            '"qualification":"qualified","detail":"ok"}'
        )
        result = run_checker([line], "--require", "a")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate JSON key", result.stderr)
        self.assertNotIn("PASS a", result.stdout)

    def test_duplicate_proof_keys_refused(self):
        proof = (
            '{"edge_total": 1, "edge_total": 2, "caller_count": 1}'
        )
        line = (
            '{"cell":"inventory-mt-pid","pass":true,'
            '"qualification":"owned-edge-usage-counts",'
            '"detail":"human detail","proof":' + proof + "}"
        )
        result = run_checker([line])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate JSON key", result.stderr)

    def test_checker_leaves_no_bytecode_beside_shared_validator(self):
        # A gate must not mutate the tree it validates: importing
        # the shared row validator must not drop __pycache__ next
        # to the staged scripts.
        cache = CHECKER.parent / "__pycache__"
        shutil.rmtree(cache, ignore_errors=True)
        result = run_checker([row("a", True)], "--require", "a")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(cache.exists())

    def test_empty_and_missing_files_fail(self):
        result = run_checker([])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no result rows", result.stderr)
        result = run_checker(None)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing results file", result.stderr)

    def test_blank_lines_and_empty_require_file_are_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            rows_path = temp / "results.jsonl"
            rows_path.write_text("\n" + json.dumps({"cell": "a", "pass": True, "detail": "d",
                                                     "qualification": "qualified"}) + "\n\n",
                                 encoding="utf-8")
            require_path = temp / "require.txt"
            require_path.write_text("", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(CHECKER), str(rows_path),
                 "--require-file", str(require_path)],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_duplicate_expected_names_fail(self):
        rows = [row("known", False, "expected-failure", "bug")]
        result = run_checker(rows, "--expected-failure", "known", "--expected-failure", "known")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate --expected-failure names", result.stderr)

    def test_allow_nonqualifying_restricts_smoke(self):
        rows = [row("smoke", False, "nonqualifying", "smoke"),
                row("other", False, "nonqualifying", "hidden failure")]
        result = run_checker(rows, "--allow-nonqualifying", "smoke")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("nonqualifying cell not in allow list: other", result.stderr)
        result = run_checker([row("smoke", False, "nonqualifying", "smoke")],
                             "--allow-nonqualifying", "smoke")
        self.assertEqual(result.returncode, 0, result.stderr)


class RunCellScriptContractTests(unittest.TestCase):
    def run_runner(self, *argv, env=None):
        # Absolute bash: a restricted probe PATH must not hide the shell.
        shell = shutil.which("bash") or "bash"
        return subprocess.run([shell, str(RUNNER), *argv],
                              capture_output=True, text=True, timeout=30,
                              env=env)

    def test_runner_accepts_every_checker_forwarding_flag(self):
        # Every flag the checker understands must survive the runner's
        # own option parse: with a valid cell and observer each one
        # reaches the root gate instead of dying as an unknown option.
        if os.geteuid() == 0:
            self.skipTest("the root gate only binds non-root callers")
        with tempfile.TemporaryDirectory() as tmp:
            for argv in (["--expected-failure", "foo"],
                        ["--allow-nonqualifying", "foo"],
                        ["--intermittent-failure", "foo"],
                        ["--require", "foo"],
                        ["--require-file", "foo"],
                        ["--known-failing-results", "foo"],
                        ["--known-failing-runner", "foo"],
                        ["--known-failing-host", "foo"]):
                with self.subTest(argv=argv):
                    result = self.run_runner(
                        "public-cli-host", "/bin/true", tmp, *argv)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("run-cell-script: must run as root", result.stderr)

    def test_runner_refuses_unknown_options_and_missing_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_runner(
                "public-cli-host", "/bin/true", tmp, "--bogus-flag")
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("unknown option", result.stderr)
            result = self.run_runner(
                "public-cli-host", "/bin/true", tmp, "--expected-failure")
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("needs a cell name", result.stderr)

    def test_runner_rejects_names_with_a_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("a/b", "a.b", ""):
                with self.subTest(name=name):
                    result = self.run_runner(name, "/bin/true", tmp)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("without path", result.stderr)
            result = self.run_runner("no-such-cell", "/bin/true", tmp)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn(
                "no executable cell script: %s" % (ROOT / "scripts/ci/no-such-cell.sh"),
                result.stderr)

    @unittest.skipIf(os.geteuid() == 0, "the root gate only binds non-root callers")
    def test_runner_requires_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_runner("public-cli-host", "/bin/true", tmp)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("run-cell-script: must run as root", result.stderr)

    def test_prerequisite_missing_never_passes(self):
        # The runner maps a cell's 77 (prerequisite missing) to a loud
        # failure: pretend root past the gate and hide the cell's tools
        # so public-cli-host stops at its gcc preflight for real.
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            shims = tmp / "shims"
            shims.mkdir()
            (shims / "id").write_text("#!/bin/sh\necho 0\n")
            (shims / "id").chmod(0o700)
            for tool in ("mkdir", "dirname"):
                target = shutil.which(tool)
                self.assertIsNotNone(target, "test host lacks " + tool)
                os.symlink(target, shims / tool)
            out = tmp / "out"
            env = dict(os.environ, PATH=str(shims))
            result = self.run_runner("public-cli-host", "/bin/true", str(out),
                                     env=env)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("missing prerequisite: gcc", result.stderr)
            self.assertIn("never a pass in CI", result.stderr)

    def test_runner_rejects_bad_arguments_unprivileged(self):
        result = subprocess.run(
            ["bash", str(RUNNER)], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("usage:", result.stderr)
        result = subprocess.run(
            ["bash", str(RUNNER), "no-such-cell", "/bin/true", "/tmp"],
            capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no executable cell script", result.stderr)


class PublicCliHostWrapperTests(unittest.TestCase):
    def setUp(self):
        self.text = WRAPPER.read_text(encoding="utf-8")

    def test_wrapper_calls_the_existing_public_cli_lane(self):
        self.assertIn("scripts/qualify-public-cli.sh", self.text)
        self.assertIn("results.jsonl", self.text)

    def test_wrapper_lists_its_apt_prerequisites(self):
        self.assertIn("Apt prerequisites:", self.text)
        for package in ("gcc", "softhsm2"):
            self.assertIn(package, self.text)

    def test_missing_prerequisite_exits_77(self):
        self.assertIn("exit 77", self.text)
        self.assertIn("missing prerequisite", self.text)

    def test_smoke_exit_is_accepted_when_results_exist(self):
        self.assertIn('"$rc" -eq 2', self.text)


def run_typed_checker(rows, *selection_args, sidecars=None,
                        runner="cell:scripts/qualify-public-cli.sh", host="github"):
    with tempfile.TemporaryDirectory() as tmp:
        temp = Path(tmp)
        path = temp / "results.jsonl"
        output = temp / "typed.json"
        with path.open("w", encoding="utf-8") as file:
            for item in rows:
                file.write(json.dumps(item) + "\n")
        for name, content in (sidecars or {}).items():
            (temp / f"{name}.typed-failure.json").write_text(content, encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-I", str(CHECKER), str(path), *selection_args,
             "--known-failing-results", str(output),
             "--known-failing-runner", runner,
             "--known-failing-host", host],
            capture_output=True, text=True, timeout=30)
        document = json.loads(output.read_text()) if output.exists() else None
        return result, document


class TypedCellResultsTests(unittest.TestCase):
    def test_exact_independent_selection_passes_and_is_emitted(self):
        # The committed ledger also covers the four KI-47 qualify-runner
        # cells; independent selections must carry them to stay complete.
        result, document = run_typed_checker(
            [row("a", True), row("b", True),
             row("counter-counts-system", True), row("counter-timestamps-system", True),
             row("counter-latency-system", True), row("select-endpoint-system", True)],
            "--require", "a", "--require", "b",
            "--require", "counter-counts-system", "--require", "counter-timestamps-system",
            "--require", "counter-latency-system", "--require", "select-endpoint-system")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([item["test"] for item in document["selection"]],
                         ["a", "b", "counter-counts-system", "counter-timestamps-system",
                          "counter-latency-system", "select-endpoint-system"])
        self.assertTrue(document["complete"])

    def test_missing_row_leaves_complete_false_even_when_emitted(self):
        result, document = run_typed_checker(
            [row("a", True)], "--require", "a", "--require", "b")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing required cells: b", result.stderr)
        self.assertIsNotNone(document)
        self.assertFalse(document["complete"])
        self.assertEqual([item["test"] for item in document["selection"]], ["a", "b"])
        self.assertEqual([item["test"] for item in document["results"]], ["a"])

    def test_passing_row_outside_typed_selection_fails_closed(self):
        result, _document = run_typed_checker(
            [row("a", True), row("extra", True)], "--require", "a")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outside the typed selection", result.stderr)

    def test_nonqualifying_smoke_is_not_applicable_not_failure_or_pass(self):
        result, document = run_typed_checker(
            [row("smoke", False, "nonqualifying", "smoke"),
             row("counter-counts-system", True), row("counter-timestamps-system", True),
             row("counter-latency-system", True), row("select-endpoint-system", True)],
            "--allow-nonqualifying", "smoke",
            "--require", "counter-counts-system", "--require", "counter-timestamps-system",
            "--require", "counter-latency-system", "--require", "select-endpoint-system")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(document["results"][0]["state"], "not_applicable")
        self.assertEqual(document["results"][0]["signature"],
                         {"cell": "smoke", "qualification": "nonqualifying"})

    def test_require_file_adds_dynamic_inventory_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            require_file = Path(tmp) / "dynamic-selection.txt"
            require_file.write_text("doctor-minimal-p2\nmissing-cap-cap_bpf-p2\n", encoding="utf-8")
            result, document = run_typed_checker(
                [row("base", True), row("doctor-minimal-p2", True), row("missing-cap-cap_bpf-p2", True),
                 row("counter-counts-system", True), row("counter-timestamps-system", True),
                 row("counter-latency-system", True), row("select-endpoint-system", True)],
                "--require", "base", "--require-file", str(require_file),
                "--require", "counter-counts-system", "--require", "counter-timestamps-system",
                "--require", "counter-latency-system", "--require", "select-endpoint-system")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([item["test"] for item in document["selection"]],
                             ["base", "doctor-minimal-p2", "missing-cap-cap_bpf-p2",
                              "counter-counts-system", "counter-timestamps-system",
                              "counter-latency-system", "select-endpoint-system"])

    def test_require_file_rows_are_required_and_malformed_files_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            require_file = Path(tmp) / "dynamic-selection.txt"
            require_file.write_text("bonus\n", encoding="utf-8")
            result, document = run_typed_checker(
                [row("base", True)], "--require", "base", "--require-file", str(require_file))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing required cells: bonus", result.stderr)
            self.assertFalse(document["complete"])
            require_file.write_text("bad cell\n", encoding="utf-8")
            result, _document = run_typed_checker(
                [row("base", True)], "--require", "base", "--require-file", str(require_file))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("require file", result.stderr)
            result, _document = run_typed_checker(
                [row("base", True)], "--require", "base", "--require-file", str(Path(tmp) / "missing"))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("require file", result.stderr)

    def test_require_is_orthogonal_to_outcome_declarations(self):
        result, document = run_typed_checker(
            [row("smoke", False, "nonqualifying", "smoke"),
             row("counter-counts-system", True), row("counter-timestamps-system", True),
             row("counter-latency-system", True), row("select-endpoint-system", True)],
            "--allow-nonqualifying", "smoke", "--require", "smoke",
            "--require", "counter-counts-system", "--require", "counter-timestamps-system",
            "--require", "counter-latency-system", "--require", "select-endpoint-system")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([item["test"] for item in document["selection"]],
                         ["smoke", "counter-counts-system", "counter-timestamps-system",
                          "counter-latency-system", "select-endpoint-system"])
        self.assertEqual(document["results"][0]["state"], "not_applicable")

    def test_conflicting_outcome_declarations_must_not_overlap(self):
        for options in (
                ("--allow-nonqualifying", "cell", "--expected-failure", "cell"),
                ("--allow-nonqualifying", "cell", "--intermittent-failure", "cell=lane"),
                ("--expected-failure", "cell", "--intermittent-failure", "cell=lane")):
            with self.subTest(options=options):
                result, _document = run_typed_checker(
                    [row("cell", False, "nonqualifying", "smoke")], *options)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("typed outcome overlap", result.stderr)


    def test_failed_cell_can_carry_exact_typed_branch_sidecar(self):
        signature = {"cell": "a", "branch": "sign_not_attributed", "oracle": "public-cli"}
        result, document = run_typed_checker(
            [row("a", False, run_id="run-1")], "--require", "a",
            sidecars={"a": envelope("a", "run-1", signature)})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failing test not listed: a", result.stderr)
        self.assertEqual(document["results"][0]["signature"], signature)

    def test_invalid_cell_typed_branch_sidecar_fails_closed(self):
        result, _document = run_typed_checker(
            [row("a", False, run_id="run-1")], "--require", "a",
            sidecars={"a": envelope("a", "run-1", {"branch": "raw prose with spaces"})})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a typed signature", result.stderr)

    def test_duplicate_sidecar_keys_fail_closed(self):
        result, _document = run_typed_checker(
            [row("a", False)], "--require", "a",
            sidecars={"a": '{"cell":"a","branch":"x","branch":"y"}\n'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing or invalid JSON", result.stderr)

    def test_null_and_scalar_sidecars_are_rejected_typed(self):
        for content in ("null\n", '"s"\n', "true\n"):
            with self.subTest(content=content):
                result, _document = run_typed_checker(
                    [row("a", False)], "--require", "a", sidecars={"a": content})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("not a run-bound record", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_null_and_scalar_inner_signatures_are_rejected_typed(self):
        for inner in ("null", '"s"', "true"):
            content = ('{"cell": "a", "run_id": "run-1", "signature": %s}\n' % inner)
            with self.subTest(content=content):
                result, _document = run_typed_checker(
                    [row("a", False, run_id="run-1")], "--require", "a",
                    sidecars={"a": content})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("not a typed signature", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def load_registry_case(self, temp, registry_text):
        (temp / "scripts/ci").mkdir(parents=True)
        shutil.copy2(CHECKER, temp / "scripts/ci/check-cell-results.py")
        shutil.copy2(ROOT / "scripts/ci/result_row.py", temp / "scripts/ci/result_row.py")
        shutil.copy2(ROOT / "scripts/check-known-failing.py",
                     temp / "scripts/check-known-failing.py")
        (temp / "tests").mkdir()
        registry = temp / "tests/ignored-tests.json"
        registry.write_text(registry_text, encoding="utf-8")
        module = load_script(temp / "scripts/ci/check-cell-results.py",
                             "cell_checker_registry_case")
        return module.ignored_test_files()

    def test_invalid_registries_are_rejected_typed(self):
        cases = {
            "null": "null\n",
            "number": "0\n",
            "array": "[]\n",
            "string": '"s"\n',
            "boolean": "true\n",
            "duplicate-keys": ('{"schema": "p11scope/ignored-tests/v1", "sites": ['
                               '{"file": "a.rs", "path": "X", "file": "b.rs"}]}\n'),
            "sites-null": ('{"schema": "p11scope/ignored-tests/v1", "sites": null}\n'),
            "sites-zero": ('{"schema": "p11scope/ignored-tests/v1", "sites": 0}\n'),
        }
        for name, text in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                files, problems = self.load_registry_case(Path(tmp), text)
                self.assertEqual(files, {})
                self.assertTrue(problems)
                self.assertIn("must be an object with a sites list", problems[0])

    def test_healthy_registry_maps_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            files, problems = self.load_registry_case(
                Path(tmp),
                '{"schema": "p11scope/ignored-tests/v1", "sites": ['
                '{"file": "b.rs", "path": "X"}]}\n')
            self.assertEqual(problems, [])
            self.assertEqual(files, {"X": "b.rs"})

    def test_missing_registry_keeps_runner_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            (temp / "scripts/ci").mkdir(parents=True)
            shutil.copy2(CHECKER, temp / "scripts/ci/check-cell-results.py")
            shutil.copy2(ROOT / "scripts/ci/result_row.py", temp / "scripts/ci/result_row.py")
            shutil.copy2(ROOT / "scripts/check-known-failing.py",
                         temp / "scripts/check-known-failing.py")
            module = load_script(temp / "scripts/ci/check-cell-results.py",
                                 "cell_checker_registry_absent")
            self.assertEqual(module.ignored_test_files(), ({}, []))

    def test_undecodable_rows_file_is_typed_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            rows_path = temp / "results.jsonl"
            rows_path.write_bytes(b'{"cell": "\xff"}\n')
            result = subprocess.run(
                [sys.executable, "-I", str(CHECKER), str(rows_path), "--require", "a"],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cannot read", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_undecodable_sidecar_is_typed_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            (temp / "scripts/ci").mkdir(parents=True)
            shutil.copy2(CHECKER, temp / "scripts/ci/check-cell-results.py")
            shutil.copy2(ROOT / "scripts/ci/result_row.py", temp / "scripts/ci/result_row.py")
            shutil.copy2(ROOT / "scripts/check-known-failing.py",
                         temp / "scripts/check-known-failing.py")
            (temp / "scripts/qualify-public-cli.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            rows_path = temp / "results.jsonl"
            rows_path.write_text(json.dumps({"cell": "a", "pass": False, "detail": "d",
                                             "qualification": "qualified"}) + "\n", encoding="utf-8")
            (temp / "a.typed-failure.json").write_bytes(b'{"branch": "\xff"}\n')
            output = temp / "typed.json"
            script = temp / "scripts/ci/check-cell-results.py"
            result = subprocess.run(
                [sys.executable, "-I", str(script), str(rows_path), "--require", "a",
                 "--known-failing-results", str(output),
                 "--known-failing-runner", "cell:scripts/qualify-public-cli.sh",
                 "--known-failing-host", "github"],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing or invalid JSON", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_unknown_option_is_typed_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            rows_path = temp / "results.jsonl"
            rows_path.write_text(json.dumps({"cell": "a", "pass": True, "detail": "d",
                                             "qualification": "qualified"}) + "\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(CHECKER), str(rows_path), "--bogus"],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unknown option", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_missing_sidecar_is_silent_none(self):
        module = load_script(CHECKER, "cell_checker_sidecar_absent")
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(module.cell_sidecar_signature(Path(tmp), "a"), (None, None))

    def test_undecodable_require_file_is_typed_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            rows_path = temp / "results.jsonl"
            rows_path.write_text(json.dumps({"cell": "a", "pass": True, "detail": "d",
                                             "qualification": "qualified"}) + "\n", encoding="utf-8")
            require_path = temp / "require.txt"
            require_path.write_bytes(b"a\xff\n")
            result = subprocess.run(
                [sys.executable, "-I", str(CHECKER), str(rows_path),
                 "--require-file", str(require_path)],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("require file", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_trailing_malformed_row_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            rows_path = temp / "results.jsonl"
            rows_path.write_text(
                json.dumps({"cell": "a", "pass": True, "detail": "d",
                            "qualification": "qualified"}) + "\n"
                '{"cell": "b", "pass": "yes"}\n', encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(CHECKER), str(rows_path), "--require", "a"],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("line 2", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_trailing_malformed_require_line_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            rows_path = temp / "results.jsonl"
            rows_path.write_text(json.dumps({"cell": "a", "pass": True, "detail": "d",
                                             "qualification": "qualified"}) + "\n", encoding="utf-8")
            require_path = temp / "require.txt"
            require_path.write_text("a\nnot one cell\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(CHECKER), str(rows_path),
                 "--require-file", str(require_path)],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not one exact cell name", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_unreadable_registry_fails_typed_emit_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            (temp / "scripts/ci").mkdir(parents=True)
            shutil.copy2(CHECKER, temp / "scripts/ci/check-cell-results.py")
            shutil.copy2(ROOT / "scripts/ci/result_row.py", temp / "scripts/ci/result_row.py")
            shutil.copy2(ROOT / "scripts/check-known-failing.py",
                         temp / "scripts/check-known-failing.py")
            (temp / "scripts/qualify-public-cli.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            (temp / "tests").mkdir()
            (temp / "tests/ignored-tests.json").mkdir()
            rows_path = temp / "results.jsonl"
            rows_path.write_text(json.dumps({"cell": "a", "pass": True, "detail": "d",
                                             "qualification": "qualified"}) + "\n", encoding="utf-8")
            output = temp / "typed.json"
            script = temp / "scripts/ci/check-cell-results.py"
            run = subprocess.run([sys.executable, "-I", str(script), str(rows_path), "--require", "a",
                                  "--known-failing-results", str(output),
                                  "--known-failing-runner", "cell:scripts/qualify-public-cli.sh",
                                  "--known-failing-host", "github"],
                                 capture_output=True, text=True)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("cannot read ignored-test registry", run.stderr)
            self.assertNotIn("Traceback", run.stderr)
            self.assertFalse(output.exists())

    def test_invalid_registry_fails_typed_emit_without_traceback(self):
        for name, text in (("null", "null\n"),
                           ("sites-null", '{"schema": "p11scope/ignored-tests/v1", '
                            '"sites": null}\n')):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                temp = Path(tmp)
                (temp / "scripts/ci").mkdir(parents=True)
                shutil.copy2(CHECKER, temp / "scripts/ci/check-cell-results.py")
                shutil.copy2(ROOT / "scripts/ci/result_row.py", temp / "scripts/ci/result_row.py")
                shutil.copy2(ROOT / "scripts/check-known-failing.py",
                             temp / "scripts/check-known-failing.py")
                (temp / "scripts/qualify-public-cli.sh").write_text("#!/bin/sh\n", encoding="utf-8")
                (temp / "tests").mkdir()
                (temp / "tests/ignored-tests.json").write_text(text, encoding="utf-8")
                rows_path = temp / "results.jsonl"
                rows_path.write_text(json.dumps({"cell": "a", "pass": True, "detail": "d",
                                                 "qualification": "qualified"}) + "\n", encoding="utf-8")
                output = temp / "typed.json"
                script = temp / "scripts/ci/check-cell-results.py"
                run = subprocess.run([sys.executable, "-I", str(script), str(rows_path), "--require", "a",
                                      "--known-failing-results", str(output),
                                      "--known-failing-runner", "cell:scripts/qualify-public-cli.sh",
                                      "--known-failing-host", "github"],
                                     capture_output=True, text=True)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("must be an object with a sites list", run.stderr)
                self.assertNotIn("Traceback", run.stderr)
                self.assertFalse(output.exists())

    def test_passing_cell_with_failure_sidecar_is_a_protocol_violation(self):
        result, _document = run_typed_checker(
            [row("a", True, run_id="run-1")], "--require", "a",
            sidecars={"a": envelope("a", "run-1", {"cell": "a", "branch": "sign_not_attributed"})})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("passing cell a carries a typed failure record", result.stderr)

    def test_empty_typed_selection_fails_closed(self):
        result, _document = run_typed_checker([row("a", True)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("typed selection is empty", result.stderr)


class StaleSidecarTests(unittest.TestCase):
    """A stale *.typed-failure.json never authenticates another run's row.

    The envelope binds the record to its cell and run id; the checker
    accepts it only when both equal the result row's. Otherwise the row
    stays failed, however exact the inner signature is.
    """

    KI47 = {"cell": "counter-counts-system",
            "branch": "ambient_burst_exact_counts"}
    REFUSAL = ("counter modes unavailable in this SMALL build "
               "(the build omits counter objects)")

    def test_stale_exact_sidecar_on_a_counter_refusal_stays_failed(self):
        # A counters-enabled run left an exact KI-47 sidecar and the
        # same directory is reused for a SMALL build whose refusal row
        # never ran the oracle: the row stays failed.
        stale_records = (
            json.dumps(dict(self.KI47)) + "\n",
            envelope("counter-counts-system", "previous-run", dict(self.KI47)),
        )
        for stale in stale_records:
            with self.subTest(stale=stale[:60]):
                result, _document = run_typed_checker(
                    [row("counter-counts-system", False, "expected-failure",
                         self.REFUSAL)],
                    "--intermittent-failure",
                    "counter-counts-system=task/v072-c16",
                    sidecars={"counter-counts-system": stale})
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("typed failure record for counter-counts-system",
                              result.stderr)

    def test_mismatched_run_id_stays_failed(self):
        result, _document = run_typed_checker(
            [row("counter-counts-system", False, "expected-failure", "burst",
                 run_id="run-2")],
            "--intermittent-failure", "counter-counts-system=task/v072-c16",
            sidecars={"counter-counts-system": envelope(
                "counter-counts-system", "run-1", dict(self.KI47))})
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("is not bound to this run", result.stderr)

    def test_mismatched_cell_stays_failed(self):
        result, _document = run_typed_checker(
            [row("counter-counts-system", False, "expected-failure", "burst",
                 run_id="run-1")],
            "--intermittent-failure", "counter-counts-system=task/v072-c16",
            sidecars={"counter-counts-system": envelope(
                "counter-timestamps-system", "run-1", dict(self.KI47))})
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("typed failure record for counter-counts-system",
                      result.stderr)

    def test_fresh_matching_sidecar_is_known_failing(self):
        for host in ("github", "vng"):
            with self.subTest(host=host):
                result, document = run_typed_checker(
                    [row("counter-counts-system", False, "expected-failure",
                         "burst", run_id="run-1")],
                    "--intermittent-failure",
                    "counter-counts-system=task/v072-c16",
                    sidecars={"counter-counts-system": envelope(
                        "counter-counts-system", "run-1", dict(self.KI47))},
                    host=host)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(document["results"][0]["signature"], self.KI47)


class SelectionScopeTests(unittest.TestCase):
    """A job judges exactly the cells it selects.

    The ia32 job selects only its two cells while the committed ledger
    lists the four KI-47 rows for the same runner and host: those rows
    are out of scope there instead of failures.
    """

    def test_ia32_subset_passes_without_ki47_results(self):
        result, document = run_typed_checker(
            [row("profile-pid-ia32", True, "owned-provider-counts",
                 "counts match"),
             row("run-ia32", True, "owned-provider-counts", "counts match")],
            "--require", "profile-pid-ia32", "--require", "run-ia32")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(document["complete"])

    def test_unselected_ki47_cells_are_out_of_scope_on_both_hosts(self):
        for host in ("github", "vng"):
            with self.subTest(host=host):
                result, _document = run_typed_checker(
                    [row("system", True, "owned-provider-counts",
                         "counts match")],
                    "--require", "system", host=host)
                self.assertEqual(result.returncode, 0, result.stderr)


class WitnessKnownFailingTests(unittest.TestCase):
    """KI-46 end to end: the exact Keep/withheld-proof shape is
    known-failing through the witness runner; any other failure stays
    failed."""

    WITNESS_RUNNER = "cell:scripts/ci/run-witness-cli.sh"
    WITNESS_CELL = "privileged_profile_pid_prearm_clean_exact_counts"

    @classmethod
    def ki46_signature(cls):
        rows = json.loads(
            (ROOT / "tests/known-failing.json").read_text(
                encoding="utf-8"))["rows"]
        for record in rows:
            if record["test"] == cls.WITNESS_CELL:
                return dict(record["signature"])
        raise AssertionError("KI-46 row missing from the committed ledger")

    def test_exact_shape_is_known_failing(self):
        signature = self.ki46_signature()
        result, document = run_typed_checker(
            [row(self.WITNESS_CELL, False, "expected-failure",
                 "typed witness_keep_proof_withheld", run_id="run-1")],
            "--intermittent-failure", f"{self.WITNESS_CELL}=task/v072-c16",
            sidecars={self.WITNESS_CELL: envelope(
                self.WITNESS_CELL, "run-1", signature)},
            runner=self.WITNESS_RUNNER)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(document["results"][0]["signature"], signature)

    def test_other_failure_stays_failed(self):
        result, _document = run_typed_checker(
            [row(self.WITNESS_CELL, False, "failed", "rc=101 42ms: FAILED")],
            "--intermittent-failure", f"{self.WITNESS_CELL}=task/v072-c16",
            runner=self.WITNESS_RUNNER)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failure signature mismatch", result.stderr)


if __name__ == "__main__":
    unittest.main()
