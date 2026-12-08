#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The Rocky public-CLI judge accepts only the exact F1 leg.

scripts/ci/judge-rocky-public-cli.py replaces the uniform gate on the
Rocky vendor-kernel leg, where `system` and `mt-system` fail on the
F1 fanotify signature. These tests pin the judge's closed cell sets
against the uniform inline judge in privileged-tests.yml, its F1
strings against the producer and oracle sources, and both outcomes:
one allowed leg (the exact F1 shape) and every declined shape (a
different failure, a missing row, an unexpected pass).

Run: python3 -I tests/python/test_judge_rocky_public_cli.py -v
"""

import ast
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
JUDGE = ROOT / "scripts" / "ci" / "judge-rocky-public-cli.py"
PRIV_YML = ROOT / ".github" / "workflows" / "privileged-tests.yml"
ORACLE = ROOT / "scripts" / "public-cli-oracle.py"
RENDER = ROOT / "src" / "render.rs"
SKIP = ROOT / "src" / "records" / "skip.rs"


def load_judge():
    spec = importlib.util.spec_from_file_location("judge_rocky_public_cli", JUDGE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def public_cli_job():
    text = PRIV_YML.read_text(encoding="utf-8")
    start = text.index("  public-cli:\n")
    match = re.search(r"\n  [a-z0-9-]+:\n", text[start + 1:])
    return text[start:start + 1 + match.start()] if match else text[start:]


def yml_set(job, name):
    match = re.search(name + r" = \{(.*?)\}", job, re.S)
    assert match is not None, "no %s set in the public-cli judge" % name
    return set(ast.literal_eval("{" + match.group(1) + "}"))


class JudgeRockyPublicCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert JUDGE.is_file(), "judge script is missing"
        cls.judge = load_judge()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="judge-rocky-")
        self.addCleanup(self.temp.cleanup)
        self.cells = Path(self.temp.name) / "cells"
        self.cells.mkdir()

    def write_leg(self, rows, evidence=()):
        (self.cells / "results.jsonl").write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
            encoding="utf-8")
        for name, document in evidence:
            (self.cells / name).write_text(json.dumps(document), encoding="utf-8")

    def base_rows(self):
        rows = []
        for cell in sorted(self.judge.NEED):
            if cell in self.judge.ROCKY_F1_CELLS:
                rows.append({"cell": cell, "pass": False,
                             "qualification": "failed",
                             "detail": self.judge.F1_DETAIL})
            elif cell in self.judge.SMOKE_CELLS:
                rows.append({"cell": cell, "pass": False,
                             "qualification": "nonqualifying",
                             "detail": "smoke"})
            elif cell in self.judge.EXPECTED_CELLS:
                rows.append({"cell": cell, "pass": False,
                             "qualification": "expected-failure",
                             "detail": "known"})
            else:
                rows.append({"cell": cell, "pass": True,
                             "qualification": "qualified",
                             "detail": "ok"})
        return rows

    def f1_evidence(self):
        evidence = {key: 0 for key in self.judge.LOSS_COUNTERS}
        evidence.update({
            "skipped": [dict(self.judge.F1_SKIP)],
            "modules_skipped": [],
            "pid_descendant_gaps": 0,
            "gap_classes": {"observation": {"status": "lossy",
                                           "causes": ["skipped"]}},
        })
        return {"schema": "p11scope/observed-profile/v3",
                "capture": {"scope": "system"}, "evidence": evidence}

    def run_judge(self):
        return subprocess.run(
            [sys.executable, "-I", str(JUDGE), str(self.cells)],
            capture_output=True, text=True, timeout=60)

    def test_cell_sets_match_the_uniform_judge(self):
        job = public_cli_job()
        self.assertEqual(self.judge.NEED, yml_set(job, "need"))
        self.assertEqual(self.judge.SMOKE_CELLS, yml_set(job, "smoke_cells"))
        self.assertEqual(self.judge.EXPECTED_CELLS, yml_set(job, "expected_cells"))
        self.assertEqual(self.judge.INTERMITTENT_CELLS,
                         yml_set(job, "intermittent_cells"))
        self.assertEqual(self.judge.ROCKY_F1_CELLS, {"system", "mt-system"})
        self.assertLess(self.judge.ROCKY_F1_CELLS, self.judge.NEED)
        self.assertTrue(self.judge.ROCKY_F1_CELLS.isdisjoint(
            self.judge.SMOKE_CELLS | self.judge.EXPECTED_CELLS
            | self.judge.INTERMITTENT_CELLS))

    def test_f1_strings_match_the_producer_and_oracle(self):
        name = self.judge.F1_SKIP["name"]
        reason = self.judge.F1_SKIP["reason"]
        self.assertEqual(set(self.judge.F1_SKIP), {"name", "reason"})
        for source in (RENDER, SKIP):
            text = source.read_text(encoding="utf-8")
            self.assertIn('"%s"' % name, text, source.name)
            self.assertIn('"%s"' % reason, text, source.name)
        oracle = ORACLE.read_text(encoding="utf-8")
        self.assertIn('"%s"' % self.judge.F1_DETAIL, oracle)
        match = re.search(r"LOSS_COUNTERS = \((.*?)\)", oracle, re.S)
        self.assertIsNotNone(match, "oracle LOSS_COUNTERS not found")
        self.assertEqual(tuple(self.judge.LOSS_COUNTERS),
                         ast.literal_eval("(" + match.group(1) + ")"))

    def test_accepts_the_exact_f1_leg(self):
        self.write_leg(self.base_rows(),
                       [("system.json", self.f1_evidence()),
                        ("mt-system.json", self.f1_evidence())])
        result = self.run_judge()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ROCKY-F1 system ", result.stdout)
        self.assertIn("ROCKY-F1 mt-system ", result.stdout)
        self.assertIn("43 rows ok", result.stdout)

    def test_accepts_an_intermittent_landing(self):
        rows = self.base_rows()
        for row in rows:
            if row["cell"] == "counter-counts-system":
                row.update({"pass": False, "qualification": "expected-failure",
                           "detail": "burst"})
        self.write_leg(rows, [("system.json", self.f1_evidence()),
                              ("mt-system.json", self.f1_evidence())])
        result = self.run_judge()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("INTERMITTENT counter-counts-system", result.stdout)

    def declined(self, rows, evidence, problem):
        self.write_leg(rows, evidence)
        result = self.run_judge()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(problem, result.stderr, result.stdout)

    def test_rejects_an_unexpected_f1_pass(self):
        rows = self.base_rows()
        for row in rows:
            if row["cell"] == "system":
                row.update({"pass": True, "qualification": "qualified", "detail": "ok"})
        self.declined(rows, [("system.json", self.f1_evidence()),
                             ("mt-system.json", self.f1_evidence())],
                      "unexpected pass system")

    def test_rejects_a_wrong_f1_detail(self):
        rows = self.base_rows()
        for row in rows:
            if row["cell"] == "mt-system":
                row["detail"] = "loss or unknown event_loss"
        self.declined(rows, [("system.json", self.f1_evidence()),
                             ("mt-system.json", self.f1_evidence())],
                      "wrong detail for mt-system")

    def test_rejects_missing_f1_evidence(self):
        self.declined(self.base_rows(), [], "missing evidence for system")

    def test_rejects_an_extra_skip(self):
        evidence = self.f1_evidence()
        evidence["evidence"]["skipped"].append(
            {"name": "discovery subject", "reason": "discovery unavailable"})
        self.declined(self.base_rows(),
                      [("system.json", evidence),
                       ("mt-system.json", self.f1_evidence())],
                      "system: skipped is not exactly the F1 row")

    def test_rejects_descendant_gaps(self):
        evidence = self.f1_evidence()
        evidence["evidence"]["pid_descendant_gaps"] = 2
        self.declined(self.base_rows(),
                      [("system.json", evidence),
                       ("mt-system.json", self.f1_evidence())],
                      "system: pid_descendant_gaps is not 0")

    def test_rejects_loss(self):
        evidence = self.f1_evidence()
        evidence["evidence"]["event_loss"] = 1
        self.declined(self.base_rows(),
                      [("system.json", evidence),
                       ("mt-system.json", self.f1_evidence())],
                      "system: loss counter event_loss is not zero")

    def test_rejects_a_non_v3_report(self):
        evidence = self.f1_evidence()
        evidence["schema"] = "p11scope/observed-profile/v2"
        self.declined(self.base_rows(),
                      [("system.json", evidence),
                       ("mt-system.json", self.f1_evidence())],
                      "system: not a v3 profile report")

    def test_rejects_a_missing_cell(self):
        rows = [row for row in self.base_rows() if row["cell"] != "doctor"]
        self.declined(rows, [("system.json", self.f1_evidence()),
                             ("mt-system.json", self.f1_evidence())],
                      "missing cell doctor")

    def test_rejects_an_extra_cell(self):
        rows = self.base_rows()
        rows.append({"cell": "intruder", "pass": True,
                     "qualification": "qualified", "detail": "ok"})
        self.declined(rows, [("system.json", self.f1_evidence()),
                             ("mt-system.json", self.f1_evidence())],
                      "extra cell intruder")

    def test_rejects_a_duplicate_cell(self):
        rows = self.base_rows()
        rows.append(dict(rows[0]))
        self.declined(rows, [("system.json", self.f1_evidence()),
                             ("mt-system.json", self.f1_evidence())],
                      "duplicate cell")

    def test_rejects_a_malformed_row(self):
        (self.cells / "results.jsonl").write_text("not json\n", encoding="utf-8")
        result = self.run_judge()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("line 1", result.stderr)

    def test_rejects_another_failed_cell(self):
        rows = self.base_rows()
        for row in rows:
            if row["cell"] == "run-short":
                row.update({"pass": False, "qualification": "failed",
                           "detail": "straddle"})
        self.declined(rows, [("system.json", self.f1_evidence()),
                             ("mt-system.json", self.f1_evidence())],
                      "failed cell run-short")

    def test_rejects_a_missing_expected_failure(self):
        rows = self.base_rows()
        for row in rows:
            if row["cell"] == "profile-cgroup":
                row.update({"pass": True, "qualification": "qualified", "detail": "ok"})
        self.declined(rows, [("system.json", self.f1_evidence()),
                             ("mt-system.json", self.f1_evidence())],
                      "missing expected profile-cgroup")

    def test_rejects_a_missing_smoke_row(self):
        rows = [row for row in self.base_rows() if row["cell"] != "trace-pid"]
        self.declined(rows, [("system.json", self.f1_evidence()),
                             ("mt-system.json", self.f1_evidence())],
                      "missing smoke trace-pid")

    def test_rejects_a_bad_intermittent_row(self):
        rows = self.base_rows()
        for row in rows:
            if row["cell"] == "select-endpoint-system":
                row.update({"pass": False, "qualification": "failed",
                           "detail": "broken"})
        self.declined(rows, [("system.json", self.f1_evidence()),
                             ("mt-system.json", self.f1_evidence())],
                      "failed cell select-endpoint-system")

    def test_rejects_bad_usage(self):
        for argv in ([], ["a", "b"]):
            with self.subTest(argv=argv):
                result = subprocess.run(
                    [sys.executable, "-I", str(JUDGE), *argv],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("usage", result.stderr)
        result = subprocess.run(
            [sys.executable, "-I", str(JUDGE),
             str(self.cells / "absent")],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("cells dir not found", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
