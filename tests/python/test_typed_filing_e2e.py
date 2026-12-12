# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Typed filing run binding, end to end.

The real oracle mints the trace-cgroup known-failure record (writing
the run-bound sidecar), the real extracted emit_judged files the
wrapper row, and the real check-cell-results.py judges row plus
sidecar. The wrapper row must carry the run id the sidecar binds:
a dropped or mismatched run id is rejected as unbound, never
authenticated.
"""

import json
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_public_cli_breadth as breadth
import test_public_cli_qualifier as qualifier

ORACLE = ROOT / "scripts/public-cli-oracle.py"
CHECKER = ROOT / "scripts/ci/check-cell-results.py"
RUNNER = "cell:scripts/qualify-public-cli.sh"


class TypedFilingRunBindingTests(unittest.TestCase):
    """Oracle -> wrapper emission -> check-cell-results, all real."""

    CELL = "trace-cgroup"
    RUN_ID = "e2e-run-1"

    def honest_inputs(self, tmp):
        """The honest one-child PARTIAL fork shape as CLI files."""
        report, ledger, receipt = breadth.inputs(
            metrics=False, scope="cgroup", cell=self.CELL)
        fixture = breadth.MetricsCgroupForkPinTests()
        fixture.disclose_fork(report, ledger)
        stream = qualifier.TraceForkQualificationContractTests.fork_stream()
        paths = {}
        paths["report"] = tmp / "report"
        paths["report"].write_text(stream, encoding="utf-8")
        paths["ledger"] = tmp / "ledger"
        paths["ledger"].write_text("\n".join(ledger) + "\n",
                                   encoding="utf-8")
        paths["receipt"] = tmp / "receipt"
        paths["receipt"].write_text(json.dumps(receipt), encoding="utf-8")
        return paths

    def run_oracle(self, tmp, paths):
        """The real oracle CLI, minting the sidecar for this run."""
        sidecar = tmp / f"{self.CELL}.typed-failure.json"
        args = [sys.executable, "-I", str(ORACLE), "--cell", self.CELL,
                *sum((["--" + key, str(path)]
                      for key, path in paths.items()), []),
                "--known-failing-sidecar", str(sidecar),
                "--run-id", self.RUN_ID]
        proc = subprocess.run(args, capture_output=True, text=True,
                              timeout=60)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        row = json.loads(proc.stdout)
        self.assertEqual(row["qualification"], "expected-failure")
        self.assertIn("KNOWN-FAILING (KI-33)", row["detail"])
        envelope = json.loads(sidecar.read_text(encoding="utf-8"))
        self.assertEqual(envelope["cell"], self.CELL)
        self.assertEqual(envelope["run_id"], self.RUN_ID)
        self.assertEqual(
            envelope["signature"]["branch"],
            "trace_cgroup_fork_exact_counts")
        return row

    def emit(self, tmp, oracle_row):
        """The real extracted emit_judged over the oracle row."""
        command = (f"emit_judged {self.CELL} 1 "
                   + shlex.quote(json.dumps(oracle_row)))
        proc = qualifier.run_shell(command, cwd=tmp)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        row = json.loads((tmp / "results.jsonl").read_text(
            encoding="utf-8"))
        self.assertEqual(row["qualification"], "expected-failure")
        self.assertFalse(row["pass"])
        return row

    def check(self, tmp):
        """The real checker CLI over the emitted row and sidecar."""
        return subprocess.run(
            [sys.executable, "-I", str(CHECKER),
             str(tmp / "results.jsonl"),
             "--expected-failure", self.CELL,
             "--known-failing-results", str(tmp / "known-failing.json"),
             "--known-failing-runner", RUNNER,
             "--known-failing-host", "github"],
            capture_output=True, text=True, timeout=120)

    def test_green_typed_filing_passes_the_checker(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            oracle_row = self.run_oracle(tmp, self.honest_inputs(tmp))
            row = self.emit(tmp, oracle_row)
            self.assertEqual(row.get("run_id"), self.RUN_ID)
            judged = self.check(tmp)
        self.assertEqual(judged.returncode, 0,
                         judged.stdout + judged.stderr)

    def test_dropped_run_id_rejected_as_unbound(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            oracle_row = self.run_oracle(tmp, self.honest_inputs(tmp))
            row = self.emit(tmp, oracle_row)
            row.pop("run_id", None)
            (tmp / "results.jsonl").write_text(
                json.dumps(row) + "\n", encoding="utf-8")
            judged = self.check(tmp)
        self.assertEqual(judged.returncode, 1,
                         judged.stdout + judged.stderr)
        self.assertIn("not bound to this run", judged.stderr)

    def test_mismatched_run_id_rejected_as_unbound(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            oracle_row = self.run_oracle(tmp, self.honest_inputs(tmp))
            row = self.emit(tmp, oracle_row)
            row["run_id"] = "stale-run"
            (tmp / "results.jsonl").write_text(
                json.dumps(row) + "\n", encoding="utf-8")
            judged = self.check(tmp)
        self.assertEqual(judged.returncode, 1,
                         judged.stdout + judged.stderr)
        self.assertIn("not bound to this run", judged.stderr)


if __name__ == "__main__":
    unittest.main()
