#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""exec_churn fork failures refuse loudly, in the fixture and the analyzer.

The fixture's own contract is "1 ledger or fork failure", and the
bench analyzer judges the SUMMARY: a fork failure must exit 1, count
itself in SUMMARY as fork_fail, and fail check_churn. Otherwise ticks
die silently while execs/rate/exec_fail still pass.
"""
import importlib.util
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CHURN_SRC = ROOT / "scripts/fixtures/exec_churn.c"
STATS = ROOT / "scripts/bench-inventory-native-stats.py"

NEEDS_GCC = shutil.which("gcc") is not None


def load_stats():
    spec = importlib.util.spec_from_file_location(
        "bench_inventory_native_stats_churn", str(STATS))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def no_fork_allowed():
    # The child is already the uid's one process: every fork fails EAGAIN.
    resource.setrlimit(resource.RLIMIT_NPROC, (1, 1))


class ChurnForkFailTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(CHURN_SRC.is_file(), "exec_churn.c is missing")
        self.assertTrue(STATS.is_file(), "bench stats module is missing")
        self.stats = load_stats()
        self.temp = tempfile.TemporaryDirectory(prefix="churn-forkfail-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def summary(self, **overrides):
        fields = {"execs": "200", "achieved_rate": "200.0", "exec_fail": "0",
                  "fork_fail": "0"}
        fields.update(overrides)
        return fields

    def test_analyzer_refuses_fork_failures(self):
        reasons = []
        self.stats.check_churn(
            self.summary(fork_fail="3"), 200, "sample",
            {"churn_floor": 0.9}, reasons)
        self.assertTrue(any("fork" in reason for reason in reasons), reasons)

    def test_analyzer_accepts_a_clean_summary(self):
        reasons = []
        self.stats.check_churn(
            self.summary(), 200, "sample", {"churn_floor": 0.9}, reasons)
        self.assertEqual(reasons, [])

    def test_analyzer_refuses_a_summary_without_fork_fail(self):
        fields = self.summary()
        del fields["fork_fail"]
        reasons = []
        self.stats.check_churn(
            fields, 200, "sample", {"churn_floor": 0.9}, reasons)
        self.assertTrue(any("malformed" in reason for reason in reasons),
                        reasons)

    @unittest.skipUnless(NEEDS_GCC, "exec_churn fork test needs gcc")
    def test_fork_failure_exits_1_and_counts_itself(self):
        binary = self.work / "exec_churn"
        ledger = self.work / "churn.ledger"
        compiled = subprocess.run(
            ["gcc", "-O1", "-Wall", "-Wextra", "-Werror",
             "-o", str(binary), str(CHURN_SRC)],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        proc = subprocess.run(
            [str(binary), "200", "1", "0", str(ledger)],
            capture_output=True, text=True, timeout=120,
            stdin=subprocess.DEVNULL, preexec_fn=no_fork_allowed)
        self.assertEqual(proc.returncode, 1,
                         f"rc={proc.returncode}: {proc.stderr[-500:]}")
        summary = None
        for line in ledger.read_text().splitlines():
            if line.startswith("SUMMARY "):
                summary = dict(part.split("=", 1) for part in line.split()[1:])
        self.assertIsNotNone(summary, "no SUMMARY after fork failure")
        self.assertGreaterEqual(int(summary["fork_fail"]), 1, summary)


if __name__ == "__main__":
    unittest.main()
