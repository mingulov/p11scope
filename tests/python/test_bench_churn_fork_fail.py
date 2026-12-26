#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""exec_churn fork failures refuse loudly.

The fixture's own contract is "1 ledger or fork failure": a fork failure
must exit 1 and count itself in SUMMARY as fork_fail. Otherwise ticks die
silently while the other SUMMARY fields still look healthy.
"""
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

NEEDS_GCC = shutil.which("gcc") is not None


def no_fork_allowed():
    # The child is already the uid's one process: every fork fails EAGAIN.
    resource.setrlimit(resource.RLIMIT_NPROC, (1, 1))


class ChurnForkFailTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(CHURN_SRC.is_file(), "exec_churn.c is missing")
        self.temp = tempfile.TemporaryDirectory(prefix="churn-forkfail-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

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
