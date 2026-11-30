#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Timeout cleanup must SIGKILL the group even when the leader exits first.

run_command sent SIGKILL only if the leader was still alive after the grace
wait, so SIGTERM-ignoring grandchildren that outlived a dead leader survived
and could burn CPU on shared/quiet hosts.
"""
import os
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from _loader import load_path

SCRIPT = ROOT / "scripts/check-bpf-noninterference.py"


class SigkillTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "the noninterference driver is missing")
        self.driver = load_path(SCRIPT)
        self.temp = tempfile.TemporaryDirectory(prefix="ni-sigkill-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.evidence = self.work / "evidence"
        self.evidence.mkdir()
        self.leader = self.work / "leader.sh"
        self.leader.write_text(
            '#!/bin/sh\n'
            'sh -c \'trap "" TERM; exec sleep 30\' &\n'
            'echo $! > "$1"\n'
            'exec sleep 30\n')
        self.leader.chmod(0o700)
        self.child_pid_file = self.work / "child.pid"

    def tearDown(self):
        # Fail-closed cleanup: never leave a sleeper behind on red or green.
        if self.child_pid_file.is_file():
            try:
                pid = int(self.child_pid_file.read_text().strip())
            except ValueError:
                return
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    def grandchild(self):
        pid = int(self.child_pid_file.read_text().strip())
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return pid, False
        try:
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            return pid, False
        return pid, cmdline == b"sleep\x0030\x00"

    def test_timeout_kills_term_ignoring_grandchild(self):
        """Killing test: a TERM-ignoring orphan must not survive timeout."""
        with self.assertRaises(self.driver.CheckError):
            self.driver.run_command(
                [str(self.leader), str(self.child_pid_file)],
                cwd=ROOT, env=dict(os.environ), evidence=self.evidence,
                label="sigkill", timeout=1)
        time.sleep(0.2)
        self.assertTrue(self.child_pid_file.is_file(), "leader never spawned")
        pid, alive = self.grandchild()
        self.assertFalse(
            alive, f"grandchild {pid} survived timeout cleanup (no SIGKILL)")

    def test_timeout_still_reports_timed_out(self):
        """Healthy twin: the timeout verdict still names timed_out."""
        with self.assertRaises(self.driver.CheckError) as raised:
            self.driver.run_command(
                [str(self.leader), str(self.child_pid_file)],
                cwd=ROOT, env=dict(os.environ), evidence=self.evidence,
                label="sigkill-report", timeout=1)
        self.assertIn("timed_out=True", str(raised.exception))

    def test_timeout_without_orphans_still_reports(self):
        """Empty-group twin: a lone leader timeout stays a CheckError."""
        with self.assertRaises(self.driver.CheckError) as raised:
            self.driver.run_command(
                ["sleep", "30"], cwd=ROOT, env=dict(os.environ),
                evidence=self.evidence, label="sigkill-lone", timeout=1)
        self.assertIn("timed_out=True", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
