#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""The parts that the gate scripts share, run for real without root."""
import fcntl
import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def shell(script, shell_name="sh", env=None, timeout=60):
    return subprocess.run([shell_name, "-c", script], cwd=ROOT, text=True,
                          capture_output=True, timeout=timeout,
                          env=dict(os.environ, **(env or {})))


class PrivilegedLock(unittest.TestCase):
    def test_only_a_holder_among_the_parents_counts(self):
        with tempfile.TemporaryDirectory() as work:
            lock = Path(work) / "lock"
            lock.touch()
            check = f". scripts/lib.sh; privileged_lock_held {shlex.quote(str(lock))}"
            self.assertEqual(shell(check).returncode, 1, "nobody holds it")
            with lock.open() as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                self.assertEqual(shell(check).returncode, 0, "this process is the parent")
            stranger = subprocess.Popen(
                ["flock", str(lock), "sh", "-c", "echo held; read x"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            try:
                self.assertEqual(stranger.stdout.readline(), "held\n")
                self.assertEqual(shell(check).returncode, 1, "a stranger holds it")
            finally:
                stranger.communicate("\n", timeout=20)
            self.assertEqual(shell(check.replace(str(lock), str(lock) + ".none")).returncode, 1)

class ObserverSignals(unittest.TestCase):
    def test_self_test_passes_where_pid_1_is_the_callers(self):
        # A container may run PID 1 as the caller: signal 0 to it succeeds.
        script = ("KEYOPS_NAME=t; . scripts/lib.sh; . scripts/ci/key-operations-lib.sh; "
                  "kill() { [ \"$1\" != -0 ] || return 0; command kill \"$@\"; }; "
                  "self_test_units")
        run = shell(script)
        self.assertEqual(run.returncode, 0, run.stderr)


if __name__ == "__main__":
    unittest.main()
