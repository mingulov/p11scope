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
        script = (". scripts/lib.sh; "
                  "kill() { [ \"$1\" != -0 ] || return 0; command kill \"$@\"; }; "
                  "observer_control_self_test t")
        run = shell(script)
        self.assertEqual(run.returncode, 0, run.stderr)


CELL = "set -eu; . scripts/cell-lib.sh; . scripts/lib.sh; "


class ContainerCells(unittest.TestCase):
    def test_keep_names_only_what_this_run_made(self):
        cell = CELL + ("KEEP=1; keep_message() { echo KEPT; }; cleanup_owned() { echo REMOVED; }; "
                       "{owned}; trap container_cleanup EXIT; exit 77")
        refused = shell(cell.replace("{owned}", ":"))
        self.assertEqual((refused.returncode, refused.stdout), (77, ""), refused.stderr)
        made = shell(cell.replace("{owned}", "OWNED=1"))
        self.assertEqual((made.returncode, made.stdout), (77, "KEPT\n"), made.stderr)


    def test_a_failing_sudo_is_not_an_absent_file(self):
        with tempfile.TemporaryDirectory() as work:
            upper = Path(work) / "upper"
            upper.mkdir()
            sudo = Path(work) / "sudo"
            sudo.write_text('#!/bin/sh\n[ -z "${SUDO_BROKEN-}" ] || exit 1\nshift\nexec "$@"\n')
            sudo.chmod(0o755)
            env = {"PATH": f"{work}:{os.environ['PATH']}"}
            look = CELL + (f"cell_label() {{ echo t; }}; PROVIDER_PATH=/p.so; "
                           f"if upper_has {shlex.quote(str(upper))}; then echo there; else echo absent; fi")
            self.assertEqual(shell(look, env=env).stdout, "absent\n")
            (upper / "p.so").touch()
            self.assertEqual(shell(look, env=env).stdout, "there\n")
            broken = shell(look, env=dict(env, SUDO_BROKEN="1"))
            self.assertNotEqual(broken.returncode, 0, broken.stdout)
            self.assertNotIn("absent", broken.stdout)


if __name__ == "__main__":
    unittest.main()
