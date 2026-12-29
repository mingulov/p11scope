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


class ContainerCaptures(unittest.TestCase):
    """The observer of a container cell runs under sudo, which forwards no
    signal that comes from its own process group. The stand-in does the same."""

    def run_cell(self, ending, observer_on_term="exit 0", before=""):
        with tempfile.TemporaryDirectory() as raw:
            work = Path(raw)
            (work / "sudo").write_text(
                '#!/bin/sh\nshift\n[ "$1" != kill ] || exec "$@"\n'
                'trap : TERM\n"$@" &\nchild=$!\n'
                'while kill -0 "$child" 2>/dev/null; do wait "$child"; done\n')
            (work / "p11scope").write_text(
                f'#!/bin/sh\ntrap "echo TERM >>{work}/signals; {observer_on_term}" TERM\n'
                f'echo $$ >{work}/observer.pid\nwhile :; do sleep 0.05; done\n')
            for name in ("sudo", "p11scope"):
                (work / name).chmod(0o755)
            script = (CELL + f"OBSERVER={work}/p11scope; WORK={work}; CAPTURE_STOP_TICKS=10; "
                      "cleanup_owned() { :; }; cleanup() { container_cleanup; }; "
                      f". scripts/cleanup-traps.sh; {before}"
                      f"start_profile c /cg 60 {work}/o.json; "
                      f"while [ ! -s {work}/observer.pid ]; do sleep 0.05; done; {ending}")
            pid = None
            try:
                run = shell(script, env={"PATH": f"{work}:{os.environ['PATH']}"})
                pid = int((work / "observer.pid").read_text())
                try:
                    state = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1][0]
                except OSError:
                    state = "gone"
                signals = (work / "signals").read_text() if (work / "signals").exists() else ""
                return run, state in ("gone", "Z", "X"), signals
            finally:
                if pid and Path(f"/proc/{pid}/cmdline").exists() and str(work).encode() in (
                        Path(f"/proc/{pid}/cmdline").read_bytes()):
                    os.kill(pid, 9)

    def test_a_failure_ends_the_observer_with_one_signal(self):
        run, ended, signals = self.run_cell("exit 1")
        self.assertEqual((run.returncode, ended, signals), (1, True, "TERM\n"), run.stderr)

    def test_a_signal_ends_the_observer(self):
        run, ended, signals = self.run_cell("kill -TERM $$; sleep 1")
        self.assertEqual((run.returncode, ended, signals), (143, True, "TERM\n"), run.stderr)

    def test_an_observer_that_stays_is_killed(self):
        run, ended, signals = self.run_cell("exit 1", observer_on_term=":")
        self.assertEqual((run.returncode, ended, signals), (1, True, "TERM\n"), run.stderr)

    def test_a_process_that_is_not_the_scripts_child_is_left_alone(self):
        # A finished capture's number may belong to somebody else by now.
        stranger = subprocess.Popen(["sleep", "60"])
        try:
            run, ended, _ = self.run_cell(f'CAPTURE_PIDS="$CAPTURE_PIDS {stranger.pid}"; exit 1')
            self.assertEqual((run.returncode, ended, stranger.poll()), (1, True, None), run.stderr)
        finally:
            stranger.kill()
            stranger.wait()


class PrivateToken(unittest.TestCase):
    def test_an_empty_token_directory_and_its_configuration(self):
        with tempfile.TemporaryDirectory() as work:
            conf, tokens = Path(work) / "softhsm2.conf", Path(work) / "tokens"
            setup = (f"set -eu; . scripts/lib.sh; softhsm_private_conf {shlex.quote(str(conf))} "
                     f"{shlex.quote(str(tokens))}")
            # The tokens an earlier run left in its own folder go.
            first = shell(setup)
            self.assertEqual(first.returncode, 0, first.stderr)
            (tokens / "stale").touch()
            run = shell(f"{setup}; echo \"$SOFTHSM2_CONF\"; env | grep -c ^SOFTHSM2_CONF=")
            self.assertEqual((run.returncode, run.stdout), (0, f"{conf}\n1\n"), run.stderr)
            self.assertEqual(list(tokens.iterdir()), [])
            self.assertIn(f"directories.tokendir = {tokens}\n", conf.read_text())
            # A folder these scripts did not make is kept, with what is in it.
            theirs = Path(work) / "theirs"
            theirs.mkdir()
            (theirs / "keep").touch()
            kept = shell(f". scripts/lib.sh; softhsm_private_conf {shlex.quote(str(conf))} "
                         f"{shlex.quote(str(theirs))}")
            self.assertNotEqual(kept.returncode, 0)
            self.assertTrue((theirs / "keep").exists())
            refused = shell(". scripts/lib.sh; softhsm_private_conf '' ''")
            self.assertNotEqual(refused.returncode, 0)


if __name__ == "__main__":
    unittest.main()
