#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Workflow shell contract: piped checking steps fail closed.

A bare `checking-command ... | tee evidence` (or `| grep` verdict)
reports the *last* command's status unless the step sets `pipefail`,
so a failing checker behind a passing tee/grep greens the step. The
lint fmt gate passed exactly this way when rustfmt crashed. Every
workflow step that pipes `fmt` or that pipes evidence through `tee`
must therefore set pipefail in its own body (template-independent:
explicit `shell: bash` steps and default-shell steps spell it
differently across runner versions, so the body carries it).

Run: python3 -I tests/python/test_workflow_shell_contract.py -v
"""

import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"

SET_PIPEFAIL = re.compile(r"^\s*set\s+[^\n#]*\bpipefail\b")
FMT_WORD = re.compile(r"\bfmt\b")

# Fake `cargo` for the fmt-step verdict tests: dispatches on
# P11_FMT_SHAPE. The diff and crash shapes reproduce the c6 lint
# log (diff output followed by `memory allocation ... failed`
# with the step still exiting 0).
FAKE_CARGO = """#!/bin/sh
case "$P11_FMT_SHAPE" in
    clean) exit 0 ;;
    diff) printf '%s\\n' 'Diff in src/foo.rs at line 1:' '-fn old() {}' '+fn new() {}'; exit 0 ;;
    crash) echo 'memory allocation of 23341420440 bytes failed'; exit 0 ;;
    dirty) echo 'Diff in src/foo.rs at line 1:'; exit 1 ;;
    silent-nonzero) exit 3 ;;
    *) echo "unknown shape $P11_FMT_SHAPE" >&2; exit 99 ;;
esac
"""

# Bash modes the real step text must refuse/accept under: plain
# bash (the step carries its own verdict) and the GitHub runner
# options (template -e plus pipefail).
BASH_MODES = (
    ("plain", ["bash"]),
    ("runner", ["bash", "--noprofile", "--norc", "-eo", "pipefail"]),
)


def code_text(body):
    """Step body with backslash continuations joined and full-line
    comments removed (a comment mentioning a pipe sets nothing)."""
    joined = re.sub(r"\\\n", " ", body)
    return "\n".join(
        line for line in joined.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )


def sets_pipefail(body):
    return any(SET_PIPEFAIL.match(line) for line in code_text(body).splitlines())


def pipes_tee(body):
    return "| tee" in code_text(body)


def pipes_fmt(body):
    return any(
        FMT_WORD.search(line) and ("| tee" in line or "| grep" in line)
        for line in code_text(body).splitlines()
    )


def iter_run_steps():
    for workflow in sorted(WORKFLOWS.glob("*.yml")):
        document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        for job, spec in (document.get("jobs") or {}).items():
            for index, step in enumerate(spec.get("steps") or []):
                if isinstance(step, dict) and isinstance(step.get("run"), str):
                    yield workflow.name, job, index, step


class WorkflowShellContractTests(unittest.TestCase):
    def test_every_piped_fmt_step_sets_pipefail(self):
        bad = [
            f"{name}:{job} step{index}"
            for name, job, index, step in iter_run_steps()
            if pipes_fmt(step["run"]) and not sets_pipefail(step["run"])
        ]
        self.assertEqual(bad, [])

    def test_every_tee_step_sets_pipefail(self):
        bad = [
            f"{name}:{job} step{index}"
            for name, job, index, step in iter_run_steps()
            if pipes_tee(step["run"]) and not sets_pipefail(step["run"])
        ]
        self.assertEqual(bad, [])

    def test_piped_fmt_without_pipefail_is_refused(self):
        good = "set -o pipefail\ncargo +1.101.0 fmt --all -- --check 2>&1 | tee fmt.log\n"
        bad = "cargo +1.101.0 fmt --all -- --check 2>&1 | tee fmt.log\n"
        commented = "# set -o pipefail\ncargo +1.101.0 fmt --all -- --check 2>&1 | tee fmt.log\n"
        self.assertTrue(pipes_fmt(good) and sets_pipefail(good))
        self.assertTrue(pipes_fmt(bad) and not sets_pipefail(bad))
        self.assertTrue(pipes_fmt(commented) and not sets_pipefail(commented))

    def test_tee_without_pipefail_is_refused(self):
        good = "set -euo pipefail\n./drive.sh out 2>&1 | tee table.txt\n"
        bad = "./drive.sh out 2>&1 | tee table.txt\n"
        self.assertTrue(pipes_tee(good) and sets_pipefail(good))
        self.assertTrue(pipes_tee(bad) and not sets_pipefail(bad))

    def test_commented_pipe_is_not_a_step(self):
        prose = "# driver ... 2>&1 | tee table.txt\ntest -s table.txt\n"
        self.assertFalse(pipes_tee(prose))
        self.assertFalse(pipes_fmt(prose))


def fmt_step_text():
    """The real lint fmt step body from ci.yml (not a copy): the one
    run step piping `fmt --all -- --check` through tee. Exactly one
    must exist; zero or two is a test failure, never a pass."""
    found = [
        (name, job, index, step["run"])
        for name, job, index, step in iter_run_steps()
        if name == "ci.yml" and "fmt --all -- --check" in step["run"]
    ]
    if len(found) != 1:
        raise AssertionError(
            "expected exactly one fmt step in ci.yml, found %d: %s"
            % (len(found), [(name, job, index) for name, job, index, _ in found]))
    return found[0][3]


def run_step_text(text, shape):
    """Execute step `text` with the fake cargo under each bash mode;
    returns {mode: CompletedProcess}. The sandbox provides the
    `.release-rust-version` file the step cats, a first-on-PATH fake
    `cargo`, and RUNNER_TEMP."""
    results = {}
    version = (ROOT / ".release-rust-version").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        (tmp / ".release-rust-version").write_text(version, encoding="utf-8")
        fake = tmp / "fakebin" / "cargo"
        fake.parent.mkdir()
        fake.write_text(FAKE_CARGO, encoding="utf-8")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        step = tmp / "step.sh"
        step.write_text(text, encoding="utf-8")
        env = dict(os.environ)
        env["PATH"] = str(fake.parent) + os.pathsep + env.get("PATH", "")
        env["RUNNER_TEMP"] = str(tmp)
        env["P11_FMT_SHAPE"] = shape
        for mode, argv in BASH_MODES:
            results[mode] = subprocess.run(
                [*argv, str(step)], capture_output=True, text=True,
                cwd=tmp, env=env, timeout=30)
    return results


class FmtStepVerdictTests(unittest.TestCase):
    def assert_shape(self, shape, want):
        text = fmt_step_text()
        for mode, proc in run_step_text(text, shape).items():
            if want == 0:
                self.assertEqual(
                    proc.returncode, 0,
                    "%s %s should pass: rc=%d out=%r err=%r" % (
                        shape, mode, proc.returncode, proc.stdout, proc.stderr))
            else:
                self.assertNotEqual(
                    proc.returncode, 0,
                    "%s %s should refuse but exited 0: out=%r err=%r" % (
                        shape, mode, proc.stdout, proc.stderr))

    def test_fmt_step_clean_passes(self):
        self.assert_shape("clean", 0)

    def test_fmt_step_diff_with_exit_zero_is_refused(self):
        # The c6 status-loss shape: rustfmt printed a diff yet the
        # step exited 0. The output guard (not the exit status)
        # carries this verdict.
        self.assert_shape("diff", 1)

    def test_fmt_step_crash_with_exit_zero_is_refused(self):
        # The c6 abort shape: the crash marker with exit 0.
        self.assert_shape("crash", 1)

    def test_fmt_step_dirty_is_refused(self):
        # Ordinary dirty formatting: diff plus nonzero status.
        self.assert_shape("dirty", 1)

    def test_fmt_step_silent_nonzero_is_refused(self):
        # A checker that dies quietly (signal, abort without a
        # marker): only the captured exit status carries this.
        self.assert_shape("silent-nonzero", 1)


if __name__ == "__main__":
    unittest.main()
