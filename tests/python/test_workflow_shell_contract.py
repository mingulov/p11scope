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

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"

SET_PIPEFAIL = re.compile(r"^\s*set\s+[^\n#]*\bpipefail\b")
FMT_WORD = re.compile(r"\bfmt\b")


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
        good = "set -o pipefail\ncargo +1.99.1 fmt --all -- --check 2>&1 | tee fmt.log\n"
        bad = "cargo +1.99.1 fmt --all -- --check 2>&1 | tee fmt.log\n"
        commented = "# set -o pipefail\ncargo +1.99.1 fmt --all -- --check 2>&1 | tee fmt.log\n"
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


if __name__ == "__main__":
    unittest.main()
