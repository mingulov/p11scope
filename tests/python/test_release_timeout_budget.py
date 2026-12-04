#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The release-build timeout guarantee, stated honestly and asserted.

Each release-build stage runs under its own coreutils timeout so a hung
stage ends as a typed refusal instead of a silent job timeout. That
promise only holds if the worst case still fits the job: the stage
budgets plus the kill-after allowance plus the healthy-setup and
failure-path-upload allowances must sum below the job cap with a stated
margin. This test parses the budgets from scripts/ci/release-build-step.sh
and the caps from the two package jobs, and asserts the margin per job.

Terms (all whole seconds):
  stages: the four release_step_timeout defaults (build 3600,
    export-source 600, release-notices 900, package-release 900).
  kill: the worst single --kill-after. Stages exit the step at the
    first failure, so only one stage's TERM-to-KILL grace can ever
    trigger per run; the test takes the max and the comment in the
    step script says the same.
  setup: healthy setup plus variance (1200). Green setup measured
    110s (upgrade-cells 47240780467) and 165s (package-preview
    46185205462); every setup step also carries its own hang cap
    that fails the job loudly, so this allowance only covers setup
    that SUCCEEDS. Slow-but-healthy setup past it eats the margin
    gracefully; a setup hang never goes silent.
  post: failure-path summary retain plus artifact upload (300).
    Green uploads measured 3s; the allowance covers the failure
    path, when the typed refusal must still land.
  margin: job cap minus all of the above; must clear MIN_MARGIN
    (600) per package job.

The guarantee, precisely: whenever setup succeeds within its
allowance, the private step's typed refusal (or success) lands with
at least MIN_MARGIN seconds of job time to spare -- no silent runner
cancel can preempt it. The test pins no exact budgets: a budget may
move with review as long as the margin holds; mutants prove a budget
or kill-after that eats the margin, and a lowered cap, all fail.
"""
import re
import shutil
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
STEP = ROOT / "scripts/ci/release-build-step.sh"

SETUP_ALLOWANCE = 1200
POST_ALLOWANCE = 300
REPORT_ALLOWANCE = 60
MIN_MARGIN = 600

PACKAGE_JOBS = (
    (ROOT / ".github/workflows/upgrade-cells.yml", "package-v072"),
    (ROOT / ".github/workflows/package-preview.yml", "package"),
)

BUDGET_PATTERN = re.compile(
    r"release_step_timeout\s+P11SCOPE_RELEASE_STEP_TIMEOUT_([A-Z]+)\s*\\\n"
    r"\s*\"\$\{P11SCOPE_RELEASE_STEP_TIMEOUT_[A-Z]+-\}\"\s+(\d+)\)"
)
KILL_AFTER_PATTERN = re.compile(r"--kill-after=(\d+)s")


def stage_budgets(text):
    """(name -> budget) from the release_step_timeout call sites."""
    found = {}
    for match in BUDGET_PATTERN.finditer(text):
        name, default = match.group(1), int(match.group(2))
        if name in found:
            raise ValueError(f"duplicate stage budget: {name}")
        found[name] = default
    if set(found) != {"BUILD", "EXPORT", "NOTICES", "PACKAGE"}:
        raise ValueError(f"stage set drifted: {sorted(found)}")
    return found


def worst_kill_after(text):
    """The worst single TERM-to-KILL grace in the step script."""
    graces = [int(match.group(1))
              for match in KILL_AFTER_PATTERN.finditer(text)]
    if not graces:
        raise ValueError("no --kill-after in the step script")
    return max(graces)


def job_cap_seconds(workflow, job):
    """The job's explicit timeout-minutes in seconds.

    The cap must be explicit in the workflow: the guarantee may not
    lean on the hosted runner's default.
    """
    document = yaml.safe_load(workflow.read_text())
    jobs = (document or {}).get("jobs", {})
    if job not in jobs:
        raise ValueError(f"{workflow.name}: job {job!r} is gone")
    cap = jobs[job].get("timeout-minutes")
    if not isinstance(cap, int) or cap <= 0:
        raise ValueError(
            f"{workflow.name}:{job} needs an explicit timeout-minutes")
    return cap * 60


def margin_seconds(step_text, cap):
    """Job cap minus the worst accounted case."""
    budgets = stage_budgets(step_text)
    return (cap - sum(budgets.values()) - worst_kill_after(step_text)
            - REPORT_ALLOWANCE - SETUP_ALLOWANCE - POST_ALLOWANCE)


class TimeoutBudgetTests(unittest.TestCase):
    def test_stage_budgets_sum_below_each_package_cap(self):
        step_text = STEP.read_text()
        budgets = stage_budgets(step_text)
        kill = worst_kill_after(step_text)
        for workflow, job in PACKAGE_JOBS:
            with self.subTest(job=job):
                cap = job_cap_seconds(workflow, job)
                margin = margin_seconds(step_text, cap)
                self.assertGreaterEqual(
                    margin, MIN_MARGIN,
                    f"{job}: cap {cap}s covers stages "
                    f"{sum(budgets.values())}s + kill {kill}s + report "
                    f"{REPORT_ALLOWANCE}s + setup {SETUP_ALLOWANCE}s + "
                    f"post {POST_ALLOWANCE}s with margin {margin}s, "
                    f"want >= {MIN_MARGIN}s")

    def assert_margin_fails(self, label, step_text, workflow, job):
        with self.assertRaises(AssertionError, msg=label):
            margin = margin_seconds(step_text, job_cap_seconds(workflow, job))
            self.assertGreaterEqual(margin, MIN_MARGIN)

    def test_mutant_build_budget_eats_the_margin(self):
        step_text = STEP.read_text()
        anchor = '"${P11SCOPE_RELEASE_STEP_TIMEOUT_BUILD-}" 3600)'
        self.assertEqual(step_text.count(anchor), 1, "budget anchor drifted")
        mutated = step_text.replace(
            anchor, '"${P11SCOPE_RELEASE_STEP_TIMEOUT_BUILD-}" 5000)', 1)
        workflow, job = PACKAGE_JOBS[0]
        self.assert_margin_fails("raised build budget accepted",
                                 mutated, workflow, job)

    def test_mutant_kill_after_eats_the_margin(self):
        step_text = STEP.read_text()
        self.assertEqual(step_text.count("--kill-after=120s"), 4,
                         "kill-after anchor drifted")
        mutated = step_text.replace("--kill-after=120s",
                                    "--kill-after=1200s")
        workflow, job = PACKAGE_JOBS[0]
        self.assert_margin_fails("raised kill-after accepted",
                                 mutated, workflow, job)

    def write_temp_workflow(self, document):
        directory = tempfile.mkdtemp(prefix="timeout-budget-")
        self.addCleanup(shutil.rmtree, directory, True)
        path = Path(directory) / "workflow.yml"
        path.write_text(yaml.dump(document, sort_keys=False))
        return path

    def test_mutant_lowered_cap_eats_the_margin(self):
        workflow, job = PACKAGE_JOBS[0]
        document = yaml.safe_load(workflow.read_text())
        document["jobs"][job]["timeout-minutes"] = 90
        lowered = self.write_temp_workflow(document)
        self.assert_margin_fails("lowered cap accepted",
                                 STEP.read_text(), lowered, job)

    def test_mutant_missing_cap_refuses(self):
        workflow, job = PACKAGE_JOBS[1]
        document = yaml.safe_load(workflow.read_text())
        del document["jobs"][job]["timeout-minutes"]
        lowered = self.write_temp_workflow(document)
        with self.assertRaises(ValueError):
            job_cap_seconds(lowered, job)


if __name__ == "__main__":
    unittest.main()
