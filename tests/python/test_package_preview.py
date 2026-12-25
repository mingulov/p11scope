#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Package-only orchestration at the real helper and extracted shell seams."""

import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "scripts/check-package-preview-ci.py"
WORKFLOW = ROOT / ".github/workflows/package-preview.yml"
REPOSITORY = "example/p11scope"
RUN_ID = 42
WORKFLOW_ID = 71
ATTEMPT = 2
FULL_RUN_ID = 43
PRIV_WORKFLOW_ID = 72
FULL_GATE = "gate-full"
TABLE = ROOT / "scripts/ci/reuse-groups.json"
# The groups a release proves from earlier runs.
PROVED = (("privileged-tests", "lib"), ("privileged-tests", "kernels"),
          ("privileged-tests", "installed"), ("upgrade-cells", "upgrade"))


def group_jobs(workflow, gate):
    """The job names of every group a release asks of one gate."""
    spec = json.loads(TABLE.read_text())["workflows"][workflow]
    return tuple(name for group in spec["gates"][gate] if not spec["groups"][group].get("optional")
                 for name in spec["groups"][group]["job_names"])


# What the acceptance helper asks of a run: the plan job, its one gate and,
# unless another run proves them, the jobs of the gate's groups.
REQUIRED = ("plan", "gate", *group_jobs("ci", "gate"))


def workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def step(name, job="package"):
    return next(item for item in workflow()["jobs"][job]["steps"] if item.get("name") == name)


class PackagePreviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="p11scope-package-preview-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.repo = self.base / "source"
        self.repo.mkdir()
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.api = self.base / "api"
        self.api.mkdir()
        self.requests = self.base / "requests.jsonl"
        self.events = self.base / "children.jsonl"
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        self.env.update(
            PATH=f"{self.bin}:{self.env['PATH']}", GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull, FAKE_API=str(self.api),
            FAKE_REQUESTS=str(self.requests), FAKE_EVENTS=str(self.events),
        )
        self.git("init", "-q")
        (self.repo / "tracked").write_text("exact source\n")
        self.git("add", "tracked")
        self.git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
        self.sha = self.git("rev-parse", "HEAD").strip()
        self.tree = self.git("rev-parse", "HEAD^{tree}").strip()
        self.run = {
            "id": RUN_ID, "workflow_id": WORKFLOW_ID, "path": ".github/workflows/ci.yml",
            "status": "completed", "conclusion": "success", "head_sha": self.sha,
            "run_attempt": ATTEMPT, "repository": {"full_name": REPOSITORY, "id": 5},
            "head_repository": {"full_name": REPOSITORY, "id": 5},
            "head_commit": {"id": self.sha, "tree_id": self.tree},
        }
        self.jobs = [self.job(index, name) for index, name in enumerate(REQUIRED, 1)]
        self.full_run = {
            "id": FULL_RUN_ID, "workflow_id": PRIV_WORKFLOW_ID,
            "path": ".github/workflows/privileged-tests.yml",
            "status": "completed", "conclusion": "success", "head_sha": self.sha,
            "run_attempt": ATTEMPT, "repository": {"full_name": REPOSITORY, "id": 5},
            "head_repository": {"full_name": REPOSITORY, "id": 5},
            "head_commit": {"id": self.sha, "tree_id": self.tree},
        }
        self.full_jobs = [self.job(500 + index, name, run_id=FULL_RUN_ID) for index, name in enumerate(
            (FULL_GATE, "plan", *group_jobs("privileged-tests", FULL_GATE)))]
        self.marked = 0
        self.proved = list(PROVED)
        (self.bin / "gh").write_text('''#!/usr/bin/env python3
import json, os, pathlib, re, sys
api = pathlib.Path(os.environ["FAKE_API"])
with open(os.environ["FAKE_REQUESTS"], "a") as out:
    out.write(json.dumps(sys.argv[1:]) + "\\n")
path = sys.argv[-1]
marked = re.search(r"/actions/runs/(9[0-9]{2})(/jobs|$)", path)
if "/actions/artifacts?" in path:
    name = "artifacts-" + re.search(r"[?&]name=([^&]+)", path).group(1)
    if not (api / name).exists():
        print(json.dumps({"total_count": 0, "artifacts": []}))
        sys.exit(0)
elif "/git/trees/" in path:
    name = "tree-" + path.split("/git/trees/")[1].split("?")[0]
elif marked:
    name = ("proof-jobs-" if marked.group(2) else "proof-run-") + marked.group(1)
elif "/attempts/" in path:
    page = path.rsplit("page=", 1)[1]
    name = ("full-jobs-" if f"/runs/{FULL_RUN_ID}/" in path else "jobs-") + page
elif path.endswith("/workflows/privileged-tests.yml"):
    name = "priv-workflow"
elif "/workflows/" in path:
    name = "workflow"
elif f"/runs/{FULL_RUN_ID}" in path and "/attempts/" not in path:
    name = "full-run"
else:
    count = api / "run-count"
    number = int(count.read_text()) + 1 if count.exists() else 1
    count.write_text(str(number))
    name = "run-final" if number > 1 and (api / "run-final").exists() else "run"
if (api / (name + ".fail")).exists():
    sys.exit(29)
sys.stdout.write((api / name).read_text())
'''.replace("FULL_RUN_ID", str(FULL_RUN_ID)))
        (self.bin / "gh").chmod(0o700)

    def git(self, *args):
        return subprocess.check_output(["git", "-c", "core.hooksPath=/dev/null", *args],
                                       cwd=self.repo, env=self.env, text=True)

    def reuse(self):
        spec = importlib.util.spec_from_file_location("reuse_plan", ROOT / "scripts/ci/reuse_plan.py")
        reuse = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(reuse)
        return reuse

    def mark(self, group, workflow="ci", entries=None, campaign="default", **run):
        """An earlier run that stored the key of one group for this checkout."""
        reuse, table = self.reuse(), json.loads(TABLE.read_text())
        here = reuse.tree_entries(self.repo)
        key = reuse.group_key(table, workflow, group, here, {"campaign": campaign})
        name = reuse.artifact_name(workflow, group, key)
        self.marked += 1
        number = 900 + self.marked
        sha = f"{number:040x}"
        (self.api / f"artifacts-{name}").write_text(json.dumps({"total_count": 1, "artifacts": [{
            "name": name, "expired": False, "created_at": "2026-10-28T00:00:00Z", "workflow_run": {
                "id": number, "repository_id": 5, "head_repository_id": 5}}]}))
        (self.api / f"proof-run-{number}").write_text(json.dumps({
            "id": number, "path": f".github/workflows/{workflow}.yml", "event": "push",
            "head_sha": sha, "repository": {"id": 5}, "head_repository": {"id": 5}, **run}))
        names = table["workflows"][workflow]["groups"][group]["job_names"]
        (self.api / f"proof-jobs-{number}").write_text(json.dumps({"total_count": len(names), "jobs": [
            {"name": job, "conclusion": "success", "completed_at": "2026-10-26T00:00:00Z"}
            for job in names]}))
        (self.api / f"tree-{sha}").write_text(json.dumps({"truncated": False, "tree": [
            {"path": path, "mode": value.split()[0], "sha": value.split()[1], "type": "blob"}
            for path, value in (entries or here).items()]}))
        return number

    def prove(self):
        """The runs that passed the root and upgrade tests of this checkout."""
        for workflow, group in self.proved:
            self.mark(group, workflow)

    def job(self, index, name, run_id=RUN_ID):
        return {
            "id": index, "name": name, "run_id": run_id, "run_attempt": ATTEMPT,
            "head_sha": self.sha, "status": "completed", "conclusion": "success",
            "started_at": "2026-10-29T00:00:00Z", "completed_at": "2026-10-29T00:01:00Z",
            "steps": [{"name": "Run actual gate", "number": 1,
                       "status": "completed", "conclusion": "success"}],
        }

    def write_api(self):
        (self.api / "workflow").write_text(json.dumps({"id": WORKFLOW_ID, "path": ".github/workflows/ci.yml"}))
        (self.api / "run").write_text(json.dumps(self.run))
        for index in range(0, max(1, len(self.jobs)), 100):
            (self.api / f"jobs-{index // 100 + 1}").write_text(json.dumps({
                "total_count": len(self.jobs), "jobs": self.jobs[index:index + 100],
            }))
        (self.api / "priv-workflow").write_text(json.dumps(
            {"id": PRIV_WORKFLOW_ID, "path": ".github/workflows/privileged-tests.yml"}))
        (self.api / "full-run").write_text(json.dumps(self.full_run))
        (self.api / "full-jobs-1").write_text(json.dumps({
            "total_count": len(self.full_jobs), "jobs": self.full_jobs,
        }))

    def validate(self, *extra):
        self.assertTrue(HELPER.is_file(), "the package CI validation helper is missing")
        self.write_api()
        self.prove()
        return subprocess.run([
            sys.executable, "-I", str(HELPER), "--repository", REPOSITORY,
            "--sha", self.sha, "--accepted-ci-run-id", str(RUN_ID), *extra,
        ], cwd=self.repo, env=self.env, text=True, capture_output=True, timeout=10)

    def outputs(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return dict(line.split("=", 1) for line in result.stdout.splitlines())

    def run_requests(self):
        """The API paths asked for, without the lookups of stored markers."""
        calls = [json.loads(line)[-1] for line in self.requests.read_text().splitlines()]
        return [path for path in calls if "/actions/artifacts?" not in path]

    def assert_refused(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "", "a refusal must not publish job outputs")

    def test_success_pins_tree_attempt_and_both_independent_artifacts(self):
        output = self.outputs(self.validate())
        self.assertEqual(output["sha"], self.sha)
        self.assertEqual(output["tree"], self.tree)
        self.assertEqual(output["jobs"], "2")
        self.assertEqual(json.loads(output["matrix"]), {"include": [
            {"mode": "full", "artifact": "release-preview-public-assets", "public": "public"},
            {"mode": "p0", "artifact": "release-preview-public-assets-p0", "public": "public-p0"},
        ]})
        # The named run first; marker lookups and the proofs come on top.
        self.assertEqual(self.run_requests()[:4], [
            f"repos/{REPOSITORY}/actions/workflows/ci.yml",
            f"repos/{REPOSITORY}/actions/runs/42",
            f"repos/{REPOSITORY}/actions/runs/42/attempts/2/jobs?per_page=100&page=1",
            f"repos/{REPOSITORY}/actions/runs/42",
        ])

    def test_selected_mode_and_canonical_jobs_are_published(self):
        for mode, jobs in (("full", "1"), ("p0", "16")):
            with self.subTest(mode=mode, jobs=jobs):
                output = self.outputs(self.validate("--capture-mode", mode, "--jobs", jobs))
                self.assertEqual(output["jobs"], jobs)
                self.assertEqual([item["mode"] for item in json.loads(output["matrix"])["include"]], [mode])

    def test_full_run_validates_on_the_exact_sha(self):
        output = self.outputs(self.validate("--accepted-pkcs11-full-run-id", str(FULL_RUN_ID)))
        self.assertEqual(output["sha"], self.sha)
        # The two named runs first; marker lookups and the proofs come on top.
        self.assertEqual(self.run_requests()[:8], [
            f"repos/{REPOSITORY}/actions/workflows/ci.yml",
            f"repos/{REPOSITORY}/actions/runs/42",
            f"repos/{REPOSITORY}/actions/runs/42/attempts/2/jobs?per_page=100&page=1",
            f"repos/{REPOSITORY}/actions/runs/42",
            f"repos/{REPOSITORY}/actions/workflows/privileged-tests.yml",
            f"repos/{REPOSITORY}/actions/runs/43",
            f"repos/{REPOSITORY}/actions/runs/43/attempts/2/jobs?per_page=100&page=1",
            f"repos/{REPOSITORY}/actions/runs/43",
        ])

    def test_full_required_but_missing_refuses_after_ci(self):
        result = self.validate("--require-pkcs11-full")
        self.assert_refused(result)
        # CI validated first (four calls), then the missing FULL ID refused
        # before any FULL API call.
        calls = self.run_requests()
        self.assertEqual(len(calls), 4)
        self.assertTrue(all("privileged-tests" not in call for call in calls))

    def test_full_wrong_run_job_or_sha_refuses(self):
        baseline_run = copy.deepcopy(self.full_run)
        baseline_jobs = copy.deepcopy(self.full_jobs)
        mutations = (
            ("run", {"id": 44}),
            ("run", {"workflow_id": 73}),
            ("run", {"path": ".github/workflows/ci.yml"}),
            ("run", {"conclusion": "failure"}),
            ("run", {"head_sha": "a" * 40}),
            ("run", {"head_commit": {"id": self.sha, "tree_id": "b" * 40}}),
        )
        for kind, mutation in mutations:
            with self.subTest(mutation=mutation):
                self.full_run = {**baseline_run, **mutation}
                self.full_jobs = copy.deepcopy(baseline_jobs)
                self.assert_refused(self.validate(
                    "--accepted-pkcs11-full-run-id", str(FULL_RUN_ID)))
        self.full_run = copy.deepcopy(baseline_run)
        for change in ("missing", "failure", "skipped"):
            with self.subTest(change=change):
                if change == "missing":
                    self.full_jobs = []
                else:
                    self.full_jobs = copy.deepcopy(baseline_jobs)
                    self.full_jobs[0]["conclusion"] = change
                self.assert_refused(self.validate(
                    "--accepted-pkcs11-full-run-id", str(FULL_RUN_ID)))

    def test_invalid_inputs_refuse_before_api_or_outputs(self):
        cases = [["--jobs", value] for value in ("", "0", "17", "01", "+2", "2\n", "2.0")]
        cases += [["--accepted-ci-run-id", value] for value in ("", "0", "-1", "01", "1\n")]
        cases += [["--accepted-pkcs11-full-run-id", value] for value in ("0", "-1", "01", "1\n", "abc")]
        cases += [["--capture-mode", "unknown"], ["--sha", "a" * 39],
                  ["--repository", "owner/repo?query=1"], ["--repository", "../repo"],
                  ["--repository", "owner/.."]]
        for options in cases:
            with self.subTest(options=options):
                self.assert_refused(self.validate(*options))
                self.assertFalse(self.requests.exists(), "invalid input reached the API")

    def test_dirty_or_wrong_checkout_refuses_before_api(self):
        (self.repo / "tracked").write_text("changed bytes\n")
        self.assert_refused(self.validate())
        self.assertFalse(self.requests.exists())
        self.git("checkout", "--", "tracked")
        self.assert_refused(self.validate("--sha", "a" * 40))
        self.assertFalse(self.requests.exists())
        (self.repo / "untracked").touch()
        self.assert_refused(self.validate())
        self.assertFalse(self.requests.exists())

    def test_wrong_run_workflow_repo_sha_tree_and_partial_run_refuse(self):
        baseline = copy.deepcopy(self.run)
        mutations = (
            {"id": 43}, {"workflow_id": 72}, {"path": ".github/workflows/other.yml"},
            {"status": "in_progress"}, {"conclusion": "failure"},
            {"repository": {"full_name": "other/p11scope"}},
            {"head_repository": {"full_name": "fork/p11scope"}},
            {"head_sha": "a" * 40}, {"head_commit": {"id": self.sha, "tree_id": "b" * 40}},
            {"run_attempt": 0}, {"run_attempt": True}, {"head_commit": None},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.run = {**baseline, **mutation}
                self.assert_refused(self.validate())

    def test_every_missing_failed_skipped_or_unexecuted_required_job_refuses(self):
        baseline = copy.deepcopy(self.jobs)
        for index, name in enumerate(REQUIRED):
            for change in ("missing", "skipped", "failure", "in_progress", "no-steps"):
                with self.subTest(name=name, change=change):
                    self.jobs = copy.deepcopy(baseline)
                    job = self.jobs[index]
                    if change == "missing":
                        self.jobs.pop(index)
                    elif change == "no-steps":
                        job["steps"] = []
                    elif change == "in_progress":
                        job["status"] = change
                    else:
                        job["conclusion"] = change
                    self.assert_refused(self.validate())

    def uncovered(self, group):
        """Drop one group's jobs from the accepted run: it was covered there."""
        names = json.loads(TABLE.read_text())["workflows"]["ci"]["groups"][group]["job_names"]
        self.jobs = [job for job in self.jobs if job["name"] not in names]

    def test_a_covered_group_is_proved_again_before_a_release(self):
        self.uncovered("tests")
        self.assert_refused(self.validate())
        self.mark("tests")
        self.assertEqual(self.outputs(self.validate())["sha"], self.sha)

    def test_a_marker_from_another_workflow_a_red_group_or_another_tree_is_refused(self):
        self.uncovered("lint")
        for label, change in (
                ("another workflow", {"path": ".github/workflows/bpf-kernels.yml"}),
                ("a pull request", {"event": "pull_request"}),
                ("another tree", {"entries": {"tracked": "100644 " + "d" * 40}})):
            with self.subTest(label=label):
                self.mark("lint", **change)
                self.assert_refused(self.validate())
        number = self.mark("lint")
        self.assertEqual(self.outputs(self.validate())["sha"], self.sha)
        (self.api / f"proof-jobs-{number}").write_text(json.dumps(
            {"total_count": 1, "jobs": [{"name": "lint", "conclusion": "failure"}]}))
        self.assert_refused(self.validate())

    def test_a_later_failure_of_the_same_content_refuses(self):
        reuse, table = self.reuse(), json.loads(TABLE.read_text())
        for workflow, group, when, accepted in (
                ("privileged-tests", "lib", "2026-10-30T00:00:00Z", False),
                ("privileged-tests", "lib", "2026-10-25T00:00:00Z", True),
                # The jobs finished on the 26th, the marker was stored on the 28th.
                ("privileged-tests", "lib", "2026-10-27T00:00:00Z", False),
                ("ci", "lint", "2026-10-30T00:00:00Z", False),
                ("ci", "lint", "2026-10-28T00:00:00Z", True)):
            with self.subTest(group=group, failed=when):
                self.setUp()
                here = reuse.tree_entries(self.repo)
                variants = {"campaign": "default"}
                name = reuse.red_name(workflow, group,
                                      reuse.group_key(table, workflow, group, here, variants))
                (self.api / f"artifacts-{name}").write_text(json.dumps({"artifacts": [{
                    "name": name, "expired": False, "created_at": when, "workflow_run": {
                        "id": 950, "repository_id": 5, "head_repository_id": 5}}]}))
                result = self.validate()
                if accepted:
                    self.assertEqual(self.outputs(result)["sha"], self.sha)
                else:
                    self.assert_refused(result)

    def test_a_failure_under_another_campaign_withdraws_the_default_pass(self):
        reuse, table = self.reuse(), json.loads(TABLE.read_text())
        for campaign in ("long", "all"):
            with self.subTest(campaign=campaign):
                self.setUp()
                name = reuse.red_name("privileged-tests", "lib", reuse.group_key(
                    table, "privileged-tests", "lib", reuse.tree_entries(self.repo),
                    {"campaign": campaign}))
                (self.api / f"artifacts-{name}").write_text(json.dumps({"artifacts": [{
                    "name": name, "expired": False, "created_at": "2026-10-30T00:00:00Z",
                    "workflow_run": {"id": 950, "repository_id": 5, "head_repository_id": 5}}]}))
                self.assert_refused(self.validate())

    def red(self, workflow, group, run_id, when):
        """A stored failure of this content in run `run_id`."""
        reuse, table = self.reuse(), json.loads(TABLE.read_text())
        key = reuse.group_key(table, workflow, group, reuse.tree_entries(self.repo), {"campaign": "default"})
        name = reuse.red_name(workflow, group, key)
        (self.api / f"artifacts-{name}").write_text(json.dumps({"artifacts": [{
            "name": name, "expired": False, "created_at": when, "workflow_run": {
                "id": run_id, "repository_id": 5, "head_repository_id": 5}}]}))

    def test_one_repeated_job_does_not_outweigh_a_failure_of_another_run(self):
        # The accepted run's jobs finished on the 29th; one of them again on the 31st.
        names = json.loads(TABLE.read_text())["workflows"]["ci"]["groups"]["tests"]["job_names"]
        [job] = [job for job in self.jobs if job["name"] == names[0]]
        job["completed_at"] = "2026-10-31T00:00:00Z"
        self.red("ci", "tests", 950, "2026-10-30T00:00:00Z")
        self.assert_refused(self.validate())

    def test_the_accepted_run_answers_for_its_own_earlier_failure(self):
        self.red("ci", "tests", RUN_ID, "2026-10-30T00:00:00Z")
        self.assertEqual(self.outputs(self.validate())["sha"], self.sha)

    def test_a_commit_whose_root_tests_never_ran_is_refused(self):
        """A green ci run and a green FULL run are not enough for a release."""
        full = ("--require-pkcs11-full", "--accepted-pkcs11-full-run-id", str(FULL_RUN_ID))
        for missing in PROVED:
            with self.subTest(missing=missing):
                self.setUp()
                self.proved.remove(missing)
                for extra in ((), full):
                    result = self.validate(*extra)
                    self.assert_refused(result)
                    self.assertIn(f"{missing[0]} group {missing[1]}", result.stderr)

    def test_root_tests_of_another_campaign_or_tree_do_not_count(self):
        other = {"tracked": "100644 " + "d" * 40}
        for label, change in (("long campaign", {"campaign": "long"}), ("another tree", {"entries": other}),
                              ("another workflow", {"path": ".github/workflows/ci.yml"})):
            with self.subTest(label=label):
                self.setUp()
                self.proved.remove(("privileged-tests", "lib"))
                self.mark("lib", "privileged-tests", **change)
                self.assert_refused(self.validate())

    def test_a_group_that_is_never_reused_must_have_run_in_the_accepted_run(self):
        self.uncovered("advisories")
        self.mark("advisories")
        self.assert_refused(self.validate())

    def test_a_covered_gate_qualifies_only_when_the_plan_says_so(self):
        plan, gate = self.jobs[:2]
        gate["conclusion"] = "skipped"
        gate["steps"] = []
        self.assert_refused(self.validate())
        said = {"name": "covered: gate", "number": 2, "status": "completed"}
        plan["steps"] = [plan["steps"][0], {**said, "conclusion": "skipped"}]
        self.assert_refused(self.validate())
        plan["steps"] = [plan["steps"][0], {**said, "conclusion": "success"}]
        self.assertEqual(self.outputs(self.validate())["sha"], self.sha)

    def test_delivery_only_green_ci_cannot_qualify_as_ordinary_checks(self):
        self.jobs = [job for job in self.jobs if job["name"] == "plan"]
        for index, name in enumerate(("package-delivery / validate", "package-delivery / package-full"), 100):
            job = copy.deepcopy(self.jobs[0])
            job.update(id=index, name=name)
            self.jobs.append(job)
        self.assert_refused(self.validate())

    def test_stale_duplicate_and_invalid_job_or_gate_step_refuse(self):
        baseline = copy.deepcopy(self.jobs)
        mutations = (
            {"run_id": 41}, {"run_attempt": 1}, {"head_sha": "a" * 40},
            {"started_at": None}, {"completed_at": "invalid"},
            {"steps": [{"name": "Set up job", "number": 1, "status": "completed", "conclusion": "success"}]},
            {"steps": [{"name": "Run actual gate", "number": 1, "status": "completed", "conclusion": "skipped"}]},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.jobs = copy.deepcopy(baseline)
                self.jobs[0].update(mutation)
                self.assert_refused(self.validate())
        for duplicate in (dict(baseline[0]), {**baseline[0], "id": 500}):
            self.jobs = [*baseline, duplicate]
            self.assert_refused(self.validate())

    def test_jobs_are_paginated_without_deduping_or_losing_later_gates(self):
        self.jobs = [self.job(index, f"other-{index}") for index in range(100, 200)] + self.jobs
        output = self.outputs(self.validate())
        self.assertEqual(output["sha"], self.sha)
        self.assertIn("page=2", self.requests.read_text())
        self.jobs[-1]["conclusion"] = "failure"
        self.assert_refused(self.validate())

    def test_api_errors_malformed_incomplete_pages_and_attempt_race_refuse(self):
        self.assertTrue(HELPER.is_file(), "the package CI validation helper is missing")
        self.write_api()
        self.prove()
        command = [sys.executable, "-I", str(HELPER), "--repository", REPOSITORY,
                   "--sha", self.sha, "--accepted-ci-run-id", "42"]
        for name, contents in (("run.fail", ""), ("run", "not json"),
                               ("run", '{"id": 42, "id": 42}'),
                               ("run", json.dumps({**self.run, "invalid": float("nan")})),
                               ("jobs-1", '{"total_count": 24, "jobs": []}'),
                               ("jobs-1", '{"total_count": true, "jobs": []}'),
                               ("workflow", '{"id": 71, "path": "other.yml"}')):
            with self.subTest(name=name, contents=contents):
                self.write_api()
                (self.api / name).write_text(contents)
                result = subprocess.run(command, cwd=self.repo, env=self.env, text=True,
                                        capture_output=True, timeout=10)
                self.assert_refused(result)
                (self.api / "run.fail").unlink(missing_ok=True)
        self.write_api()
        (self.api / "run-count").unlink(missing_ok=True)
        (self.api / "run-final").write_text(json.dumps({**self.run, "run_attempt": 3}))
        result = subprocess.run(command, cwd=self.repo, env=self.env, text=True,
                                capture_output=True, timeout=10)
        self.assert_refused(result)

    def test_real_validation_shell_emits_outputs_only_after_acceptance(self):
        self.assertTrue(WORKFLOW.is_file(), "the package-only workflow is missing")
        scripts = self.repo / "scripts"
        scripts.mkdir()
        shutil.copyfile(HELPER, scripts / HELPER.name)
        (scripts / "ci").mkdir(exist_ok=True)
        for name in ("reuse_plan.py", "reuse-groups.json"):
            shutil.copyfile(ROOT / "scripts/ci" / name, scripts / "ci" / name)
        self.git("add", "scripts")
        self.git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "fixture: validation helper")
        self.sha = self.git("rev-parse", "HEAD").strip()
        self.tree = self.git("rev-parse", "HEAD^{tree}").strip()
        self.run.update(head_sha=self.sha, head_commit={"id": self.sha, "tree_id": self.tree})
        for job in self.jobs:
            job["head_sha"] = self.sha
        self.write_api()
        self.prove()
        output = self.base / "github-output"
        env = {**self.env, "EXPECTED_REPOSITORY": REPOSITORY, "EXPECTED_SHA": self.sha,
               "ACCEPTED_CI_RUN_ID": "42", "ACCEPTED_PKCS11_FULL_RUN_ID": "",
               "CAPTURE_MODE": "p0", "BUILD_JOBS": "3",
               "GITHUB_OUTPUT": str(output)}
        command = ["bash", "--noprofile", "--norc", "-c", step("Validate accepted ordinary CI", "validate")["run"]]
        accepted = subprocess.run(command, cwd=self.repo, env=env, text=True, capture_output=True, timeout=10)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        values = dict(line.split("=", 1) for line in output.read_text().splitlines())
        self.assertEqual(values["jobs"], "3")
        self.assertEqual(json.loads(values["matrix"])["include"][0]["mode"], "p0")
        output.unlink()
        self.jobs[0]["conclusion"] = "skipped"
        self.write_api()
        refused = subprocess.run(command, cwd=self.repo, env=env, text=True, capture_output=True, timeout=10)
        self.assertNotEqual(refused.returncode, 0)
        self.assertFalse(output.exists(), "failed validation published matrix outputs")

    def test_tagged_checkout_requires_full_while_untagged_skips(self):
        self.assertTrue(WORKFLOW.is_file(), "the package-only workflow is missing")
        scripts = self.repo / "scripts"
        scripts.mkdir()
        shutil.copyfile(HELPER, scripts / HELPER.name)
        (scripts / "ci").mkdir(exist_ok=True)
        for name in ("reuse_plan.py", "reuse-groups.json"):
            shutil.copyfile(ROOT / "scripts/ci" / name, scripts / "ci" / name)
        self.git("add", "scripts")
        self.git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "fixture: validation helper")
        self.sha = self.git("rev-parse", "HEAD").strip()
        self.tree = self.git("rev-parse", "HEAD^{tree}").strip()
        self.run.update(head_sha=self.sha, head_commit={"id": self.sha, "tree_id": self.tree})
        self.full_run.update(head_sha=self.sha, head_commit={"id": self.sha, "tree_id": self.tree})
        for job in self.jobs + self.full_jobs:
            job["head_sha"] = self.sha
        self.write_api()
        self.prove()
        output = self.base / "github-output-tag"
        command = ["bash", "--noprofile", "--norc", "-c", step("Validate accepted ordinary CI", "validate")["run"]]
        # Untagged without a FULL ID: CI alone validates.
        env = {**self.env, "EXPECTED_REPOSITORY": REPOSITORY, "EXPECTED_SHA": self.sha,
               "ACCEPTED_CI_RUN_ID": "42", "ACCEPTED_PKCS11_FULL_RUN_ID": "",
               "CAPTURE_MODE": "both", "BUILD_JOBS": "2",
               "GITHUB_OUTPUT": str(output)}
        untagged = subprocess.run(command, cwd=self.repo, env=env, text=True, capture_output=True, timeout=10)
        self.assertEqual(untagged.returncode, 0, untagged.stderr)
        output.unlink()
        # Tag the checkout: the same empty ID must now refuse.
        self.git("tag", "v9.9.9")
        refused = subprocess.run(command, cwd=self.repo, env=env, text=True, capture_output=True, timeout=10)
        self.assertNotEqual(refused.returncode, 0)
        self.assertFalse(output.exists())
        # With a valid FULL ID the tagged checkout validates.
        env["ACCEPTED_PKCS11_FULL_RUN_ID"] = str(FULL_RUN_ID)
        accepted = subprocess.run(command, cwd=self.repo, env=env, text=True, capture_output=True, timeout=10)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        values = dict(line.split("=", 1) for line in output.read_text().splitlines())
        self.assertEqual(values["sha"], self.sha)

    def test_package_runner_rechecks_sha_tree_and_cleanliness_before_setup(self):
        self.assertTrue(WORKFLOW.is_file(), "the package-only workflow is missing")
        command = ["bash", "--noprofile", "--norc", "-c", step("Verify package checkout")["run"]]
        env = {**self.env, "EXPECTED_SHA": self.sha, "EXPECTED_TREE": self.tree}
        valid = subprocess.run(command, cwd=self.repo, env=env, text=True, capture_output=True, timeout=10)
        self.assertEqual(valid.returncode, 0, valid.stderr)
        for mutation in ({"EXPECTED_SHA": "a" * 40}, {"EXPECTED_TREE": "b" * 40}):
            invalid = subprocess.run(command, cwd=self.repo, env={**env, **mutation},
                                     text=True, capture_output=True, timeout=10)
            self.assertNotEqual(invalid.returncode, 0)
        (self.repo / "untracked").touch()
        dirty = subprocess.run(command, cwd=self.repo, env=env, text=True, capture_output=True, timeout=10)
        self.assertNotEqual(dirty.returncode, 0)
        steps = workflow()["jobs"]["package"]["steps"]
        self.assertEqual(steps[1]["name"], "Verify package checkout")

    def test_clang_installs_from_the_pinned_ubuntu_snapshot(self):
        self.assertTrue(WORKFLOW.is_file(), "the package-only workflow is missing")
        document = workflow()
        snapshot = document["env"].get("UBUNTU_APT_SNAPSHOT")
        # The pin is the helper lane's snapshot, single-sourced: the
        # workflow env and every helper-lane assignment must agree, so a
        # clang-18 rebuild "with network" resolves the same archive day.
        helper = (ROOT / "scripts/verify-discover-containers.sh").read_text()
        pinned = set(re.findall(r"UBUNTU_APT_SNAPSHOT=([0-9]{8}T[0-9]{6}Z)", helper))
        self.assertTrue(pinned, "the helper lane must pin its snapshot")
        self.assertEqual(pinned, {snapshot})
        # Only the byte-relevant compiler installs from the snapshot: it
        # lands fresh with no preinstalled dependents, so its snapshot
        # closure resolves. The byte-irrelevant set stays floating: a
        # snapshot install of it conflicts with the runner's newer
        # preinstalled packages (duplicate-version solver failure).
        clang = step("Install clang-18 from the pinned Ubuntu snapshot")["run"]
        self.assertIn('-S "$UBUNTU_APT_SNAPSHOT" update', clang)
        self.assertIn('-S "$UBUNTU_APT_SNAPSHOT" install -y clang-18', clang)
        for other in ("gcc-multilib", "softhsm2", "musl-tools", "libseccomp-dev"):
            self.assertNotIn(other, clang,
                             "the snapshot step installs only clang-18")
        bulk = step("Install build packages")["run"]
        self.assertNotIn("-S ", bulk, "the bulk set stays floating")
        self.assertIn("clang-18", clang)

    def prepare_package_children(self):
        scripts = self.repo / "scripts"
        scripts.mkdir()
        stub = '''#!/usr/bin/env python3
import json, os, pathlib, sys, time
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["FAKE_EVENTS"], "a") as log:
    log.write(json.dumps([name, args]) + "\\n")
def value(option):
    return args[args.index(option) + 1]
def maybe_sleep(short):
    spec = os.environ.get("SLEEP_CHILD", "")
    who, _, secs = spec.partition(":")
    if who == short and secs:
        time.sleep(int(secs))
if name == "build-release.sh":
    if os.environ.get("FAIL_CHILD") == "preseal":
        # A seal/usage refusal before the receipt exists: no receipt
        # at all, like the real driver before receipt_prepare_root.
        sys.exit(77)
    mode = value("--capture-mode")
    if os.environ.get("FAIL_CHILD") == "builder" or mode == os.environ.get("FAIL_MODE"):
        # Like the real driver, the receipt root exists for every
        # body failure; the typed stage record and the stdout log
        # each depend on how far the body got.
        receipt = pathlib.Path(args[-1])
        receipt.mkdir()
        headers = os.environ.get("FAIL_HEADERS")
        if headers is not None:
            (receipt / "stdout.log").write_text(headers + "\\n")
        record = os.environ.get("FAIL_STAGE_RECORD")
        if record is not None:
            (receipt / "stage").write_text(record)
        sys.exit(37)
    receipt = pathlib.Path(args[-1])
    receipt.mkdir()
    record = os.environ.get("FAIL_STAGE_RECORD")
    if record is not None:
        (receipt / "stage").write_text(record)
    maybe_sleep("builder")
    (receipt / "status").write_text("1\\n" if os.environ.get("FAIL_CHILD") == "receipt" else "0\\n")
    (receipt / "facts.log").write_text(mode + " " + value("--jobs"))
    (receipt / "private.log").write_text("private capture material")
elif name == "export-source.py":
    maybe_sleep("source")
    if os.environ.get("FAIL_CHILD") == "source": sys.exit(39)
    pathlib.Path(value("--output")).write_bytes(b"genuine-source-stand-in")
elif name == "release-notices.py":
    maybe_sleep("notices")
    if os.environ.get("FAIL_CHILD") == "notices": sys.exit(41)
    pathlib.Path(value("--output")).mkdir()
else:
    maybe_sleep("package")
    if os.environ.get("FAIL_CHILD") == "package": sys.exit(43)
    receipt = pathlib.Path(value("--receipt"))
    if (receipt / "status").read_text() != "0\\n": sys.exit(45)
    if (receipt / "facts.log").read_text().split()[0] != value("--capture-mode"): sys.exit(47)
    if not pathlib.Path(value("--source")).is_file(): sys.exit(49)
    if not pathlib.Path(value("--notices")).is_dir(): sys.exit(51)
    output = pathlib.Path(value("--output"))
    output.mkdir()
    (output / "RELEASE.json").write_text("public package")
'''
        for name in ("build-release.sh", "export-source.py", "release-notices.py", "package-release.py"):
            (scripts / name).write_text(stub)
            (scripts / name).chmod(0o700)
        # The step under test runs wrapped: link the real boundary files
        # (wrapper, extracted step body, emitter) so the executed path is
        # the real one; only the build children stay stubs.
        ci = scripts / "ci"
        ci.mkdir()
        for name in ("run-private.sh", "release-build-step.sh"):
            (ci / name).symlink_to(ROOT / "scripts/ci" / name)
        (scripts / "_canary_emit.py").symlink_to(ROOT / "scripts/_canary_emit.py")

    def assemble(self, mode, *, jobs="2", failure="", fail_mode="",
                   fail_headers=None, fail_record=None, tag="",
                   timeouts=None, sleep=None):
        self.assertTrue(WORKFLOW.is_file(), "the package-only workflow is missing")
        runner = self.base / (mode + "-" + (failure or fail_mode or "success") + tag)
        runner.mkdir()
        public = "public" if mode == "full" else "public-p0"
        env = {**self.env, "RUNNER_TEMP": str(runner), "CAPTURE_MODE": mode,
               "BUILD_JOBS": jobs, "PUBLIC_DIRECTORY": public,
               "FAIL_CHILD": failure, "FAIL_MODE": fail_mode}
        if fail_headers is not None:
            env["FAIL_HEADERS"] = fail_headers
        if fail_record is not None:
            env["FAIL_STAGE_RECORD"] = fail_record
        if timeouts:
            env.update(timeouts)
        if sleep is not None:
            env["SLEEP_CHILD"] = sleep
        result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c",
                                 step("Build and assemble public package")["run"]],
                                cwd=self.repo, env=env, text=True, capture_output=True, timeout=10)
        return result, runner / "release-evidence" / public

    @staticmethod
    def summary_of(public):
        return public.parent / "receipt" / "canary.summary"

    def test_real_assembly_passes_mode_jobs_and_exact_source_receipt_arguments(self):
        self.prepare_package_children()
        for mode, jobs in (("full", "2"), ("p0", "16")):
            with self.subTest(mode=mode):
                self.events.unlink(missing_ok=True)
                result, public = self.assemble(mode, jobs=jobs)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual([p.name for p in public.iterdir()], ["RELEASE.json"])
                calls = [json.loads(line) for line in self.events.read_text().splitlines()]
                self.assertEqual([call[0] for call in calls], ["build-release.sh", "export-source.py",
                                                            "release-notices.py", "package-release.py"])
                evidence = public.parent
                self.assertEqual(calls[0][1], ["--capture-mode", mode, "--jobs", jobs, str(evidence / "receipt")])
                self.assertEqual(calls[1][1], ["--output", str(evidence / "source.tar.gz")])
                self.assertEqual(calls[2][1], ["--cargo-about", str(evidence.parent / "release-tools/cargo-about"),
                                             "--musl-archive", str(evidence.parent / "release-tools/musl-1.2.5.tar.gz"),
                                             "--output", str(evidence / "notices")])
                self.assertEqual(calls[3][1], ["--capture-mode", mode, "--receipt", str(evidence / "receipt"),
                                             "--notices", str(evidence / "notices"), "--source", str(evidence / "source.tar.gz"),
                                             "--output", str(public)])

    def test_builder_source_notices_package_or_receipt_failure_blocks_that_upload(self):
        self.prepare_package_children()
        for failure, status in (("builder", 37), ("source", 39), ("notices", 41), ("package", 43), ("receipt", 45)):
            with self.subTest(failure=failure):
                result, public = self.assemble("full", failure=failure)
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                self.assertFalse(public.exists())

    def test_failed_stage_names_its_failure_class_in_the_summary(self):
        # The real wrapper, step and emitter with stub children: each
        # failing stage exits with its own code and the summary names
        # the stage token plus that code. The builder stub writes no
        # stage record here, so the build failure is typed unknown;
        # the receipt failure surfaces through the package stage,
        # which is the stage that exited.
        self.prepare_package_children()
        result, public = self.assemble("full")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.summary_of(public).read_text(),
                         "step passed; output withheld\n")
        for failure, status, token in (
                ("builder", 37, "build:unknown"),
                ("source", 39, "export-source"),
                ("notices", 41, "release-notices"),
                ("package", 43, "package-release"),
                ("receipt", 45, "package-release")):
            with self.subTest(failure=failure):
                result, public = self.assemble("full", failure=failure)
                self.assertEqual(result.returncode, status,
                                 result.stdout + result.stderr)
                self.assertEqual(
                    self.summary_of(public).read_text(),
                    f"step failed at stage {token}; exit {status}; "
                    "output withheld\n")

    def test_expired_stage_budget_refuses_with_typed_stage_and_124(self):
        # A hung stage ends as a typed refusal, never a silent
        # job-timeout: with a 1s budget a 5s stub exits 124, and the
        # summary keeps the staged shape with that code. The build
        # case also proves the progress marker: the receipt stage
        # record the stub wrote before hanging selects the token.
        self.prepare_package_children()
        stages = (
            ("builder", "P11SCOPE_RELEASE_STEP_TIMEOUT_BUILD",
             "build:discover"),
            ("source", "P11SCOPE_RELEASE_STEP_TIMEOUT_EXPORT",
             "export-source"),
            ("notices", "P11SCOPE_RELEASE_STEP_TIMEOUT_NOTICES",
             "release-notices"),
            ("package", "P11SCOPE_RELEASE_STEP_TIMEOUT_PACKAGE",
             "package-release"),
        )
        for short, knob, token in stages:
            with self.subTest(stage=short):
                record = "build:discover\n" if short == "builder" else None
                result, public = self.assemble(
                    "full", timeouts={knob: "1"},
                    sleep=f"{short}:5", fail_record=record,
                    tag=f"-timeout-{short}")
                self.assertEqual(result.returncode, 124,
                                 result.stdout + result.stderr)
                self.assertEqual(
                    self.summary_of(public).read_text(),
                    f"step failed at stage {token}; exit 124; "
                    "output withheld\n")

    def test_malformed_timeout_falls_back_to_default_without_execution(self):
        # Unset, empty and malformed budgets fail closed to the
        # default: garbage would make raw coreutils exit 125, so a
        # passing assembly proves the fallback ran. Metacharacters
        # prove no shell expansion of the knob: the marker file the
        # payload names must not exist. (0 and over-range integers
        # behave identically to defaults on fast stubs, so the range
        # arms are review-covered, not executed here.)
        self.prepare_package_children()
        marker = self.base / "pwned-by-timeout-knob"
        for index, knob in enumerate((
                "abc",
                "1;touch " + str(marker),
                "1$(touch " + str(marker) + ")",
                "",
        )):
            with self.subTest(knob=knob or "<empty>"):
                result, _ = self.assemble(
                    "full",
                    timeouts={"P11SCOPE_RELEASE_STEP_TIMEOUT_BUILD": knob},
                    sleep="builder:3", tag=f"-knob-{index}")
                self.assertEqual(result.returncode, 0,
                                 result.stdout + result.stderr)
                self.assertFalse(marker.exists())
                self.assertEqual(result.stdout, "step passed; output withheld\n")
                self.assertEqual(result.stderr, "")
        logs = sorted((self.base / "full-success-knob-0"
                       / "run-private").glob("step-*.log"))
        self.assertEqual(len(logs), 1)
        self.assertIn("invalid P11SCOPE_RELEASE_STEP_TIMEOUT_BUILD (abc)",
                      logs[0].read_text())

    def test_step_wraps_every_stage_in_its_pinned_timeout(self):
        # Shape pin for the timeout wiring itself: each stage command
        # runs under coreutils timeout with the fixed TERM/kill-after
        # pair and its own budget variable, and each budget variable
        # defaults to its documented seconds. Stripping a timeout or
        # retargeting a budget breaks this shape.
        step = (ROOT / "scripts/ci/release-build-step.sh").read_text()
        flat = re.sub(r"\s+", " ", step.replace("\\\n", " "))
        for var, command in (
                ("BUILD_TIMEOUT", "scripts/build-release.sh"),
                ("SOURCE_TIMEOUT", "python3 -I scripts/export-source.py"),
                ("NOTICES_TIMEOUT", "python3 -I scripts/release-notices.py"),
                ("PACKAGE_TIMEOUT", "python3 -I scripts/package-release.py")):
            with self.subTest(stage=var):
                self.assertEqual(
                    flat.count(
                        "timeout --signal=TERM --kill-after=120s "
                        f'"${var}" {command}'),
                    1)
        for knob, default in (
                ("P11SCOPE_RELEASE_STEP_TIMEOUT_BUILD", "3600"),
                ("P11SCOPE_RELEASE_STEP_TIMEOUT_EXPORT", "600"),
                ("P11SCOPE_RELEASE_STEP_TIMEOUT_NOTICES", "900"),
                ("P11SCOPE_RELEASE_STEP_TIMEOUT_PACKAGE", "900")):
            with self.subTest(knob=knob):
                self.assertEqual(
                    flat.count(f'"${{{knob}-}}" {default}'), 1)
        self.assertIn('"$2" -le 5400', step)

    def test_builder_failure_reports_only_the_typed_stage_record(self):
        # The build token comes only from the receipt stage record:
        # every record value the writer can emit renders its staged
        # line through the real wrapper, step and emitter.
        self.prepare_package_children()
        for index, token in enumerate((
                "build:preflight",
                "build:privacy-gate",
                "build:attach-e2e",
                "build:static-build",
                "build:discover",
                "build:helper-smoke",
                "build:static-smoke",
                "build:hostile-smoke",
                "build:dist",
                "build:finalize",
        )):
            with self.subTest(token=token):
                result, public = self.assemble(
                    "full", failure="builder", fail_record=token + "\n",
                    tag=f"-{index}")
                self.assertEqual(result.returncode, 37,
                                 result.stdout + result.stderr)
                self.assertEqual(
                    self.summary_of(public).read_text(),
                    f"step failed at stage {token}; exit 37; "
                    "output withheld\n")

    def test_builder_failure_fails_closed_on_unusable_record(self):
        # Anything but exact record bytes fails closed to typed
        # unknown: missing, empty, garbage, partial, multi-line,
        # framing variants, a planted unknown, padded. None echoed.
        self.prepare_package_children()
        twins = (
            None,
            "",
            "not a stage\n",
            "build:disc\n",
            "build:discover\nevil\n",
            "build:discover",
            "build:discover\n\n",
            "build:unknown\n",
            "  build:discover  \n",
            "BUILD:DISCOVER\n",
        )
        for index, record in enumerate(twins):
            with self.subTest(record=record):
                result, public = self.assemble(
                    "full", failure="builder", fail_record=record,
                    tag=f"-twin-{index}")
                self.assertEqual(result.returncode, 37,
                                 result.stdout + result.stderr)
                summary = self.summary_of(public).read_text()
                self.assertEqual(
                    summary,
                    "step failed at stage build:unknown; exit 37; "
                    "output withheld\n")
        self.assertNotIn("evil", summary)
        self.assertNotIn("BUILD", summary)

    def test_misleading_log_headers_cannot_select_a_stage(self):
        # Devin's review probe, verbatim scenario: the stdout log
        # carries a later exact header (=== build-release: ALL OK ===)
        # while the typed record says build:privacy-gate. The old
        # log-grep design reported build:finalize; the record reader
        # must report the record. Log bytes are never consulted.
        self.prepare_package_children()
        log = "\n".join([
            "=== release privacy gate ===",
            "unrelated output carrying a literal header:",
            "=== build-release: ALL OK ===",
        ])
        result, public = self.assemble(
            "full", failure="builder", fail_headers=log,
            fail_record="build:privacy-gate\n", tag="-probe")
        self.assertEqual(result.returncode, 37,
                         result.stdout + result.stderr)
        summary = self.summary_of(public).read_text()
        self.assertEqual(
            summary,
            "step failed at stage build:privacy-gate; exit 37; "
            "output withheld\n")
        self.assertNotIn("ALL OK", summary)

    def test_preseal_refusal_reports_unknown_with_writable_summary(self):
        # A refusal before the receipt exists (no receipt directory
        # at all) still lands a typed summary: the wrapper owns the
        # summary parent, so emission never depends on the child.
        self.prepare_package_children()
        result, public = self.assemble("full", failure="preseal")
        self.assertEqual(result.returncode, 77,
                         result.stdout + result.stderr)
        summary = self.summary_of(public)
        self.assertTrue(summary.is_file())
        self.assertEqual(
            summary.read_text(),
            "step failed at stage build:unknown; exit 77; "
            "output withheld\n")

    def test_stage_reader_consumes_only_the_record_file(self):
        # Unit behavioral twin for the step's reader function: valid
        # bytes accepted, filesystem-shaped abuse (symlink, directory,
        # unreadable, binary) fails closed, and a misleading stdout
        # log sitting next to the record is never opened.
        step = (ROOT / "scripts/ci/release-build-step.sh").read_text()
        start = step.index("build_stage_token() {")
        end = step.index("\n}\n", start) + len("\n}\n")
        harness = self.base / "read-stage.sh"
        harness.write_text(
            "set -eu\n" + step[start:end]
            + 'build_stage_token "$1"\n')
        cases = (
            ("record", "build:discover\n", "build:discover"),
            ("missing", None, "build:unknown"),
            ("empty", "", "build:unknown"),
            ("garbage", "EVIL\n", "build:unknown"),
            ("partial", "build:disc\n", "build:unknown"),
            ("multiline", "build:discover\nevil\n", "build:unknown"),
            ("bare", "build:discover", "build:unknown"),
            ("doublenl", "build:discover\n\n", "build:unknown"),
        )
        for name, body, want in cases:
            with self.subTest(name=name):
                root = self.base / f"reader-{name}"
                (root / "receipt").mkdir(parents=True)
                if body is not None:
                    (root / "receipt" / "stage").write_text(body)
                result = subprocess.run(
                    ["sh", str(harness), str(root)],
                    text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, want)
        abuse = self.base / "reader-abuse"
        (abuse / "receipt").mkdir(parents=True)
        genuine = abuse / "receipt" / "genuine"
        genuine.write_text("build:discover\n")
        (abuse / "receipt" / "stage").symlink_to(genuine)
        result = subprocess.run(
            ["sh", str(harness), str(abuse)],
            text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "build:unknown")
        directory = self.base / "reader-directory"
        (directory / "receipt" / "stage").mkdir(parents=True)
        result = subprocess.run(
            ["sh", str(harness), str(directory)],
            text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "build:unknown")
        locked = self.base / "reader-locked"
        (locked / "receipt").mkdir(parents=True)
        stage = locked / "receipt" / "stage"
        stage.write_text("build:discover\n")
        stage.chmod(0o000)
        try:
            result = subprocess.run(
                ["sh", str(harness), str(locked)],
                text=True, capture_output=True, timeout=10)
        finally:
            stage.chmod(0o600)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "build:unknown")
        binary = self.base / "reader-binary"
        (binary / "receipt").mkdir(parents=True)
        (binary / "receipt" / "stage").write_bytes(b"\xff\xfe\n")
        result = subprocess.run(
            ["sh", str(harness), str(binary)],
            text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "build:unknown")
        # The misleading log beside a true record: never consulted.
        probe = self.base / "reader-probe"
        (probe / "receipt").mkdir(parents=True)
        (probe / "receipt" / "stage").write_text("build:privacy-gate\n")
        (probe / "receipt" / "stdout.log").write_text(
            "=== release privacy gate ===\n"
            "=== build-release: ALL OK ===\n")
        result = subprocess.run(
            ["sh", str(harness), str(probe)],
            text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "build:privacy-gate")

    def test_stage_transitions_pair_tokens_with_headers(self):
        # The writer's 10 call sites in file order (init and finalize
        # live in the driver before the body function): headerless
        # preflight, headerless finalize, then the 8 body transitions
        # with their human headers. Any dropped, added, moved or
        # re-tokened transition breaks this table.
        body = (ROOT / "scripts/build-release.sh").read_text()
        calls = re.findall(
            r"^\s*receipt_stage (\S+)(?: '(.*)')?$", body, re.M)
        self.assertEqual(calls, [
            ("build:preflight", ""),
            ("build:finalize", ""),
            ("build:privacy-gate", "=== release privacy gate ==="),
            ("build:attach-e2e",
             "=== p11scope: dynamic-build attach correctness ==="),
            ("build:static-build",
             "=== p11scope: isolated safe-only official static build ==="),
            ("build:discover",
             "=== p11scope-discover: dynamic glibc + dynamic musl builds ==="),
            ("build:helper-smoke",
             "=== packaged discovery helper smoke ==="),
            ("build:static-smoke",
             "=== p11scope: smoke run of the packaged STATIC artifact itself ==="),
            ("build:hostile-smoke",
             "=== official static hostile-target smoke ==="),
            ("build:dist", "=== dist/ ==="),
        ])
        # Semantic anchors: init runs after the receipt exists and
        # finalize runs after the last body invocation.
        self.assertLess(
            body.index('receipt_prepare_root "$1"'),
            body.index("receipt_stage build:preflight"))
        self.assertLess(
            body.rindex('release_body > "$RECEIPT_ROOT/stdout.log"'),
            body.index("receipt_stage build:finalize"))

    def test_step_never_consults_logs(self):
        # Structural guard for the blocking review finding: the step
        # decides only from the typed record, so no log-reading tool
        # or log path may appear in it. A reintroduced grep fails
        # here before it can misattribute a stage.
        step = (ROOT / "scripts/ci/release-build-step.sh").read_text()
        for marker in ("grep", "tail -n", "stdout.log", "stderr.log",
                       "build_stage_suffix"):
            self.assertNotIn(marker, step)

    def test_only_completion_header_stays_a_bare_echo(self):
        # Every stage transition goes through the typed helper; the
        # completion marker is log-only by design. A future stage
        # added with a bare echo fails here and must use the helper.
        body = (ROOT / "scripts/build-release.sh").read_text()
        self.assertEqual(
            re.findall(r'^echo "(=== .* ===)"$', body, re.M),
            ["=== build-release: ALL OK ==="])

    def test_stage_helper_writes_record_then_header(self):
        # Behavioral mechanics of the writer helper: record bytes
        # exact, header echoed after, overwrite wins, headerless
        # transition silent, unwritable root refuses without print.
        script = (ROOT / "scripts/build-release.sh").read_text()
        start = script.index("receipt_stage() {")
        end = script.index("\n}\n", start) + len("\n}\n")
        harness = self.base / "stage-helper.sh"
        harness.write_text(
            "set -eu\nRECEIPT_ROOT=$1; shift\n" + script[start:end]
            + 'receipt_stage "$@" || echo "REFUSED:$?"\n')
        root = self.base / "helper-root"
        root.mkdir()
        result = subprocess.run(
            ["sh", str(harness), str(root),
             "build:discover", "=== human header ==="],
            text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((root / "stage").read_bytes(),
                         b"build:discover\n")
        self.assertEqual(result.stdout, "=== human header ===\n")
        result = subprocess.run(
            ["sh", str(harness), str(root), "build:finalize"],
            text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((root / "stage").read_bytes(),
                         b"build:finalize\n")
        self.assertEqual(result.stdout, "")
        missing = self.base / "helper-missing"
        result = subprocess.run(
            ["sh", str(harness), str(missing),
             "build:discover", "=== human header ==="],
            text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "REFUSED:1\n")

    def test_failed_body_logs_name_the_furthest_stage_and_dump_the_tails(self):
        # The release body redirects into the receipt logs, which no
        # step prints or uploads; finalize must surface the real error
        # instead of only the "ledger was not recorded" symptom.
        script = (ROOT / "scripts/build-release.sh").read_text()
        start = script.index("receipt_dump_body_logs() {")
        end = script.index("\n}\n", start) + len("\n}\n")
        harness = self.base / "dump.sh"
        harness.write_text(script[start:end] + 'receipt_dump_body_logs; echo "dump_rc=$?"\n')
        root = self.base / "receipt"
        root.mkdir()
        (root / "stdout.log").write_text(
            "=== release privacy gate ===\n"
            "=== p11scope-discover: dynamic glibc + dynamic musl builds ===\n")
        (root / "stderr.log").write_text("docker: error pulling image\n")
        env = {**self.env, "RECEIPT_ROOT": str(root)}
        result = subprocess.run(["sh", str(harness)], env=env, text=True,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("dump_rc=0", result.stdout)
        self.assertIn("furthest stage and log tails follow", result.stderr)
        self.assertIn("furthest stage: === p11scope-discover: dynamic glibc + dynamic musl builds ===",
                      result.stderr)
        self.assertIn("--- tail: stderr.log ---", result.stderr)
        self.assertIn("docker: error pulling image", result.stderr)
        self.assertIn("--- tail: stdout.log ---", result.stderr)
        # Guarded reads: missing logs stay silent, never a new failure.
        (root / "stdout.log").unlink()
        (root / "stderr.log").unlink()
        result = subprocess.run(["sh", str(harness)], env=env, text=True,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        # Finalize dumps only on a failed body, never on success (0)
        # or a sealed-environment refusal (77, which already explains
        # itself).
        finalize = script[script.index("receipt_finalize() {"):]
        self.assertIn('t4_entry=$t4_result', finalize)
        self.assertIn('[ "$t4_entry" -ne 0 ] && [ "$t4_entry" -ne 77 ]', finalize)
        self.assertIn("receipt_dump_body_logs", finalize)

    def test_full_package_is_uploadable_while_p0_fails(self):
        self.prepare_package_children()
        full_result, full_public = self.assemble("full", fail_mode="p0")
        p0_result, p0_public = self.assemble("p0", fail_mode="p0")
        self.assertEqual(full_result.returncode, 0, full_result.stderr)
        self.assertTrue((full_public / "RELEASE.json").is_file())
        self.assertEqual(p0_result.returncode, 37)
        self.assertFalse(p0_public.exists())
        package = workflow()["jobs"]["package"]
        self.assertEqual(package["needs"], "validate")
        self.assertIs(package["strategy"]["fail-fast"], False)
        upload = next(item for item in package["steps"] if item.get("uses", "").startswith("actions/upload-artifact@"))
        self.assertNotIn("if", upload, "each successful matrix member uploads immediately")
        self.assertEqual(upload["with"]["path"], "${{ runner.temp }}/release-evidence/${{ matrix.public }}/")
        self.assertEqual(upload["with"]["name"], "${{ matrix.artifact }}")
        self.assertEqual(upload["with"]["if-no-files-found"], "error")

    def test_workflow_is_manual_only_pinned_read_only_and_has_no_duplicate_gates(self):
        self.assertTrue(WORKFLOW.is_file(), "the package-only workflow is missing")
        document = workflow()
        trigger = document.get("on", document.get(True))
        self.assertEqual(set(trigger), {"workflow_dispatch", "workflow_call"})
        inputs = trigger["workflow_dispatch"]["inputs"]
        self.assertEqual(set(inputs), {"accepted_ci_run_id", "accepted_pkcs11_full_run_id",
                                       "capture_mode", "jobs"})
        self.assertTrue(inputs["accepted_ci_run_id"]["required"])
        self.assertFalse(inputs["accepted_pkcs11_full_run_id"].get("required", False))
        self.assertEqual(str(inputs["accepted_pkcs11_full_run_id"].get("default", "")), "")
        call_inputs = trigger["workflow_call"]["inputs"]
        self.assertEqual(set(call_inputs), {"accepted_ci_run_id", "accepted_pkcs11_full_run_id",
                                            "capture_mode", "jobs"})
        self.assertEqual(inputs["capture_mode"]["options"], ["full", "p0", "both"])
        self.assertEqual(inputs["capture_mode"]["default"], "both")
        self.assertEqual(str(inputs["jobs"]["default"]), "2")
        self.assertEqual(document["permissions"], {"contents": "read", "actions": "read"})
        self.assertEqual(set(document["jobs"]), {"validate", "package", "attest", "install-test",
                                                "container-image"})
        standard = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        self.assertLessEqual({"plan", "gate"}, set(standard["jobs"]))
        pins = {item["uses"]
                for path in (ROOT / ".github/workflows").glob("*.yml") if path != WORKFLOW
                for job in yaml.safe_load(path.read_text())["jobs"].values()
                for item in job.get("steps", ()) if "uses" in item}
        # The provenance attestation is package-preview-only (no check workflow
        # attests); its pin is allowlisted here, pinned by full commit SHA.
        pins.add("actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8")
        self.assertIn("actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2",
                      WORKFLOW.read_text(), "the attest pin must carry its version comment")
        for name, job in document["jobs"].items():
            self.assertEqual(job["runs-on"], "ubuntu-26.04")
            self.assertEqual(job["steps"][0]["with"]["fetch-depth"], 0)
            for item in job["steps"]:
                if "uses" in item:
                    self.assertIn(item["uses"], pins, f"unreviewed action in {name}")
        # Attestation writes stay on the attest job only; nothing else gains
        # id-token or attestations. The registry write lives in the
        # tag-triggered container-publish workflow only: this reusable
        # workflow (called by ordinary push CI) must never hold
        # packages:write, or the caller grant would hand publish rights to
        # every push run. The image build itself inherits the read-only top
        # level and can never push.
        self.assertEqual(document["jobs"]["attest"]["permissions"],
                         {"contents": "read", "actions": "read",
                          "id-token": "write", "attestations": "write"})
        for name, job in document["jobs"].items():
            self.assertNotIn("packages", job.get("permissions", {}),
                             f"{name} must never hold packages:write")
        self.assertNotIn("packages", document["permissions"])
        self.assertNotIn("docker push", WORKFLOW.read_text(),
                         "only container-publish may push")
        self.assertNotIn("ghcr.io", WORKFLOW.read_text(),
                         "only container-publish may name the registry")
        for name in ("validate", "package", "install-test", "container-image"):
            self.assertNotIn("permissions", document["jobs"][name],
                             f"{name} must inherit the read-only top-level permissions")
        attest = document["jobs"]["attest"]
        self.assertEqual(attest["needs"], "package")
        downloads = [item for item in attest["steps"] if "download-artifact" in item.get("uses", "")]
        self.assertEqual(len(downloads), 1)
        # The download must fetch every built mode's artifact (FULL and P0
        # share the release-preview-public-assets* prefix); a bare name
        # would drop one mode's files, and merging would mix their trees.
        self.assertEqual(downloads[0]["with"].get("pattern"), "release-preview-public-assets*")
        self.assertIs(downloads[0]["with"].get("merge-multiple"), False)
        self.assertEqual(downloads[0]["with"].get("path"), "./attested")
        subjects = [item for item in attest["steps"] if "attest-build-provenance" in item.get("uses", "")]
        self.assertEqual(len(subjects), 1)
        # The attestation subject must cover every downloaded file; a
        # narrowed path would leave release files unattested.
        self.assertEqual(subjects[0]["with"].get("subject-path"), "./attested/**/*")
        install = document["jobs"]["install-test"]
        # One leg per selected build mode: the install proof runs for
        # every mode in the package matrix (full, p0, or both), each
        # downloading its own artifact. A single-leg job with mode
        # conditions collapses the proof to FULL.
        self.assertEqual(install["needs"], ["validate", "package"])
        self.assertEqual(
            install["strategy"]["matrix"],
            "${{ fromJSON(needs.validate.outputs.matrix) }}",
        )
        self.assertIs(install["strategy"].get("fail-fast"), False)
        self.assertIn("matrix.mode", install["name"])
        downloads = [item for item in install["steps"]
                     if "download-artifact" in item.get("uses", "")]
        self.assertEqual(len(downloads), 1)
        self.assertEqual(downloads[0]["with"].get("name"), "${{ matrix.artifact }}")
        self.assertEqual(downloads[0]["with"].get("path"), "./install-test")
        for item in install["steps"]:
            self.assertNotIn("capture_mode", item.get("if", ""),
                             "install-test legs must not filter modes by input")
        bodies = "\n".join(item.get("run", "") for item in install["steps"])
        for marker in ("apt-get install", "p11scope --version", "p11scope doctor",
                       'test "$code" -eq 0', "capture available",
                       "Binary: /usr/bin/p11scope", "missing CAP_BPF", "setcap",
                       "cmp /usr/bin/p11scope", 'check-capture-evidence.py" clean-metrics',
                       "check-count-multiset.py", "softhsm2-util --init-token",
                       "set -- p11scope_*.deb", "set -- p11scope-*.rpm",
                       'test "$#" -eq 1',
                       "p11scope-discover --version", "apt-get remove",
                       "fedora:44", "dnf install", "dnf remove"):
            self.assertIn(marker, bodies, f"install test must {marker}")

    def test_container_image_builds_from_the_packaged_full_binary_without_network(self):
        self.assertTrue(WORKFLOW.is_file(), "the package-only workflow is missing")
        document = workflow()
        image = document["jobs"]["container-image"]
        # The image holds the FULL binary, so it waits for the whole package
        # matrix (a P0 failure withholds the image, like the release); a
        # p0-only dispatch has no FULL bytes and skips the job instead of
        # building from anything else.
        self.assertEqual(image["needs"], "package")
        self.assertEqual(image.get("if"), "${{ inputs.capture_mode != 'p0' }}")
        downloads = [item for item in image["steps"] if "download-artifact" in item.get("uses", "")]
        self.assertEqual(len(downloads), 1)
        self.assertEqual(downloads[0]["with"].get("name"), "release-preview-public-assets")
        bodies = "\n".join(item.get("run", "") for item in image["steps"])
        for marker in ("sha256sum --check SHA256SUMS",
                       "p11scope-[0-9]*-x86_64-linux-musl.tar.gz",
                       "static-pie linked",
                       "deploy/Dockerfile.observer-release",
                       "TARBALL_SHA256",
                       "--build-arg",
                       "docker pull",
                       "docker build --network=none",
                       "SOURCE_DATE_EPOCH",
                       "rewrite-timestamp=true,unpack=false",
                       "--provenance=false",
                       "scratch"):
            self.assertIn(marker, bodies, f"container-image must {marker}")
        # The image builds from the packaged tarball with the release
        # Dockerfile: the staging step copies the tarball and the entry
        # script, and the Dockerfile installs licenses, notices and
        # RELEASE.json from the verified tarball bytes.
        for marker in ("k8s-profile-entry.sh", "TARBALL="):
            self.assertIn(marker, bodies, f"container-image staging must {marker}")
        # The base image reference stays single-sourced in the Dockerfile;
        # the job parses it out instead of carrying its own copy.
        self.assertIn("FROM", bodies)
        self.assertNotIn("docker push", bodies, "only container-publish may push")
        self.assertNotIn("ghcr.io", bodies, "only container-publish may name the registry")
        # Smoke: the image runs the observer entrypoint, reports doctor and
        # completes a short inventory --system with SoftHSM on the runner.
        for marker in ("docker run", "--version", "doctor", "inventory --system",
                       "inventory_code=$?", 'test "$inventory_code" -eq 0',
                       "verify-container-image.sh --image p11scope-observer:preview",
                       "--require five-cap-exact --require recovery-var-tmp",
                       "softhsm", "p11scope/inventory/v1"):
            self.assertIn(marker, bodies, f"container-image smoke must {marker}")
        uploads = [item for item in image["steps"] if "upload-artifact" in item.get("uses", "")]
        self.assertEqual(len(uploads), 1)
        self.assertEqual(uploads[0]["with"].get("name"), "container-image-tarball")
        self.assertEqual(uploads[0]["with"].get("if-no-files-found"), "error")
        # The saved tarball carries the image ID beside the bytes so the
        # smoke-tested bytes stay identifiable; publishing (with its own
        # re-identification) lives in container-publish.yml.
        self.assertIn("image-id", bodies)

    def test_container_image_selects_only_the_observer_tarball(self):
        self.assertTrue(WORKFLOW.is_file(), "the package-only workflow is missing")
        body = step("Verify and stage the packaged FULL musl observer", "container-image")["run"]
        patterns = [line.split("set -- ", 1)[1].strip() for line in body.splitlines()
                    if line.strip().startswith("set -- p11scope-")]
        self.assertTrue(patterns, "the staging step must select the packaged tarball by glob")
        fixture = self.base / "tarballs"
        fixture.mkdir()
        observer = "p11scope-0.7.0-x86_64-linux-musl.tar.gz"
        (fixture / observer).write_text("observer")
        (fixture / "p11scope-discover-0.7.0-x86_64-linux-musl.tar.gz").write_text("discover")
        # The first selection runs before extraction, when both musl tarballs
        # the packager emits are present; it must yield exactly the observer
        # one, or the `test "$#" -eq 1` gate fails the job on every run.
        selected = sorted(path.name for path in fixture.glob(patterns[0]))
        self.assertEqual(selected, [observer])

CAPTURE_STEP = "Prove the installed DEB bytes with a real capture"
SAVED_RC = re.compile(r"\|\| (\w*rc)=\$\?$")


def chown_handbacks(document):
    """(job, step, waits, chown index, run lines) per output hand-back.

    ``waits`` are the step's ``wait`` lines before the ``chown``: the
    background commands whose failure would otherwise abort the step
    under ``set -e`` before the hand-back.
    """
    sites = []
    for job_name, job in document["jobs"].items():
        for item in job.get("steps", []):
            lines = [line.strip() for line in item.get("run", "").splitlines()]
            for index, line in enumerate(lines):
                if "chown" not in line:
                    continue
                waits = [text for text in lines[:index] if text.startswith("wait ")]
                sites.append((job_name, item.get("name", ""), waits, index, lines))
    return sites


class CaptureHandbackTests(unittest.TestCase):
    """The DEB capture cell saves each exit code before its hand-back.

    Before, ``wait "$opid"`` under ``set -e`` aborted the step on a
    failing observer before its ``chown``, as the privileged cells did
    (``test_privileged_tests_workflow.CellOutputHandbackTests``).
    """

    def test_every_hand_back_follows_saved_exit_codes(self):
        sites = chown_handbacks(workflow())
        self.assertEqual([(job, name) for job, name, *_ in sites],
                         [("install-test", CAPTURE_STEP)])
        for job, name, waits, index, lines in sites:
            self.assertTrue(waits, (job, name))
            for wait in waits:
                match = SAVED_RC.search(wait)
                self.assertIsNotNone(match, (job, name, wait))
                rc = match.group(1)
                self.assertIn(f"{rc}=0", lines[:index], (job, name, rc))
                self.assertIn(f'if [ "${rc}" -ne 0 ]; then exit "${rc}"; fi',
                              lines[index + 1:], (job, name, rc))

    def run_handback(self, observer_rc, harness_rc, observed=True):
        _, _, _, index, lines = chown_handbacks(workflow())[0]
        start = lines.index("cell_rc=0")
        end = max(i for i, text in enumerate(lines) if text.startswith("if [ ") and "exit" in text)
        with tempfile.TemporaryDirectory(prefix="p11scope-handback-") as temporary:
            work = Path(temporary)
            if observed:
                (work / "observed.json").write_text("{}")
            log = work / "sudo.log"
            script = "\n".join([
                "set -euo pipefail",
                f'work="{work}"',
                f'sudo() {{ printf "%s\\n" "$*" >>"{log}"; }}',
                f"(exit {observer_rc}) & opid=$!",
                f"(exit {harness_rc}) & hpid=$!",
                *lines[start:end + 1],
            ])
            result = subprocess.run(["bash", "-c", script], check=False)
            handed = log.read_text() if log.exists() else ""
        return result.returncode, handed

    def test_a_failing_observer_still_hands_its_output_back(self):
        code, handed = self.run_handback(7, 0)
        self.assertEqual(code, 7)
        self.assertIn("-n chown", handed)

    def test_a_failing_harness_still_hands_the_output_back(self):
        code, handed = self.run_handback(0, 5)
        self.assertEqual(code, 5)
        self.assertIn("-n chown", handed)

    def test_the_observer_code_wins_over_the_harness_code(self):
        self.assertEqual(self.run_handback(7, 5)[0], 7)

    def test_a_clean_cell_hands_back_and_passes(self):
        code, handed = self.run_handback(0, 0)
        self.assertEqual(code, 0)
        self.assertEqual(len(handed.splitlines()), 1)
        self.assertRegex(handed, r"^-n chown \d+:\d+ \S+/observed\.json\n$")

    def test_a_missing_output_keeps_the_observer_code(self):
        self.assertEqual(self.run_handback(7, 0, observed=False), (7, ""))


if __name__ == "__main__":
    unittest.main()
