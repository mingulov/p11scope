#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Package-only orchestration at the real helper and extracted shell seams."""

import copy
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
FULL_JOB = "pkcs11-check-full"
REQUIRED = (
    "dedupe", "lint", "audit", "tests", "bpf-noninterference", "scripts", "archive-log",
    "contracts-1", "contracts-2", "contracts-3", "contracts-4",
    "contracts-5", "contracts-6", "contracts-7", "contracts-8",
    "coverage (rest)", "coverage (contracts:1/6)", "coverage (contracts:2/6)",
    "coverage (contracts:3/6)", "coverage (contracts:4/6)",
    "coverage (contracts:5/6)", "coverage (contracts:6/6)", "coverage-report",
)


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
            "run_attempt": ATTEMPT, "repository": {"full_name": REPOSITORY},
            "head_repository": {"full_name": REPOSITORY},
            "head_commit": {"id": self.sha, "tree_id": self.tree},
        }
        self.jobs = [self.job(index, name) for index, name in enumerate(REQUIRED, 1)]
        self.full_run = {
            "id": FULL_RUN_ID, "workflow_id": PRIV_WORKFLOW_ID,
            "path": ".github/workflows/privileged-tests.yml",
            "status": "completed", "conclusion": "success", "head_sha": self.sha,
            "run_attempt": ATTEMPT, "repository": {"full_name": REPOSITORY},
            "head_repository": {"full_name": REPOSITORY},
            "head_commit": {"id": self.sha, "tree_id": self.tree},
        }
        self.full_jobs = [self.job(500, FULL_JOB, run_id=FULL_RUN_ID)]
        (self.bin / "gh").write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
api = pathlib.Path(os.environ["FAKE_API"])
with open(os.environ["FAKE_REQUESTS"], "a") as out:
    out.write(json.dumps(sys.argv[1:]) + "\\n")
path = sys.argv[-1]
if "/attempts/" in path:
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
        return subprocess.run([
            sys.executable, "-I", str(HELPER), "--repository", REPOSITORY,
            "--sha", self.sha, "--accepted-ci-run-id", str(RUN_ID), *extra,
        ], cwd=self.repo, env=self.env, text=True, capture_output=True, timeout=10)

    def outputs(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return dict(line.split("=", 1) for line in result.stdout.splitlines())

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
        calls = [json.loads(line) for line in self.requests.read_text().splitlines()]
        self.assertEqual([call[-1] for call in calls], [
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
        calls = [json.loads(line) for line in self.requests.read_text().splitlines()]
        self.assertEqual([call[-1] for call in calls], [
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
        calls = [json.loads(line) for line in self.requests.read_text().splitlines()]
        # CI validated first (four calls), then the missing FULL ID refused
        # before any FULL API call.
        self.assertEqual(len(calls), 4)
        self.assertTrue(all("privileged-tests" not in call[-1] for call in calls))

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

    def test_delivery_only_green_ci_cannot_qualify_as_ordinary_checks(self):
        self.jobs = [job for job in self.jobs if job["name"] == "dedupe"]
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
        self.git("add", "scripts")
        self.git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "fixture: validation helper")
        self.sha = self.git("rev-parse", "HEAD").strip()
        self.tree = self.git("rev-parse", "HEAD^{tree}").strip()
        self.run.update(head_sha=self.sha, head_commit={"id": self.sha, "tree_id": self.tree})
        for job in self.jobs:
            job["head_sha"] = self.sha
        self.write_api()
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
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["FAKE_EVENTS"], "a") as log:
    log.write(json.dumps([name, args]) + "\\n")
def value(option):
    return args[args.index(option) + 1]
if name == "build-release.sh":
    mode = value("--capture-mode")
    if os.environ.get("FAIL_CHILD") == "builder" or mode == os.environ.get("FAIL_MODE"):
        # Like the real driver, the receipt root exists for every
        # body failure; only the stdout log depends on progress.
        receipt = pathlib.Path(args[-1])
        receipt.mkdir()
        headers = os.environ.get("FAIL_HEADERS")
        if headers is not None:
            (receipt / "stdout.log").write_text(headers + "\\n")
        sys.exit(37)
    receipt = pathlib.Path(args[-1])
    receipt.mkdir()
    (receipt / "status").write_text("1\\n" if os.environ.get("FAIL_CHILD") == "receipt" else "0\\n")
    (receipt / "facts.log").write_text(mode + " " + value("--jobs"))
    (receipt / "private.log").write_text("private capture material")
elif name == "export-source.py":
    if os.environ.get("FAIL_CHILD") == "source": sys.exit(39)
    pathlib.Path(value("--output")).write_bytes(b"genuine-source-stand-in")
elif name == "release-notices.py":
    if os.environ.get("FAIL_CHILD") == "notices": sys.exit(41)
    pathlib.Path(value("--output")).mkdir()
else:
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
                   fail_headers=None, tag=""):
        self.assertTrue(WORKFLOW.is_file(), "the package-only workflow is missing")
        runner = self.base / (mode + "-" + (failure or fail_mode or "success") + tag)
        runner.mkdir()
        public = "public" if mode == "full" else "public-p0"
        env = {**self.env, "RUNNER_TEMP": str(runner), "CAPTURE_MODE": mode,
               "BUILD_JOBS": jobs, "PUBLIC_DIRECTORY": public,
               "FAIL_CHILD": failure, "FAIL_MODE": fail_mode}
        if fail_headers is not None:
            env["FAIL_HEADERS"] = fail_headers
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
        # receipt log here, so the build failure is unattributed
        # preflight; the receipt failure surfaces through the package
        # stage, which is the stage that exited.
        self.prepare_package_children()
        result, public = self.assemble("full")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.summary_of(public).read_text(),
                         "privacy canary passed\n")
        for failure, status, token in (
                ("builder", 37, "build:preflight"),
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

    def test_builder_failure_attributes_the_furthest_body_header(self):
        # The build token refines to the furthest release-body header
        # in the receipt stdout log; sub-script lane headers never
        # match, and a log without a known header -- or log-shaped
        # hostile text -- falls back to preflight, never to raw log
        # bytes. Every (header, token) row runs the real step.
        self.prepare_package_children()
        rows = (
            ("=== release privacy gate ===", "build:privacy-gate"),
            ("=== p11scope: dynamic-build attach correctness ===",
             "build:attach-e2e"),
            ("=== p11scope: isolated safe-only official static build ===",
             "build:static-build"),
            ("=== p11scope-discover: dynamic glibc + dynamic musl builds ===",
             "build:discover"),
            ("=== packaged discovery helper smoke ===",
             "build:helper-smoke"),
            ("=== p11scope: smoke run of the packaged STATIC artifact itself ===",
             "build:static-smoke"),
            ("=== official static hostile-target smoke ===",
             "build:hostile-smoke"),
            ("=== dist/ ===", "build:dist"),
            # A finished body that still exits nonzero failed in
            # finalize, not in the body.
            ("=== build-release: ALL OK ===", "build:finalize"),
        )
        for index, (header, token) in enumerate(rows):
            with self.subTest(header=header):
                # Earlier headers plus interleaved sub-script lane
                # headers prove the furthest BODY header wins.
                log = "\n".join([
                    "=== release privacy gate ===",
                    "=== owned-default-metrics (default owned metrics) ===",
                    "=== build ===",
                    header,
                    "=== some-later-sub-script-lane (default trace) ===",
                ])
                result, public = self.assemble(
                    "full", failure="builder", fail_headers=log,
                    tag=f"-{index}")
                self.assertEqual(result.returncode, 37,
                                 result.stdout + result.stderr)
                self.assertEqual(
                    self.summary_of(public).read_text(),
                    f"step failed at stage {token}; exit 37; "
                    "output withheld\n")
        # No known header anywhere: only sub-script lanes, hostile
        # lookalikes, an empty log. All preflight, none echoed.
        hostile = "=== release privacy gate ===\n".replace("gate", "gate ")
        for index, log in enumerate((
                "=== owned-default-metrics (default owned metrics) ===\n"
                "=== build ===",
                hostile + "===  ===\n=== x === y ===",
                "",
                "plain text without headers\n",
        )):
            with self.subTest(log=log):
                result, public = self.assemble(
                    "full", failure="builder", fail_headers=log,
                    tag=f"-fallback-{index}")
                self.assertEqual(result.returncode, 37,
                                 result.stdout + result.stderr)
                summary = self.summary_of(public).read_text()
                self.assertEqual(
                    summary,
                    "step failed at stage build:preflight; exit 37; "
                    "output withheld\n")
                self.assertNotIn("owned-default-metrics", summary)

    def test_build_headers_stay_in_sync_with_the_release_body(self):
        # The step maps the release body's own === headers; if the
        # body renames one, the mapping must follow in the same patch
        # instead of silently degrading to preflight.
        body = (ROOT / "scripts/build-release.sh").read_text()
        headers = re.findall(r'^echo "(=== .* ===)"$', body, re.M)
        self.assertEqual(len(headers), 9)
        self.assertEqual(len(set(headers)), 9)
        step_body = (ROOT / "scripts/ci/release-build-step.sh").read_text()
        matched = re.findall(r"-e '(=== .* ===)'", step_body)
        self.assertEqual(len(matched), 9)
        self.assertEqual(set(matched), set(headers))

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
        ordinary = set(standard["jobs"]) - {"contracts", "coverage", "privileged-e2e", "release-preview", "quarantine",
                                             "package-delivery", "docker-delivery", "kubernetes-delivery"}
        ordinary.update(f"contracts-{index}" for index in standard["jobs"]["contracts"]["strategy"]["matrix"]["shard"])
        ordinary.update(f"coverage ({partition})" for partition in standard["jobs"]["coverage"]["strategy"]["matrix"]["partition"])
        self.assertEqual(ordinary, set(REQUIRED), "new CI gates must update the acceptance helper and its controls")
        pins = {item["uses"] for job in standard["jobs"].values() for item in job.get("steps", ()) if "uses" in item}
        # The provenance attestation is package-preview-only (ci.yml never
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

if __name__ == "__main__":
    unittest.main()
