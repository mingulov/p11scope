#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Exercise the registered dispatcher and exact local reusable-call surface.

The plan body is the actual workflow shell and plan script, with reuse off so
that no API is asked. No CI dispatch, artifact acquisition or runner is
invoked.
"""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
CALLS = {
    "packages": ("package-delivery", "package-preview", {
        "accepted_ci_run_id": "${{ inputs.accepted_ci_run_id }}",
        "capture_mode": "${{ inputs.capture_mode }}", "jobs": "${{ inputs.delivery_jobs }}"}),
    "docker": ("docker-delivery", "docker-runtime", {"preview_run_id": "${{ inputs.artifact_run_id }}"}),
    "kubernetes": ("kubernetes-delivery", "kubernetes-runtime", {
        "candidate_sha": "${{ github.sha }}", "artifact_run_id": "${{ inputs.artifact_run_id }}",
        "run_k2": "${{ inputs.run_k2 }}"}),
}


def workflow(name="ci"):
    return yaml.load((ROOT / ".github/workflows" / (name + ".yml")).read_text(), Loader=yaml.BaseLoader)


class DispatchTests(unittest.TestCase):
    def plan(self, task="checks", release_preview=False, privileged_e2e=False):
        with tempfile.TemporaryDirectory(prefix="delivery-dispatch-") as directory:
            output = Path(directory, "output")
            env = os.environ | {"REUSE_OFF": "true", "DELIVERY_TASK": task,
                "RELEASE_PREVIEW": str(release_preview).lower(),
                "PRIVILEGED_E2E": str(privileged_e2e).lower(),
                "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(Path(directory, "summary"))}
            body = next(step["run"] for step in workflow()["jobs"]["plan"]["steps"]
                        if step.get("id") == "plan")
            result = subprocess.run(["bash", "-c", body], env=env, cwd=ROOT,
                                    text=True, capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            values = dict(line.split("=", 1) for line in output.read_text().splitlines())
            return json.loads(values["state"]), values["gate"]

    def test_dispatch_defaults_preserve_checks_and_legacy_manual_options(self):
        data = workflow()
        self.assertEqual(set(data["on"]), {"push", "pull_request", "merge_group", "schedule", "workflow_dispatch"})
        inputs = data["on"]["workflow_dispatch"]["inputs"]
        self.assertIn("delivery_task", inputs)
        self.assertEqual(inputs["delivery_task"]["options"], ["checks", "packages", "docker", "kubernetes"])
        self.assertEqual(inputs["delivery_task"]["default"], "checks")
        self.assertEqual(inputs["release_preview"]["default"], "true")
        self.assertEqual(inputs["privileged_e2e"]["default"], "false")
        self.assertEqual(inputs["capture_mode"]["options"], ["full", "p0", "both"])
        self.assertEqual(inputs["capture_mode"]["default"], "both")
        self.assertEqual(inputs["delivery_jobs"]["default"], "2")
        self.assertEqual(inputs["run_k2"]["type"], "boolean")
        self.assertEqual(inputs["run_k2"]["default"], "false")
        for name in ("accepted_ci_run_id", "artifact_run_id"):
            self.assertEqual(inputs[name]["type"], "string")

    def test_each_delivery_call_is_exact_read_only_and_independent_of_skipped_jobs(self):
        jobs = workflow()["jobs"]
        for task, (identifier, target, supplied) in CALLS.items():
            with self.subTest(task=task):
                self.assertIn(identifier, jobs)
                job = jobs[identifier]
                self.assertEqual(job["if"], "${{ github.event_name == 'workflow_dispatch' && inputs.delivery_task == '" + task + "' }}")
                self.assertEqual(job["name"], identifier)
                self.assertEqual(job["uses"], "./.github/workflows/" + target + ".yml")
                self.assertEqual(job["with"], supplied)
                # The packages call passes attestation writes through to the
                # called attest job only; every other delivery stays read-only.
                expected = {"contents": "read", "actions": "read"}
                if task == "packages":
                    expected = {**expected, "id-token": "write", "attestations": "write"}
                self.assertEqual(job["permissions"], expected)
                self.assertFalse({"needs", "steps", "runs-on", "secrets"} & job.keys())

    def test_reusable_inputs_use_supported_types_and_preserve_direct_dispatch(self):
        expected = {"package-preview": {"accepted_ci_run_id": "string", "accepted_pkcs11_full_run_id": "string", "capture_mode": "string", "jobs": "string"},
                    "docker-runtime": {"preview_run_id": "string"},
                    "kubernetes-runtime": {"candidate_sha": "string", "artifact_run_id": "string", "run_k2": "boolean"}}
        for name, types in expected.items():
            with self.subTest(name=name):
                data = workflow(name)
                self.assertEqual(set(data["on"]), {"workflow_dispatch", "workflow_call"})
                called = data["on"]["workflow_call"]
                self.assertNotIn("secrets", called)
                self.assertEqual({key: value["type"] for key, value in called["inputs"].items()}, types)
                self.assertEqual(data["permissions"], {"contents": "read", "actions": "read"})
                for job in data["jobs"].values():
                    self.assertEqual(job["runs-on"], "ubuntu-26.04")
                if name == "package-preview":
                    for trigger in ("workflow_call", "workflow_dispatch"):
                        self.assertEqual(data["on"][trigger]["inputs"]["capture_mode"]["default"], "both")
                        self.assertEqual(data["on"][trigger]["inputs"]["jobs"]["default"], "2")

    def test_a_delivery_dispatch_starts_no_check_and_claims_none(self):
        for task in CALLS:
            with self.subTest(task=task):
                state, gate = self.plan(task=task, release_preview=True, privileged_e2e=True)
                self.assertEqual(set(state.values()), {"off"})
                self.assertEqual(gate, "off")

    def test_a_check_dispatch_runs_the_checks_and_the_requested_extras(self):
        state, gate = self.plan()
        self.assertEqual(gate, "run")
        self.assertEqual({name for name, value in state.items() if value == "off"},
                         {"release_preview", "privileged_e2e"})
        state, _gate = self.plan(release_preview=True, privileged_e2e=True)
        self.assertEqual(set(state.values()), {"run"})

    def test_ordinary_ci_never_holds_package_publish_rights(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertNotIn("packages: write", text,
                         "ordinary push CI must never hold package-publish rights; "
                         "registry publishing lives in the tag-triggered "
                         "container-publish workflow only")


if __name__ == "__main__":
    unittest.main()
