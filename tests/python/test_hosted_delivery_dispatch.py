#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Exercise the registered dispatcher and exact local reusable-call surface.

The dedupe body is the actual workflow shell, using an owned API transport
and real jq. No CI dispatch, artifact acquisition or runner is invoked.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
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
    def dedupe(self, event="workflow_dispatch", task="checks", prior="none",
               ref="refs/heads/main", full=False):
        with tempfile.TemporaryDirectory(prefix="delivery-dispatch-") as directory:
            base = Path(directory)
            tools = base / "tools"
            tools.mkdir()
            gh = tools / "gh"
            gh.write_text("#!" + sys.executable + "\n" + '''
import json, os, subprocess, sys
from pathlib import Path
args=sys.argv[1:]
base=Path(os.environ['STUB_API'])
with (base/'calls').open('a') as out: out.write(json.dumps(args)+'\\n')
assert args[0]=='api'
if os.environ['PRIOR']=='error': sys.exit(1)
endpoint=args[1]
if endpoint.endswith('/runs/42'):
    value={'workflow_id':71}
elif '/workflows/71/runs?' in endpoint:
    scenario = os.environ['PRIOR']
    rows=[] if scenario=='none' else [{'id':1, 'status':'in_progress' if scenario.startswith('active') else 'completed',
        'conclusion':'success', 'event':'push' if scenario in ('active-fast', 'fast') else 'workflow_dispatch',
        'head_branch':'dev/v0.8.2' if scenario in ('active-fast', 'fast') else 'main'}]
    value={'workflow_runs':rows}
elif endpoint.endswith('/runs/1/jobs?per_page=100'):
    scenario = os.environ['PRIOR']
    if scenario == 'delivery':
        names = ['dedupe', 'package-delivery / validate', 'package-delivery / package-full']
    else:
        names = ['lint', 'bpf-noninterference', 'coverage-report']
    if scenario == 'fast-other-name':
        names[-1] = 'coverage-report (not run)'
    value={'jobs':[{'name':name,'conclusion':'skipped' if scenario=='fast' and name=='coverage-report' else 'success'} for name in names]}
else: sys.exit(91)
query=args[args.index('--jq')+1]
answer=subprocess.run(['jq','-r',query],input=json.dumps(value),text=True,capture_output=True,check=True)
sys.stdout.write(answer.stdout)
''')
            gh.chmod(0o755)
            output, summary = base / "output", base / "summary"
            env = os.environ | {"PATH": str(tools) + os.pathsep + os.environ["PATH"],
                "STUB_API": str(base), "PRIOR": prior, "DELIVERY_TASK": task,
                "GITHUB_EVENT_NAME": event, "GITHUB_REF": ref, "FULL_REQUESTED": str(full).lower(),
                "GITHUB_REPOSITORY": "mingulov/p11scope",
                "GITHUB_RUN_ID": "42", "GITHUB_SHA": "a" * 40,
                "GITHUB_SERVER_URL": "https://github.com", "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(summary)}
            body = workflow()["jobs"]["dedupe"]["steps"][0]["run"]
            result = subprocess.run(["bash", "-c", body], env=env, cwd=ROOT,
                                    text=True, capture_output=True, timeout=10)
            values = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
            calls = [json.loads(row) for row in (base / "calls").read_text().splitlines()] if (base / "calls").exists() else []
            return result, values, summary.read_text() if summary.exists() else "", calls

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
        self.assertEqual(data["jobs"]["dedupe"]["env"]["DELIVERY_TASK"], "${{ inputs.delivery_task || 'checks' }}")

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

    def test_delivery_selection_skips_checks_without_querying_or_claiming_coverage(self):
        for task in CALLS:
            with self.subTest(task=task):
                result, output, summary, calls = self.dedupe(task=task)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output, {"run": "false", "tier": "delivery"})
                self.assertIn(task, summary)
                self.assertNotIn("passed", summary)
                self.assertEqual(calls, [])

    def test_push_pr_and_default_manual_keep_check_selection(self):
        for event, task in (("push", "checks"), ("push", "packages"),
                            ("pull_request", "docker"), ("workflow_dispatch", "checks")):
            with self.subTest(event=event, task=task):
                result, output, _, _ = self.dedupe(event=event, task=task)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output, {"run": "true", "tier": "full"})

    def test_green_delivery_run_cannot_dedupe_push_checks(self):
        result, output, summary, calls = self.dedupe(event="push", prior="delivery")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output, {"run": "true", "tier": "full"})
        self.assertNotIn("already passed", summary)
        self.assertEqual(len(calls), 3)

    def test_scheduled_runs_execute_the_check_matrix_without_api(self):
        # The daily schedule short-circuits the dedupe lookup like any
        # non-push event: no earlier-run probe, the matrix just runs.
        result, output, summary, calls = self.dedupe(event="schedule")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output, {"run": "true", "tier": "full"})
        self.assertIn("schedule run: the check matrix runs", summary)
        self.assertEqual(calls, [])

    def test_successful_ordinary_checks_still_dedupe_and_api_errors_run_checks(self):
        result, output, summary, _ = self.dedupe(event="push", prior="ordinary")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output, {"run": "false", "tier": "full"})
        self.assertIn("already passed the full check matrix", summary)
        result, output, _, _ = self.dedupe(event="push", prior="error")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output, {"run": "true", "tier": "full"})

    def test_legacy_manual_jobs_cannot_run_alongside_delivery(self):
        jobs = workflow()["jobs"]
        # ci-speed B narrows release-preview further (off on dev fast-lane
        # runs); the delivery-exclusion shape stays exact for both jobs.
        fast_lane = " && (!startsWith(github.ref, 'refs/heads/dev/v') || inputs.full == true)"
        for identifier, flag, extra in (("release-preview", "release_preview", fast_lane), ("privileged-e2e", "privileged_e2e", "")):
            with self.subTest(identifier=identifier):
                self.assertEqual(jobs[identifier]["if"], "${{ github.event_name == 'workflow_dispatch' && inputs.delivery_task == 'checks' && inputs." + flag + extra + " }}")

    def test_event_routes_using_the_actual_dedupe_step(self):
        cases = (
            ("push", "refs/heads/dev/v0.8.2", False, "fast"),
            ("push", "refs/heads/dev/v0.9.0", False, "fast"),
            ("push", "refs/heads/DEV/v0.9.0", False, "fast"),
            ("workflow_dispatch", "refs/heads/dev/v0.8.2", False, "fast"),
            ("workflow_dispatch", "refs/heads/dev/v0.8.2", True, "full"),
            ("push", "refs/heads/main", False, "full"),
            ("push", "refs/heads/rc/v0.8.2", False, "full"),
            ("push", "refs/heads/test/v082-exact", False, "full"),
            ("pull_request", "refs/pull/42/merge", False, "full"),
            ("merge_group", "refs/heads/gh-readonly-queue/main/pr-42", False, "full"),
            ("schedule", "refs/heads/main", False, "full"),
        )
        for event, ref, full, tier in cases:
            with self.subTest(event=event, ref=ref, full=full):
                result, output, summary, calls = self.dedupe(event=event, ref=ref, full=full)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output, {"tier": tier, "run": "true"})
                self.assertIn(tier.upper(), summary)
                if tier == "fast" or event != "push":
                    self.assertEqual(calls, [])

    def test_fast_skipped_coverage_cannot_dedupe_full_push(self):
        for prior in ("fast", "fast-other-name"):
            with self.subTest(prior=prior):
                result, output, summary, _ = self.dedupe(event="push", prior=prior)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output, {"run": "true", "tier": "full"})
                self.assertNotIn("already passed", summary)

    def test_full_push_does_not_wait_on_active_fast_or_ambiguous_dispatch(self):
        for prior in ("active-fast", "active-manual"):
            with self.subTest(prior=prior):
                result, output, summary, calls = self.dedupe(event="push", prior=prior)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output, {"run": "true", "tier": "full"})
                self.assertNotIn("already passed", summary)
                self.assertEqual(len(calls), 2)

    def test_invalid_manual_delivery_choice_fails_without_side_effects(self):
        result, output, _, calls = self.dedupe(task="other")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(output, {})
        self.assertEqual(calls, [])

    def test_ordinary_ci_never_holds_package_publish_rights(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertNotIn("packages: write", text,
                         "ordinary push CI must never hold package-publish rights; "
                         "registry publishing lives in the tag-triggered "
                         "container-publish workflow only")


if __name__ == "__main__":
    unittest.main()
