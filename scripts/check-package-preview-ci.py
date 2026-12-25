#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Accept the clean package checkout for a release build.

Four verdicts, each for this content: ci `gate` from one explicit, complete
ci.yml run; privileged-tests `gate` and upgrade-cells `gate` from the runs that
prove their groups; and, for a release tag, privileged-tests `gate-full` from
one explicit FULL run.  A group counts when it ran green in the named run or
reuse_plan.covering_run proves it.
"""

import argparse
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys


WORKFLOW = ".github/workflows/ci.yml"
# Each workflow has one verdict job per release condition. It succeeds when
# every group ran green on this commit; when every group is covered by an
# earlier green run it is skipped, and the plan job says so in a step named
# after it.
PLAN_JOB = "plan"
CI_GATE = "gate"
PRIV_WORKFLOW = ".github/workflows/privileged-tests.yml"
PRIV_FULL_GATE = "gate-full"
# Proved from earlier runs alone: no run ID is named for these.
PROVED_GATES = (("privileged-tests", "gate"), ("upgrade-cells", "gate"))
# The lib cells a release needs are those of the default campaign.
RELEASE_VARIANTS = {"campaign": "default"}


def reuse_plan():
    """scripts/ci/reuse_plan.py: the one place that knows what proves a group."""
    sys.dont_write_bytecode = True  # the checkout has to stay clean
    path = Path(__file__).resolve().parent / "ci" / "reuse_plan.py"
    spec = importlib.util.spec_from_file_location("reuse_plan", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require(condition, message):
    if not condition:
        raise ValueError(message)


def positive(value):
    return type(value) is int and value > 0


def unique_object(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate API JSON key")
        result[key] = value
    return result


def api(endpoint):
    result = subprocess.run(["gh", "api", "--method", "GET", endpoint],
                            text=True, capture_output=True, timeout=30, check=True)
    value = json.loads(result.stdout, object_pairs_hook=unique_object,
                       parse_constant=lambda _: require(False, "invalid API JSON constant"))
    require(isinstance(value, dict), "API response is not an object")
    return value


def git(*arguments):
    return subprocess.check_output(["git", *arguments], text=True, stderr=subprocess.PIPE).strip()


def checkout(sha):
    require(git("rev-parse", "HEAD") == sha, "checkout does not match the selected SHA")
    require(not git("status", "--porcelain=v1", "--untracked-files=all"), "checkout is not clean")
    tree = git("rev-parse", "HEAD^{tree}")
    require(re.fullmatch(r"[0-9a-f]{40}", tree), "checkout tree is malformed")
    return tree


def check_run(run, repository, run_id, workflow_id, sha, tree):
    require(type(run.get("id")) is int and run["id"] == run_id, "wrong CI run")
    require(type(run.get("workflow_id")) is int and run["workflow_id"] == workflow_id
            and run.get("path") == WORKFLOW, "wrong CI workflow")
    require(run.get("status") == "completed" and run.get("conclusion") == "success",
            "selected CI run is not completed successfully")
    require(run.get("head_sha") == sha, "CI run is on a different SHA")
    for key in ("repository", "head_repository"):
        value = run.get(key)
        require(isinstance(value, dict) and value.get("full_name") == repository,
                "CI run is from a different repository")
    commit = run.get("head_commit")
    require(isinstance(commit, dict) and commit.get("id") == sha and commit.get("tree_id") == tree,
            "CI run does not match the checkout commit and tree")
    attempt = run.get("run_attempt")
    require(positive(attempt), "invalid CI run attempt")
    return attempt


def check_priv_run(run, repository, run_id, workflow_id, sha, tree):
    require(type(run.get("id")) is int and run["id"] == run_id, "wrong FULL run")
    require(type(run.get("workflow_id")) is int and run["workflow_id"] == workflow_id
            and run.get("path") == PRIV_WORKFLOW, "wrong FULL workflow")
    require(run.get("status") == "completed" and run.get("conclusion") == "success",
            "selected FULL run is not completed successfully")
    require(run.get("head_sha") == sha, "FULL run is on a different SHA")
    for key in ("repository", "head_repository"):
        value = run.get(key)
        require(isinstance(value, dict) and value.get("full_name") == repository,
                "FULL run is from a different repository")
    commit = run.get("head_commit")
    require(isinstance(commit, dict) and commit.get("id") == sha and commit.get("tree_id") == tree,
            "FULL run does not match the checkout commit and tree")
    attempt = run.get("run_attempt")
    require(positive(attempt), "invalid FULL run attempt")
    return attempt


def timestamp(value):
    require(isinstance(value, str), "required CI job has no execution timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def check_gate(job):
    require(job.get("status") == "completed" and job.get("conclusion") == "success",
            "required CI job did not complete successfully")
    require(timestamp(job.get("completed_at")) >= timestamp(job.get("started_at")),
            "invalid CI job execution interval")
    steps = job.get("steps")
    require(isinstance(steps, list) and steps, "required CI job did not execute steps")
    numbers = set()
    ran = False
    for step in steps:
        require(isinstance(step, dict), "invalid CI job step")
        number = step.get("number")
        name = step.get("name")
        require(positive(number) and number not in numbers and isinstance(name, str) and name,
                "invalid or duplicate CI step")
        numbers.add(number)
        require(step.get("status") == "completed" and step.get("conclusion") in ("success", "skipped"),
                "required CI job has an unsuccessful step")
        if step["conclusion"] == "success" and name not in ("Set up job", "Complete job") \
                and not name.startswith("Post "):
            ran = True
    require(ran, "required CI job did not run a gate step")


def check_verdict(jobs, gate):
    require(PLAN_JOB in jobs and gate in jobs, f"required job {gate} or {PLAN_JOB} is missing")
    check_gate(jobs[PLAN_JOB])
    if jobs[gate].get("conclusion") != "skipped":
        check_gate(jobs[gate])
        return
    require(jobs[gate].get("status") == "completed", f"job {gate} did not complete")
    covered = [step for step in jobs[PLAN_JOB]["steps"] if step["name"] == f"covered: {gate}"]
    require(len(covered) == 1 and covered[0]["conclusion"] == "success",
            f"job {gate} did not run and the plan does not call it covered")


def check_jobs(repository, run_id, attempt, sha, gate, label="CI"):
    endpoint = f"repos/{repository}/actions/runs/{run_id}/attempts/{attempt}/jobs"
    jobs = {}
    identifiers = set()
    count = None
    page = 1
    while count is None or len(jobs) < count:
        response = api(f"{endpoint}?per_page=100&page={page}")
        total = response.get("total_count")
        require(type(total) is int and total >= 0, f"invalid {label} job count")
        require(count is None or total == count, f"{label} job count changed while paging")
        count = total
        batch = response.get("jobs")
        require(isinstance(batch, list) and len(batch) == min(100, count - len(jobs)),
                f"incomplete {label} jobs page")
        for job in batch:
            require(isinstance(job, dict), f"invalid {label} job")
            name = job.get("name")
            identifier = job.get("id")
            require(isinstance(name, str) and name and name not in jobs
                    and positive(identifier) and identifier not in identifiers,
                    f"duplicate or invalid {label} job")
            require(type(job.get("run_id")) is int and job["run_id"] == run_id
                    and type(job.get("run_attempt")) is int and job["run_attempt"] == attempt
                    and job.get("head_sha") == sha, f"stale {label} job identity")
            jobs[name] = job
            identifiers.add(identifier)
        page += 1
    check_verdict(jobs, gate)
    return jobs


def check_groups(jobs, repository, repository_id, workflow, gate):
    """Every group of the gate ran green in `jobs` or is proved by another run.

    A green gate is not enough: a covered group is looked up and verified
    again, for the content of this checkout.
    """
    reuse = reuse_plan()
    table = json.loads(reuse.TABLE.read_text(encoding="utf-8"))
    spec = table["workflows"][workflow]
    entries = reuse.tree_entries(Path(git("rev-parse", "--show-toplevel")))
    for name in spec["gates"][gate]:
        group = spec["groups"][name]
        if group.get("optional"):
            continue
        names = group["job_names"]
        reusable = group.get("reuse", True)
        if all(jobs.get(job, {}).get("conclusion") == "success" for job in names):
            for job in names:
                check_gate(jobs[job])
            if reusable:
                failed = reuse.failures(api, repository, repository_id, table, workflow,
                                        name, entries, RELEASE_VARIANTS)
                require(not reuse.withdrawn_by(failed, jobs[names[0]]["run_id"],
                                               min(jobs[job]["completed_at"] for job in names)),
                        f"group {name} failed on this content after the accepted run passed it")
            continue
        require(reusable, f"group {name} did not run and is never reused")
        require(reuse.covering_run(api, repository, repository_id, table, workflow,
                                   name, entries, RELEASE_VARIANTS) is not None,
                f"{workflow} group {name} has no green run of this content")


def repository_id(run):
    value = run["repository"].get("id")
    require(positive(value), "invalid repository identity")
    return value


def canonical(pattern, description):
    def parse(value):
        if not re.fullmatch(pattern, value):
            raise argparse.ArgumentTypeError(description)
        return value
    return parse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True,
                        type=canonical(r"[A-Za-z0-9][A-Za-z0-9-]*/(?!\.{1,2}$)[A-Za-z0-9_.-]+",
                                       "expected owner/repository"))
    parser.add_argument("--sha", required=True, type=canonical(r"[0-9a-f]{40}", "expected a full commit SHA"))
    parser.add_argument("--accepted-ci-run-id", required=True,
                        type=canonical(r"[1-9][0-9]*", "expected a positive decimal CI run ID"))
    parser.add_argument("--accepted-pkcs11-full-run-id", default="",
                        type=canonical(r"(|[1-9][0-9]*)", "expected empty or a positive decimal FULL run ID"))
    parser.add_argument("--require-pkcs11-full", action="store_true",
                        help="refuse when no FULL run ID validates (release tags)")
    parser.add_argument("--capture-mode", choices=("full", "p0", "both"), default="both")
    parser.add_argument("--jobs", default="2", type=canonical(r"[1-9]|1[0-6]", "expected jobs 1 through 16"))
    args = parser.parse_args()
    try:
        tree = checkout(args.sha)
        workflow = api(f"repos/{args.repository}/actions/workflows/ci.yml")
        workflow_id = workflow.get("id")
        require(positive(workflow_id) and workflow.get("path") == WORKFLOW, "invalid CI workflow identity")
        run_id = int(args.accepted_ci_run_id)
        run_endpoint = f"repos/{args.repository}/actions/runs/{run_id}"
        run = api(run_endpoint)
        attempt = check_run(run, args.repository, run_id, workflow_id, args.sha, tree)
        jobs = check_jobs(args.repository, run_id, attempt, args.sha, CI_GATE)
        check_groups(jobs, args.repository, repository_id(run), "ci", CI_GATE)
        # Refuse an attempt that was superseded by a rerun during pagination.
        require(check_run(api(run_endpoint), args.repository, run_id, workflow_id, args.sha, tree) == attempt,
                "CI run attempt changed while validating")
        full_id = args.accepted_pkcs11_full_run_id
        if args.require_pkcs11_full and not full_id:
            raise ValueError("a release tag needs a FULL pkcs11-check run ID")
        if full_id:
            priv_workflow = api(f"repos/{args.repository}/actions/workflows/privileged-tests.yml")
            priv_id = priv_workflow.get("id")
            require(positive(priv_id) and priv_workflow.get("path") == PRIV_WORKFLOW,
                    "invalid FULL workflow identity")
            full_run_id = int(full_id)
            full_endpoint = f"repos/{args.repository}/actions/runs/{full_run_id}"
            full_run = api(full_endpoint)
            full_attempt = check_priv_run(full_run, args.repository, full_run_id,
                                          priv_id, args.sha, tree)
            full_jobs = check_jobs(args.repository, full_run_id, full_attempt, args.sha,
                                   PRIV_FULL_GATE, "FULL")
            check_groups(full_jobs, args.repository, repository_id(full_run),
                         "privileged-tests", PRIV_FULL_GATE)
            require(check_priv_run(api(full_endpoint), args.repository, full_run_id,
                                   priv_id, args.sha, tree) == full_attempt,
                    "FULL run attempt changed while validating")
        for workflow_name, gate in PROVED_GATES:
            check_groups({}, args.repository, repository_id(run), workflow_name, gate)
        modes = ("full", "p0") if args.capture_mode == "both" else (args.capture_mode,)
        matrix = {"include": [
            {"mode": mode, "artifact": "release-preview-public-assets" + ("-p0" if mode == "p0" else ""),
             "public": "public-p0" if mode == "p0" else "public"}
            for mode in modes
        ]}
        print(f"sha={args.sha}\ntree={tree}\njobs={args.jobs}")
        print("matrix=" + json.dumps(matrix, separators=(",", ":")))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"package-preview: refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
