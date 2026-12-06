#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Last-green SHAs for the ci-speed B skip summary (typed, tested).

For each skipped part, finds the newest completed run on the branch whose
conclusion is success and whose gate jobs prove the part ran green. Gate
jobs come from the single PARTS table below: exact Actions job names, or
STRICT prefixes requiring every matching matrix leg green (matrix legs are
named like ``bpf-load-kernels (v6.6.157)``). Coverage is keyed on the
``coverage-report`` gate, never the bare collection job.

Every row has one of three typed outcomes: a SHA, ``none yet`` (the lookup
succeeded and no green run exists), or ``lookup failed: <reason>`` (API or
auth error, never masked into ``none yet``). The current run is excluded.
Run lists paginate through every page. Exit 0 unless the CLI usage itself
is wrong; per-row outcomes carry lookup failures.
"""
import argparse
import subprocess
import sys
from dataclasses import dataclass

RUNS_URL = ("repos/{repo}/actions/workflows/{workflow}/runs"
            "?branch={branch}&status=completed&per_page=100")
JOBS_URL = "repos/{repo}/actions/runs/{run_id}/jobs?per_page=100"
RUNS_JQ = '.workflow_runs[] | "\\(.id) \\(.head_sha) \\(.conclusion) \\(.event)"'
JOBS_JQ = '.jobs[] | "\\(.name) \\(.conclusion)"'
GH_TIMEOUT = 60


class ApiError(Exception):
    """A gh/API call failed; the row reports it, never hides it."""


@dataclass(frozen=True)
class JobNeed:
    """One gate predicate: exact success, ran (not skipped), or a strict
    matrix prefix (at least one leg, every leg success)."""
    kind: str
    name: str


@dataclass(frozen=True)
class Part:
    label: str
    workflow: str
    needs: tuple


PARTS = (
    Part("coverage (ci.yml coverage-report)", "ci.yml",
         (JobNeed("success", "coverage-report"),)),
    Part("shell self-tests (ci.yml scripts)", "ci.yml",
         (JobNeed("success", "scripts"), JobNeed("ran", "coverage-report"))),
    Part("packaging (package-preview.yml, both modes)", "package-preview.yml",
         (JobNeed("success", "package-full"),
          JobNeed("success", "package-p0"))),
    Part("upgrade-cells (gates 5+6)", "upgrade-cells.yml",
         (JobNeed("success", "upgrade-deb"), JobNeed("success", "upgrade-rpm"),
          JobNeed("success", "report-compat"),
          JobNeed("success", "usr-local-shadow-deb"))),
    Part("bpf-kernels guest matrix", "bpf-kernels.yml",
         (JobNeed("strict", "bpf-load-kernels"),
          JobNeed("strict", "bpf-load-gate1-kernels"),
          JobNeed("strict", "lib-cells-kernels"))),
)


@dataclass(frozen=True)
class Row:
    label: str
    outcome: str  # "green" | "none" | "failed"
    sha: str = ""
    reason: str = ""


def gh_api(url, jq):
    """One gh api call with pagination; returns stdout lines, raises ApiError."""
    cmd = ["gh", "api", "--paginate", url, "--jq", jq]
    try:
        completed = subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=GH_TIMEOUT)
    except OSError as exc:
        raise ApiError(f"gh not runnable: {exc.strerror or exc}") from exc
    except subprocess.TimeoutExpired:
        raise ApiError(f"gh api timed out after {GH_TIMEOUT}s: {url}") from None
    if completed.returncode != 0:
        detail = (completed.stderr.strip().splitlines() or [""])[0][:200]
        raise ApiError(f"gh api exit {completed.returncode}: {detail}")
    return completed.stdout.splitlines()


def list_runs(fetch, repo, branch, workflow):
    """[(run id, head sha, conclusion, event)], newest first.

    Malformed lines fail the row. pull_request runs are excluded by the
    caller: they gate a merge result for review, they are not evidence
    about the branch itself."""
    runs = []
    for line in fetch(RUNS_URL.format(repo=repo, branch=branch,
                                      workflow=workflow), RUNS_JQ):
        fields = line.split()
        if len(fields) != 4:
            raise ApiError(f"unexpected runs line: {line[:120]!r}")
        runs.append(tuple(fields))
    return runs


def list_jobs(fetch, repo, run_id):
    """[(job name, conclusion)]; the name keeps matrix suffixes."""
    jobs = []
    for line in fetch(JOBS_URL.format(repo=repo, run_id=run_id), JOBS_JQ):
        fields = line.rsplit(None, 1)
        if len(fields) != 2:
            raise ApiError(f"unexpected jobs line: {line[:120]!r}")
        jobs.append((fields[0], fields[1]))
    return jobs


def need_met(need, jobs):
    if need.kind == "success":
        return any(name == need.name and conclusion == "success"
                   for name, conclusion in jobs)
    if need.kind == "ran":
        return any(name == need.name and conclusion != "skipped"
                   for name, conclusion in jobs)
    if need.kind == "strict":
        conclusions = [conclusion for name, conclusion in jobs
                       if name.startswith(need.name)]
        return bool(conclusions) and all(c == "success" for c in conclusions)
    raise AssertionError(f"unknown need kind: {need.kind}")


def part_row(part, branch, exclude, repo, fetch):
    """Newest success run (not the current one) satisfying every need."""
    try:
        runs = list_runs(fetch, repo, branch, part.workflow)
    except ApiError as exc:
        return Row(part.label, "failed", reason=str(exc))
    for run_id, sha, conclusion, event in runs:
        if (run_id == exclude or conclusion != "success"
                or event == "pull_request"):
            continue
        try:
            jobs = list_jobs(fetch, repo, run_id)
        except ApiError as exc:
            return Row(part.label, "failed", reason=str(exc))
        if all(need_met(need, jobs) for need in part.needs):
            return Row(part.label, "green", sha=sha)
    return Row(part.label, "none")


def format_row(row, branch):
    if row.outcome == "green":
        return f"- {row.label}: last green {row.sha}"
    if row.outcome == "none":
        return f"- {row.label}: none yet on {branch}"
    return f"- {row.label}: lookup failed: {row.reason}"


def run_all(branch, exclude, repo, fetch):
    cache = {}

    def memo_fetch(url, jq):
        if (url, jq) not in cache:
            cache[(url, jq)] = fetch(url, jq)
        return cache[(url, jq)]

    return [part_row(part, branch, exclude, repo, memo_fetch)
            for part in PARTS]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Print skip-summary last-green rows.")
    parser.add_argument("--branch", required=True)
    parser.add_argument("--exclude-run", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--run-sha", required=True)
    parser.add_argument("--run-ref", required=True)
    parser.add_argument("--run-event", required=True)
    parser.add_argument("--summary-file", default=None)
    args = parser.parse_args(argv)
    lines = [
        "## skipped parts (ci-speed B fast lane)",
        "",
        f"Run {args.run_sha} on {args.run_ref} ({args.run_event}) "
        "skipped the parts below.",
        f"Last green SHA per part on {args.branch}.",
        "",
    ]
    lines.extend(format_row(row, args.branch)
                 for row in run_all(args.branch, args.exclude_run,
                                    args.repo, gh_api))
    text = "\n".join(lines) + "\n"
    sys.stdout.write(text)
    if args.summary_file is not None:
        with open(args.summary_file, "a", encoding="utf-8") as handle:
            handle.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
