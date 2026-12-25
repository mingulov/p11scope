#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The one verdict of a workflow: every group ran green or is covered.

Reads PLAN_STATE (the plan's state output), NEEDS (toJSON(needs)) and
scripts/ci/reuse-groups.json.  Writes one output `green_<group>=true` for each
group that ran and was green, so that its key is stored, `red_<group>=true` for
each that failed, so that an older green of the same content is withdrawn, and
exits nonzero when any asked job did not succeed.  A cancelled or skipped job
is neither.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "scripts" / "ci" / "reuse-groups.json"


def judge(table: dict, workflow: str, gate: str, state: dict, needs: dict) -> tuple[list[str], list[str]]:
    """Return (groups that ran green, reasons why the gate is red)."""
    spec = table["workflows"][workflow]
    groups, support = spec["groups"], spec.get("support", {})
    members = spec["gates"][gate]
    problems, green = [], []

    def result(job: str) -> str:
        return needs.get(job, {}).get("result", "missing")

    if result("plan") != "success":
        return [], [f"plan: {result('plan')}"]
    expected = {"plan"}
    for name in members:
        jobs = groups[name]["jobs"]
        expected.update(jobs)
        decision = state.get(name)
        if decision in ("covered", "off"):
            if decision == "off" and not groups[name].get("optional"):
                problems.append(f"{name}: a required group was not requested")
            # A job of a group that did not have to run must not have failed.
            problems += [f"{name}: {job}: {result(job)}" for job in jobs
                         if result(job) not in ("skipped", "success")]
        elif decision == "run":
            bad = [f"{name}: {job}: {result(job)}" for job in jobs if result(job) != "success"]
            problems += bad
            if not bad:
                green.append(name)
        else:
            problems.append(f"{name}: the plan has no decision")
    for job, consumers in support.items():
        used = [name for name in consumers if name in members]
        if not used:
            continue
        expected.add(job)
        needed = any(state.get(name) == "run" for name in used)
        accepted = ("success",) if needed else ("success", "skipped")
        if result(job) not in accepted:
            problems.append(f"support: {job}: {result(job)}")
            green = [name for name in green if name not in used]
    problems += [f"{job}: asked by the gate but in no group" for job in sorted(set(needs) - expected)]
    return green, problems


def failed(table: dict, workflow: str, gate: str, state: dict, needs: dict) -> list[str]:
    """Groups that had to run and have a failed job, their own or a build for them."""
    spec = table["workflows"][workflow]
    red = []
    for name in spec["gates"][gate]:
        jobs = list(spec["groups"][name]["jobs"])
        jobs += [job for job, users in spec.get("support", {}).items() if name in users]
        if state.get(name) == "run" and any(
                needs.get(job, {}).get("result") == "failure" for job in jobs):
            red.append(name)
    return red


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workflow", required=True)
    parser.add_argument("--gate", required=True)
    parser.add_argument("--markers", type=Path, help="write one file per green group here")
    arguments = parser.parse_args(argv)
    table = json.loads(TABLE.read_text(encoding="utf-8"))
    inputs = (table, arguments.workflow, arguments.gate,
              json.loads(os.environ.get("PLAN_STATE") or "{}"),
              json.loads(os.environ["NEEDS"]))
    green, problems = judge(*inputs)
    red = failed(*inputs)
    if arguments.markers:
        arguments.markers.mkdir(parents=True, exist_ok=True)
        for name in (*green, *red):
            (arguments.markers / f"{name}.txt").write_text(
                f"run {os.environ.get('GITHUB_RUN_ID', '')} commit {os.environ.get('GITHUB_SHA', '')}\n",
                encoding="utf-8")
    target = os.environ.get("GITHUB_OUTPUT")
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.writelines(f"green_{name}=true\n" for name in green)
            handle.writelines(f"red_{name}=true\n" for name in red)
    for problem in problems:
        print(f"gate: {problem}")
    print(f"gate {arguments.gate}: {'RED' if problems else 'green'}; "
          f"ran green: {', '.join(green) or 'none'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
