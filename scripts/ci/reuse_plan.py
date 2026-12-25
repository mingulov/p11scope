#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Decide which job groups of a workflow have to run for this commit.

scripts/ci/reuse-groups.json names the paths each group depends on.  The key of
a group is a digest of the git tree entries of these paths.  A run that passed a
group stores its key (reuse_gate.py decides when).  The stored key only points
at a run.  The group is "covered", and does not run again, when that run proves
it: the expected workflow file, this repository, a push, dispatch or scheduled
event, every job of the group successful, and the same key recomputed from the
tree of that run's commit.  Whatever cannot be decided runs.
scripts/check-package-preview-ci.py asks for the same proof before a release.

  reuse_plan.py plan --workflow ci [--only G] [--enable G] [--no-reuse]
                     [--variant name=value] [--idle]
  reuse_plan.py check-depinfo FILE...
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "scripts" / "ci" / "reuse-groups.json"
EVERYTHING = "**"
# A pull request run tests a merge result, not its head commit.
EVENTS = ("push", "workflow_dispatch", "schedule")
CANDIDATES = 5


def pattern(glob: str) -> re.Pattern[str]:
    """`*` stays inside one folder, `**` crosses folders."""
    out, at = "", 0
    while at < len(glob):
        if glob.startswith("**/", at):
            out, at = out + "(?:.*/)?", at + 3
        elif glob.startswith("**", at):
            out, at = out + ".*", at + 2
        elif glob[at] == "*":
            out, at = out + "[^/]*", at + 1
        else:
            out, at = out + re.escape(glob[at]), at + 1
    return re.compile(out + r"\Z")


def expand(table: dict, items: list[str], seen: tuple[str, ...] = ()) -> list[str]:
    """Replace every "@name" by the patterns of that set."""
    globs: list[str] = []
    for item in items:
        if not item.startswith("@"):
            globs.append(item)
            continue
        name = item[1:]
        if name in seen:
            raise ValueError(f"set {name!r} includes itself")
        globs += expand(table, table["sets"][name], (*seen, name))
    return globs


def matcher(globs: list[str]):
    compiled = [pattern(glob) for glob in globs]
    return lambda path: any(one.match(path) for one in compiled)


def unnamed(table: dict, paths: list[str]) -> list[str]:
    """Paths that no group and no "known" set names; "**" names nothing."""
    globs = expand(table, ["@known"])
    for workflow in table["workflows"].values():
        for group in workflow["groups"].values():
            globs += expand(table, group.get("include", []))
    named = matcher([glob for glob in globs if glob != EVERYTHING])
    return [path for path in paths if not named(path)]


def group_paths(table: dict, group: dict, paths: list[str]) -> list[str]:
    wanted = matcher(expand(table, group.get("include", [])))
    unwanted = matcher(expand(table, group.get("exclude", [])))
    kept = matcher(expand(table, group.get("keep", [])))  # inputs despite an exclude
    chosen = {path for path in paths if wanted(path) and (kept(path) or not unwanted(path))}
    return sorted(chosen.union(unnamed(table, paths)))


def tree_entries(root: Path) -> dict[str, str]:
    """path -> "mode object" of every file in HEAD."""
    listing = subprocess.run(
        ["git", "-C", str(root), "ls-tree", "-r", "-z", "--full-tree", "HEAD"],
        check=True, capture_output=True,
    ).stdout.decode("utf-8", "surrogateescape")
    entries = {}
    for record in filter(None, listing.split("\0")):
        meta, path = record.split("\t", 1)
        mode, _kind, object_id = meta.split()
        entries[path] = f"{mode} {object_id}"
    return entries


def group_key(table: dict, workflow: str, name: str, entries: dict[str, str],
              variants: dict[str, str]) -> str:
    group = table["workflows"][workflow]["groups"][name]
    digest = hashlib.sha256()
    lines = [f"workflow {workflow}", f"group {name}"]
    lines += [f"variant {item}={variants.get(item, '')}" for item in group.get("variant", [])]
    lines += [f"{entries[path]} {path}" for path in group_paths(table, group, sorted(entries))]
    digest.update("\0".join(lines).encode("utf-8", "surrogateescape"))
    return digest.hexdigest()[:40]


def artifact_name(workflow: str, group: str, key: str) -> str:
    return f"reuse-{workflow}-{group}-{key}"


def gh_api(path: str) -> object:
    done = subprocess.run(["gh", "api", path], check=True, capture_output=True, timeout=60)
    return json.loads(done.stdout)


def run_jobs(api, repository: str, run_id: int) -> dict[str, dict]:
    """name -> job of every job of the newest attempt of a run.

    A job carried over from an earlier attempt keeps the time it finished then.
    """
    jobs: dict[str, dict] = {}
    page, total = 1, None
    while total is None or len(jobs) < total:
        answer = api(f"repos/{repository}/actions/runs/{run_id}/jobs"
                     f"?filter=latest&per_page=100&page={page}")
        total = answer["total_count"]
        if not answer["jobs"] and len(jobs) < total:
            raise ValueError("incomplete job list")
        for job in answer["jobs"]:
            if job["name"] in jobs:
                raise ValueError(f"two jobs named {job['name']!r}")
            jobs[job["name"]] = job
        page += 1
    return jobs


def commit_entries(api, repository: str, commit: str) -> dict[str, str]:
    """What tree_entries() says about a checkout of `commit`, asked of GitHub."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("not a commit")
    answer = api(f"repos/{repository}/git/trees/{commit}?recursive=1")
    if answer["truncated"] is not False:
        raise ValueError("truncated tree")
    return {item["path"]: f"{item['mode']} {item['sha']}"
            for item in answer["tree"] if item["type"] != "tree"}


def check_proof(api, repository: str, repository_id: int, table: dict, workflow: str,
                group: str, key: str, run_id: int, variants: dict[str, str]) -> str:
    """Raise unless run `run_id` really passed this group for this content.

    Answers when the first of the group's jobs finished.
    """
    def require(condition: bool, why: str) -> None:
        if not condition:
            raise ValueError(f"run {run_id}: {why}")

    run = api(f"repos/{repository}/actions/runs/{run_id}")
    require(run["id"] == run_id, "another run was returned")
    require(run["path"] == f".github/workflows/{workflow}.yml", "another workflow")
    require(run["event"] in EVENTS, f"a {run['event']} run")
    require(run["repository"]["id"] == repository_id
            and run["head_repository"]["id"] == repository_id, "another repository")
    jobs = run_jobs(api, repository, run_id)
    names = table["workflows"][workflow]["groups"][group]["job_names"]
    red = [name for name in names if jobs.get(name, {}).get("conclusion") != "success"]
    require(bool(names) and not red, f"not green: {', '.join(red)}")
    entries = commit_entries(api, repository, run["head_sha"])
    require(group_key(table, workflow, group, entries, variants) == key,
            "the key does not belong to its commit")
    finished = [jobs[name].get("completed_at") for name in names]
    require(all(isinstance(when, str) and when for when in finished), "a job without an end time")
    return min(finished)


def red_name(workflow: str, group: str, key: str) -> str:
    """The marker a gate stores when the jobs of a group failed."""
    return "red-" + artifact_name(workflow, group, key)


def markers(api, repository: str, wanted: int, name: str, undated: str) -> dict[int, str]:
    """run id -> when this repository's own run stored the marker `name`."""
    answer = api(f"repos/{repository}/actions/artifacts?name={name}&per_page=100")
    found: dict[int, str] = {}
    for artifact in answer["artifacts"]:
        run = artifact.get("workflow_run") or {}
        # A pull request from a fork has its own repository as head.
        if (artifact.get("name") == name
                and artifact.get("expired") is False
                and run.get("repository_id") == wanted
                and run.get("head_repository_id") == wanted
                and type(run.get("id")) is int):
            when = artifact.get("created_at") or undated
            found[run["id"]] = max(when, found.get(run["id"], ""))
    return found


def variant_keys(table: dict, workflow: str, group: str, entries: dict[str, str],
                 variants: dict[str, str]) -> list[str]:
    """The keys of this content under every value of the group's variants."""
    wanted = [variants]
    for item in table["workflows"][workflow]["groups"][group].get("variant", []):
        values = sorted({*table.get("variants", {}).get(item, []), variants.get(item, "")})
        wanted = [{**one, item: value} for one in wanted for value in values]
    return [group_key(table, workflow, group, entries, one) for one in wanted]


def failures(api, repository: str, wanted: int, table: dict, workflow: str, group: str,
             entries: dict[str, str], variants: dict[str, str]) -> dict[int, str]:
    """run id -> when that run stored a failure of this content, under any variant.

    A failure without a date is the newest.
    """
    found: dict[int, str] = {}
    for key in variant_keys(table, workflow, group, entries, variants):
        name = red_name(workflow, group, key)
        for run_id, when in markers(api, repository, wanted, name, "~").items():
            found[run_id] = max(when, found.get(run_id, ""))
    return found


def withdrawn_by(failed: dict[int, str], run_id: int, finished: str) -> str:
    """The failure that takes back the pass of run `run_id`, "" if none.

    `finished` is when the first of the group's jobs ended: every one of them
    has to be newer than the newest failure of another run.  The run's own
    failure is of an earlier attempt, and the job results of its newest attempt
    are the proof.
    """
    newest = max((when for other, when in failed.items() if other != run_id), default="")
    return newest if finished <= newest else ""


def covering_run(api, repository: str, repository_id: str, table: dict, workflow: str,
                 group: str, entries: dict[str, str], variants: dict[str, str]) -> int | None:
    """The newest run that proves this group for this content, or None.

    A later failure of the same content withdraws a pass (withdrawn_by). Any
    mismatch and any error answers None: the group runs.
    """
    key = group_key(table, workflow, group, entries, variants)
    name = artifact_name(workflow, group, key)
    try:
        wanted = int(repository_id)
        green = markers(api, repository, wanted, name, "")
        failed = failures(api, repository, wanted, table, workflow, group, entries,
                          variants) if green else {}
    except Exception as error:  # noqa: BLE001 - every failure means "run"
        print(f"reuse: lookup of {name} failed ({type(error).__name__}); the group runs",
              file=sys.stderr)
        return None
    # A marker is stored after its jobs, so an older marker needs no look. A
    # newer one proves nothing: a partly repeated run stores it again.
    candidates = [run_id for run_id, when in green.items()
                  if not withdrawn_by(failed, run_id, when)]
    if len(candidates) < len(green):
        print(f"reuse: {name} failed later; a run not newer than that does not count",
              file=sys.stderr)
    for run_id in sorted(candidates, reverse=True)[:CANDIDATES]:
        try:
            finished = check_proof(
                api, repository, wanted, table, workflow, group, key, run_id, variants)
            red = withdrawn_by(failed, run_id, finished)
            if red:
                raise ValueError(f"run {run_id}: not every job is newer than the failure of {red}")
            return run_id
        except Exception as error:  # noqa: BLE001 - an unproved marker is ignored
            print(f"reuse: {name} is not proved ({type(error).__name__}: {error})",
                  file=sys.stderr)
    return None


def gate_state(groups: dict, members: list[str], state: dict[str, str]) -> str:
    """run, covered or off.  A gate with a required group off reports nothing."""
    required = [name for name in members if not groups[name].get("optional")]
    if any(state[name] == "off" for name in required):
        return "off"
    active = [state[name] for name in members if state[name] != "off"]
    if not active:
        return "off"
    return "run" if "run" in active else "covered"


def plan(table: dict, workflow: str, entries: dict[str, str], lookup, *,
         only: list[str] = (), enable: list[str] = (), reuse: bool = True,
         variants: dict[str, str] | None = None, idle: bool = False) -> dict:
    spec = table["workflows"][workflow]
    groups = spec["groups"]
    unknown = [name for name in (*only, *enable) if name not in groups]
    if unknown:
        raise ValueError(f"no such group: {', '.join(unknown)}")
    state, keys, runs = {}, {}, {}
    for name, group in groups.items():
        requested = not idle and ((name in only) if only else (
            not group.get("on_request") or name in enable))
        keys[name] = group_key(table, workflow, name, entries, variants or {})
        if not requested:
            state[name] = "off"
            continue
        run = None
        if reuse and group.get("reuse", True):
            run = lookup(name, keys[name])
        state[name] = "run" if run is None else "covered"
        if run is not None:
            runs[name] = run
    gates = {gate: gate_state(groups, members, state)
             for gate, members in spec["gates"].items()}
    return {"state": state, "keys": keys, "covered_by": runs, "gates": gates}


def summary(result: dict) -> str:
    lines = ["| group | decision |", "| --- | --- |"]
    for name, state in result["state"].items():
        if state == "covered":
            state = f"covered by run {result['covered_by'][name]}"
        elif state == "off":
            state = "not requested"
        lines.append(f"| {name} | {state} |")
    return "\n".join(lines) + "\n"


def outputs(result: dict) -> dict[str, str]:
    values = {"state": json.dumps(result["state"], separators=(",", ":")),
              "keys": json.dumps(result["keys"], separators=(",", ":"))}
    for gate, state in result["gates"].items():
        values[gate.replace("-", "_")] = state
    return values


def emit(variable: str, text: str) -> None:
    target = os.environ.get(variable)
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)


def test_only_inputs(table: dict, depinfo: str, root: Path) -> list[str]:
    """Files a product build read although the table calls them test-only."""
    test_only = matcher(expand(table, ["@test_only"]))
    found = set()
    for line in depinfo.splitlines():
        if line.startswith("#") or ": " not in line:
            continue
        for word in re.split(r"(?<!\\) ", line.split(": ", 1)[1]):
            path = Path(word.replace("\\ ", " "))
            if path.is_absolute():
                if not path.is_relative_to(root):
                    continue
                path = path.relative_to(root)
            if test_only(path.as_posix()):
                found.add(path.as_posix())
    return sorted(found)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    planner = commands.add_parser("plan")
    planner.add_argument("--workflow", required=True)
    planner.add_argument("--only", action="append", default=[])
    planner.add_argument("--enable", action="append", default=[])
    planner.add_argument("--no-reuse", action="store_true")
    planner.add_argument("--idle", action="store_true",
                         help="no group is wanted: the dispatch is a delivery route")
    planner.add_argument("--variant", action="append", default=[])
    checker = commands.add_parser("check-depinfo")
    checker.add_argument("files", nargs="+")
    arguments = parser.parse_args(argv)
    table = json.loads(TABLE.read_text(encoding="utf-8"))

    if arguments.command == "check-depinfo":
        found: set[str] = set()
        for name in arguments.files:
            found.update(test_only_inputs(table, Path(name).read_text(encoding="utf-8"), ROOT))
        for path in sorted(found):
            print(f"reuse: {path} is a product input but the table calls it test-only",
                  file=sys.stderr)
        return 1 if found else 0

    repository = os.environ.get("GITHUB_REPOSITORY", "")
    repository_id = os.environ.get("GITHUB_REPOSITORY_ID", "")
    variants = dict(item.split("=", 1) for item in arguments.variant)
    api = functools.lru_cache(maxsize=None)(gh_api)
    entries = tree_entries(ROOT)
    result = plan(
        table, arguments.workflow, entries,
        lambda group, _key: covering_run(api, repository, repository_id, table,
                                         arguments.workflow, group, entries, variants),
        only=arguments.only, enable=arguments.enable, reuse=not arguments.no_reuse,
        variants=variants, idle=arguments.idle,
    )
    emit("GITHUB_OUTPUT", "".join(f"{key}={value}\n" for key, value in outputs(result).items()))
    emit("GITHUB_STEP_SUMMARY", summary(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
