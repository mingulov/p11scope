#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Decide which job groups of a workflow have to run for this commit.

scripts/ci/reuse-groups.json names the paths each group depends on.  The key of
a group is a digest of the git tree entries of these paths.  A group whose key
was stored by an earlier run of this repository (reuse_gate.py decides when to
store one) is "covered" and does not run again.  Whatever cannot be decided
runs: an API error, a path that no group names, an unknown artifact owner.

  reuse_plan.py plan --workflow ci [--only G] [--enable G] [--no-reuse]
                     [--variant name=value] [--idle]
  reuse_plan.py check-depinfo FILE...
"""

from __future__ import annotations

import argparse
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
    chosen = {path for path in paths if wanted(path) and not unwanted(path)}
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


def covering_run(api, repository: str, repository_id: str, name: str) -> int | None:
    """The run of this repository that stored `name`, or None.

    A pull request from a fork runs with its own repository as head, so an
    artifact it uploads never counts.  Any error answers None: the group runs.
    """
    try:
        answer = api(f"repos/{repository}/actions/artifacts?name={name}&per_page=100")
        wanted = int(repository_id)
        for artifact in answer["artifacts"]:
            run = artifact.get("workflow_run") or {}
            if (artifact.get("name") == name
                    and artifact.get("expired") is False
                    and run.get("repository_id") == wanted
                    and run.get("head_repository_id") == wanted
                    and type(run.get("id")) is int):
                return run["id"]
    except Exception as error:  # noqa: BLE001 - every failure means "run"
        print(f"reuse: lookup of {name} failed ({type(error).__name__}); the group runs",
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
            run = lookup(artifact_name(workflow, name, keys[name]))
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
    result = plan(
        table, arguments.workflow, tree_entries(ROOT),
        lambda name: covering_run(gh_api, repository, repository_id, name),
        only=arguments.only, enable=arguments.enable, reuse=not arguments.no_reuse,
        variants=dict(item.split("=", 1) for item in arguments.variant),
        idle=arguments.idle,
    )
    emit("GITHUB_OUTPUT", "".join(f"{key}={value}\n" for key, value in outputs(result).items()))
    emit("GITHUB_STEP_SUMMARY", summary(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
