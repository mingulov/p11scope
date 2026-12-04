#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Real mutation sweep over the archcheck RA mapping code.

Each mutant from ``mutants.py`` is applied to exactly one source file,
the affected test selector alone is run, the file is restored byte for
byte, and the tree is validated clean. Verdicts:

* ``KILLED``   - the selector ran and failed (the test pins the branch).
* ``SURVIVED`` - the selector passed with the mutant applied (gap).
* ``BROKEN``   - the mutant does not compile (invalid mutant, fix it).
* ``STALE``    - the find string matches zero or 2+ times (tree drifted).
* ``TIMEOUT``  - the selector run exceeded the per-mutant deadline.

Usage (from anywhere; um790: wrap with ``muse/bin/p11-lock``)::

    scripts/rerun-mutation-sweep.sh [--all] [--mutant ID ...] [--family F ...]
    scripts/rerun-mutation-sweep.sh --validate-only   # no builds, checks finds
    scripts/rerun-mutation-sweep.sh --table           # regenerate table.md

The sweep refuses to run on a dirty tree and validates the tree is
clean afterwards; ``results.json`` records every verdict with its log.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE_DIR = os.path.dirname(os.path.dirname(HERE))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(CRATE_DIR)))
sys.path.insert(0, HERE)

import mutants  # noqa: E402  (local module, same directory)

RESULTS = os.path.join(HERE, "results.json")
TABLE = os.path.join(HERE, "table.md")
TIMEOUT_SECS = 1800


def git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def tree_modified_files() -> list[str]:
    """Tracked files with staged or unstaged modifications (untracked ignored)."""
    out = git("status", "--porcelain").stdout.splitlines()
    return [line for line in out if not line.startswith("??")]


def validate_mutant(mutant: dict) -> tuple[str, int]:
    """Return (status, line); status is OK, STALE or AMBIGUOUS."""
    path = os.path.join(CRATE_DIR, mutant["file"])
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    count = text.count(mutant["find"])
    if count == 0:
        return ("STALE", 0)
    if count > 1:
        return ("AMBIGUOUS", 0)
    line = text.index(mutant["find"])
    return ("OK", text.count("\n", 0, line) + 1)


def cargo_test(target: str, selector: str) -> tuple[int, str]:
    """Run one selector; return (returncode, combined output)."""
    env = dict(os.environ)
    tmpdir = env.get("TMPDIR")
    if not tmpdir:
        tmpdir = subprocess.run(
            ["mktemp", "-d"], stdout=subprocess.PIPE, text=True, check=True
        ).stdout.strip()
        env["TMPDIR"] = tmpdir
    cmd = [
        "mise",
        "exec",
        "--",
        "./scripts/cargo.sh",
        "+1.99.1",
        "test",
        "--locked",
        "--manifest-path",
        "crates/devtools/archcheck/Cargo.toml",
    ]
    if target == "lib":
        cmd += ["--lib", selector]
    else:
        cmd += ["--test", target, selector]
    cmd += ["--", "--exact"]
    if shutil.which("timeout") is not None:
        cmd = ["timeout", "-s", "KILL", str(TIMEOUT_SECS), *cmd]
    proc = subprocess.run(
        cmd, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True,
    )
    return (proc.returncode, proc.stdout)


def classify(returncode: int, output: str) -> str:
    if returncode == 124:
        return "TIMEOUT"
    if "test result: FAILED" in output or "test result: failed" in output:
        return "KILLED"
    if returncode == 0:
        if "0 passed" in output:
            return "STALE-SELECTOR"
        return "SURVIVED"
    for marker in ("could not compile", "\nerror[", "\nerror:", "error[E"):
        if marker in output:
            return "BROKEN"
    return "ERROR"


def run_mutant(mutant: dict, logdir: str) -> dict:
    path = os.path.join(CRATE_DIR, mutant["file"])
    with open(path, encoding="utf-8") as handle:
        original = handle.read()
    assert original.count(mutant["find"]) == 1, f"stale mutant {mutant['id']}"
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(original.replace(mutant["find"], mutant["replace"]))
    try:
        start = time.monotonic()
        returncode, output = cargo_test(mutant["target"], mutant["selector"])
        elapsed = time.monotonic() - start
    finally:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(original)
    with open(path, encoding="utf-8") as handle:
        assert handle.read() == original, f"restore failed for {mutant['id']}"
    verdict = classify(returncode, output)
    log_path = os.path.join(logdir, f"{mutant['id']}.log")
    with open(log_path, "w", encoding="utf-8") as handle:
        handle.write(f"$ returncode={returncode} elapsed={elapsed:.1f}s\n{output}")
    return {
        "id": mutant["id"],
        "verdict": verdict,
        "returncode": returncode,
        "elapsed_secs": round(elapsed, 1),
        "log": log_path,
    }


def select(ids: list[str], families: list[str]) -> list[dict]:
    chosen = []
    for mutant in mutants.MUTANTS:
        if ids and mutant["id"] not in ids:
            continue
        if families and not any(
            mutant["id"].startswith(family) for family in families
        ):
            continue
        chosen.append(mutant)
    return chosen


def cmd_validate(selection: list[dict]) -> int:
    bad = 0
    for mutant in selection:
        status, line = validate_mutant(mutant)
        print(f"{status:9} {mutant['id']:6} {mutant['file']}:{line}")
        if status != "OK":
            bad += 1
    print(f"validate: {len(selection) - bad}/{len(selection)} OK")
    return 1 if bad else 0


def cmd_table(selection: list[dict]) -> int:
    results: dict[str, dict] = {}
    if os.path.exists(RESULTS):
        with open(RESULTS, encoding="utf-8") as handle:
            payload = json.load(handle)
        for row in payload.get("mutants", []):
            results[row["id"]] = row
    lines = [
        "<!-- Generated by sweep.py --table; do not hand-edit rows. -->",
        "# Mutation site table: archcheck RA mapping",
        "",
        "One row per live branch that decides resolution, attribution,",
        "glob/import visibility, cfg inclusion, fragment positioning or",
        "typed refusal. `guard` is the exact find string of the mutant;",
        "`selector` is the affected test (`target:name`, `--exact`).",
        "Dead, equivalent and out-of-class branches are listed in",
        "`notes.md`, not here. Verdicts come from the latest `results.json`.",
        "",
        "| id | site | guard | selector | verdict |",
        "|----|------|-------|----------|---------|",
    ]
    bad = 0
    for mutant in selection:
        status, line = validate_mutant(mutant)
        if status != "OK":
            bad += 1
        site = f"{mutant['file']}:{line}" if line else mutant["file"]
        guard = mutant["find"].strip().replace("\n", " / ").replace("|", "\\|")
        if len(guard) > 120:
            guard = guard[:117] + "..."
        verdict = results.get(mutant["id"], {}).get("verdict", "unrun")
        lines.append(
            f"| {mutant['id']} | {site} | `{guard}` | "
            f"{mutant['target']}:{mutant['selector']} | {verdict} |"
        )
    lines.append("")
    with open(TABLE, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    print(f"table: wrote {TABLE} ({len(selection)} rows)")
    return 1 if bad else 0


def cmd_run(selection: list[dict]) -> int:
    dirty = tree_modified_files()
    if dirty:
        print("refusing: tree has modified tracked files:")
        for line in dirty:
            print(f"  {line}")
        print("commit or stash first; the sweep restores mechanically.")
        return 2
    logdir = tempfile.mkdtemp(prefix="mutation-sweep-logs-")
    print(f"logs: {logdir}")
    rows = []
    for mutant in selection:
        status, _ = validate_mutant(mutant)
        if status != "OK":
            print(f"{status:9} {mutant['id']:6} (skipped)", flush=True)
            rows.append({"id": mutant["id"], "verdict": status})
            continue
        row = run_mutant(mutant, logdir)
        rows.append(row)
        print(
            f"{row['verdict']:9} {mutant['id']:6} "
            f"{mutant['target']}:{mutant['selector']} ({row['elapsed_secs']}s)",
            flush=True,
        )
    with open(RESULTS, "w", encoding="utf-8") as handle:
        json.dump({"mutants": rows}, handle, indent=2)
        handle.write("\n")
    dirty = tree_modified_files()
    if dirty:
        print("TREE NOT CLEAN AFTER SWEEP:")
        for line in dirty:
            print(f"  {line}")
        return 3
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
    killed = counts.get("KILLED", 0)
    print(f"sweep: {killed}/{len(rows)} killed; counts: {counts}")
    print(f"results: {RESULTS}")
    return 0 if killed == len(rows) else 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mutant", action="append", default=[],
                        help="mutant id to run (repeatable)")
    parser.add_argument("--family", action="append", default=[],
                        help="id prefix to run (repeatable)")
    parser.add_argument("--validate-only", action="store_true",
                        help="check find strings, run nothing")
    parser.add_argument("--table", action="store_true",
                        help="regenerate table.md from mutants + results")
    args = parser.parse_args(argv)
    selection = select(args.mutant, args.family)
    if not selection:
        print("no mutants selected")
        return 2
    if args.validate_only:
        return cmd_validate(selection)
    if args.table:
        return cmd_table(selection)
    return cmd_run(selection)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
