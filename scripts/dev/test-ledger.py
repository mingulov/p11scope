# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Test-name ledger: collect and compare the test inventory (v0.7.3 M0.1).

collect: build every test target once (`cargo test --no-run`), run each
test executable with `--list --format terse` (normal and `--ignored`), and
write one row per test with its target, name and ignored flag.

compare: check two ledgers for equality through an optional rename map
(bijection old-name -> new-name) and an optional removed-names file (exact
match). Prints typed JSON; exits 0 only when missing, added and
ignored-set differences are all empty.

Ledger schema p11scope-test-ledger/1:
  {"schema": ..., "commit": ..., "collected_at": ...,
   "targets": {"<package>::<target>": [{"name": ..., "ignored": bool}, ...]}}
Target ids: "<pkg>::lib" for the library unittests, "<pkg>::<name>" for an
integration test, "<pkg>::bin:<name>" for a binary's unittests.

Rename-map schema p11scope-rename-map/1:
  {"schema": ..., "renames": {"<old-name>": "<new-name>", ...}}
Only "renames" is read; other keys (e.g. file renames for the mover) are
ignored. The map must be one-to-one (no two old names share a new name).

Removed file: plain text, one test name per line (the "name" field).
A missing test is accepted iff its name is listed; the listed set must
exactly equal the missing set (no extra entries).

Usage:
  python3 -I scripts/dev/test-ledger.py collect --output LEDGER [--target-dir DIR]
      [--cargo PATH] [--cargo-arg ARG]... [--features F] [--no-default-features]
      [--target TRIPLE] [--package PKG]...
  python3 -I scripts/dev/test-ledger.py compare --base BASE --head HEAD
      [--rename-map MAP] [--removed FILE]
"""

import argparse
import datetime
import json
import subprocess
import sys
from pathlib import Path

LEDGER_SCHEMA = "p11scope-test-ledger/1"
COMPARE_SCHEMA = "p11scope-test-ledger-compare/1"
RENAME_SCHEMA = "p11scope-rename-map/1"


class LedgerError(Exception):
    """Typed failure: the message is the verdict's "error" field."""


def parse_terse_list(text):
    """Names of kind "test" from `--list --format terse` output.

    Each line is "<name>: test" (benchmarks "<name>: benchmark" are
    ignored). Anything else is a typed failure.
    """
    names = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue
        name, sep, kind = stripped.rpartition(":")
        name = name.strip()
        kind = kind.strip()
        if not sep or not name:
            raise LedgerError(f"line {lineno}: malformed list line: {line!r}")
        if kind == "test":
            names.append(name)
        elif kind == "benchmark":
            continue
        else:
            raise LedgerError(f"line {lineno}: unknown list kind: {line!r}")
    return names


def merge_listings(normal, ignored):
    """Rows with ignored flags from the two listings (union, sorted)."""
    ignored_set = set(ignored)
    names = sorted(set(normal) | ignored_set)
    return [{"name": name, "ignored": name in ignored_set} for name in names]


def target_id(package, target):
    """Ledger target id from a cargo --no-run artifact's target table."""
    kinds = target.get("kind", [])
    name = target.get("name", "")
    if "lib" in kinds:
        return f"{package}::lib"
    if "test" in kinds:
        return f"{package}::{name}"
    if "bin" in kinds:
        return f"{package}::bin:{name}"
    kind = kinds[0] if kinds else "unknown"
    return f"{package}::{kind}:{name}"


def package_name(package_id):
    """Crate name from a cargo package id ("...#<name>@<version>")."""
    fragment = package_id.rsplit("#", 1)[-1]
    name, sep, _version = fragment.partition("@")
    if not sep or not name:
        raise LedgerError(f"unparseable package id: {package_id!r}")
    return name


def collect_build(cargo, cargo_args, extra_args, target_dir):
    """Run `cargo test --no-run --message-format=json`; return its stdout."""
    cmd = [cargo, *cargo_args, "test", "--locked", "--offline",
           "--workspace", "--all-targets", "--no-run",
           "--message-format=json"]
    if target_dir:
        cmd += ["--target-dir", target_dir]
    cmd += extra_args
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise LedgerError(
            f"cargo test --no-run exited {proc.returncode}: "
            f"{proc.stderr.strip()[-2000:]}")
    return proc.stdout


def executables_from_json(stdout):
    """(package, target-id, executable) per test artifact in cargo JSON."""
    found = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if record.get("reason") != "compiler-artifact":
            continue
        profile = record.get("profile", {})
        if not profile.get("test"):
            continue
        executable = record.get("executable")
        if not executable:
            continue
        package = package_name(record.get("package_id", ""))
        tid = target_id(package, record.get("target", {}))
        found.append((package, tid, executable))
    found.sort(key=lambda row: (row[1], row[2]))
    return found


def list_executable(executable):
    """(normal, ignored) test names from one test executable."""
    normal_proc = subprocess.run(
        [executable, "--list", "--format", "terse"],
        capture_output=True, text=True)
    if normal_proc.returncode != 0:
        raise LedgerError(
            f"{executable} --list exited {normal_proc.returncode}: "
            f"{normal_proc.stderr.strip()[-1000:]}")
    ignored_proc = subprocess.run(
        [executable, "--list", "--format", "terse", "--ignored"],
        capture_output=True, text=True)
    if ignored_proc.returncode != 0:
        raise LedgerError(
            f"{executable} --list --ignored exited {ignored_proc.returncode}: "
            f"{ignored_proc.stderr.strip()[-1000:]}")
    return (parse_terse_list(normal_proc.stdout),
            parse_terse_list(ignored_proc.stdout))


def cmd_collect(args):
    cargo_extra = []
    if args.no_default_features:
        cargo_extra.append("--no-default-features")
    if args.features:
        cargo_extra += ["--features", args.features]
    if args.target:
        cargo_extra += ["--target", args.target]
    for package in args.package:
        cargo_extra += ["--package", package]
    stdout = collect_build(
        args.cargo, args.cargo_arg, cargo_extra, args.target_dir)
    executables = executables_from_json(stdout)
    if not executables:
        raise LedgerError("cargo reported no test executables")
    targets = {}
    for _package, tid, executable in executables:
        normal, ignored = list_executable(executable)
        targets[tid] = merge_listings(normal, ignored)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], capture_output=True, text=True)
    ledger = {
        "schema": LEDGER_SCHEMA,
        "commit": commit.stdout.strip() if commit.returncode == 0 else "unknown",
        "collected_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "targets": targets,
    }
    Path(args.output).write_text(
        json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
    total = sum(len(rows) for rows in targets.values())
    ignored_count = sum(
        1 for rows in targets.values() for row in rows if row["ignored"])
    print(json.dumps({
        "schema": "p11scope-test-ledger-collect/1",
        "targets": len(targets),
        "tests": total,
        "ignored": ignored_count,
        "output": args.output,
    }, indent=2))
    return 0


def load_ledger(path):
    """Validated {(target, name): ignored} plus the raw document."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise LedgerError(f"cannot read ledger {path}: {exc}")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LedgerError(f"ledger {path} is not valid JSON: {exc}")
    if doc.get("schema") != LEDGER_SCHEMA:
        raise LedgerError(
            f"ledger {path}: schema {doc.get('schema')!r} "
            f"is not {LEDGER_SCHEMA!r}")
    targets = doc.get("targets")
    if not isinstance(targets, dict):
        raise LedgerError(f"ledger {path}: 'targets' must be an object")
    entries = {}
    for tid, rows in targets.items():
        if not isinstance(rows, list):
            raise LedgerError(
                f"ledger {path}: target {tid!r} must hold a list")
        for row in rows:
            if not isinstance(row, dict):
                raise LedgerError(
                    f"ledger {path}: target {tid!r} holds a non-object row")
            name = row.get("name")
            ignored = row.get("ignored")
            if not isinstance(name, str) or not name:
                raise LedgerError(
                    f"ledger {path}: target {tid!r} holds a row "
                    "without a name")
            if not isinstance(ignored, bool):
                raise LedgerError(
                    f"ledger {path}: test {name!r} has a non-boolean "
                    "'ignored' flag")
            key = (tid, name)
            if key in entries:
                raise LedgerError(
                    f"ledger {path}: duplicate test {tid}::{name}")
            entries[key] = ignored
    return entries, doc


def load_rename_map(path):
    """Validated old-name -> new-name map (one-to-one)."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise LedgerError(f"cannot read rename map {path}: {exc}")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LedgerError(f"rename map {path} is not valid JSON: {exc}")
    if doc.get("schema") != RENAME_SCHEMA:
        raise LedgerError(
            f"rename map {path}: schema {doc.get('schema')!r} "
            f"is not {RENAME_SCHEMA!r}")
    renames = doc.get("renames", {})
    if not isinstance(renames, dict):
        raise LedgerError(f"rename map {path}: 'renames' must be an object")
    for old, new in renames.items():
        if not isinstance(old, str) or not old:
            raise LedgerError(f"rename map {path}: empty old name")
        if not isinstance(new, str) or not new:
            raise LedgerError(
                f"rename map {path}: empty new name for {old!r}")
    targets = sorted(renames.values())
    if len(set(targets)) != len(targets):
        seen = set()
        for target in targets:
            if target in seen:
                raise LedgerError(
                    f"rename map {path}: new name {target!r} "
                    "is hit twice (not a bijection)")
            seen.add(target)
    return renames


def load_removed(path):
    """Test names listed in a removed file (one per line)."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise LedgerError(f"cannot read removed file {path}: {exc}")
    names = set()
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            names.add(stripped)
    return names


def cmd_compare(args):
    base_entries, _base_doc = load_ledger(args.base)
    head_entries, _head_doc = load_ledger(args.head)
    renames = load_rename_map(args.rename_map) if args.rename_map else {}
    removed = load_removed(args.removed) if args.removed else set()

    renamed = 0
    mapped_base = {}
    for (tid, name), ignored in base_entries.items():
        new_name = renames.get(name, name)
        if new_name != name:
            renamed += 1
        key = (tid, new_name)
        if key in mapped_base:
            raise LedgerError(
                f"rename collision: two base tests map to {tid}::{new_name}")
        mapped_base[key] = ignored

    missing = sorted(
        {"target": tid, "name": name}
        for (tid, name) in mapped_base.keys() - head_entries.keys())
    added = sorted(
        {"target": tid, "name": name}
        for (tid, name) in head_entries.keys() - mapped_base.keys())
    ignored_changed = sorted(
        {"target": tid, "name": name,
         "base_ignored": mapped_base[(tid, name)],
         "head_ignored": head_entries[(tid, name)]}
        for (tid, name) in mapped_base.keys() & head_entries.keys()
        if mapped_base[(tid, name)] != head_entries[(tid, name)])

    missing_names = {row["name"] for row in missing}
    removed_accepted = sorted(missing_names & removed)
    removed_unexpected = sorted(removed - missing_names)
    missing_unexpected = [row for row in missing
                          if row["name"] not in removed]
    ok = (not missing_unexpected and not added and not ignored_changed
          and not removed_unexpected)
    verdict = {
        "schema": COMPARE_SCHEMA,
        "base": args.base,
        "head": args.head,
        "renamed": renamed,
        "missing": missing_unexpected,
        "added": added,
        "ignored_changed": ignored_changed,
        "removed_accepted": removed_accepted,
        "removed_unexpected": removed_unexpected,
    }
    print(json.dumps(verdict, indent=2))
    return 0 if ok else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Collect and compare the test-name ledger.")
    sub = parser.add_subparsers(dest="command", required=True)
    collect = sub.add_parser("collect", help="collect the ledger")
    collect.add_argument("--output", required=True)
    collect.add_argument("--target-dir", default=None)
    collect.add_argument("--cargo", default="cargo")
    collect.add_argument("--cargo-arg", action="append", default=[])
    collect.add_argument("--features", default=None)
    collect.add_argument("--no-default-features", action="store_true")
    collect.add_argument("--target", default=None)
    collect.add_argument("--package", action="append", default=[])
    compare = sub.add_parser("compare", help="compare two ledgers")
    compare.add_argument("--base", required=True)
    compare.add_argument("--head", required=True)
    compare.add_argument("--rename-map", default=None)
    compare.add_argument("--removed", default=None)
    args = parser.parse_args(argv)
    try:
        if args.command == "collect":
            return cmd_collect(args)
        return cmd_compare(args)
    except LedgerError as exc:
        print(json.dumps({"schema": COMPARE_SCHEMA, "error": str(exc)},
                         indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
