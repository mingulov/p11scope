# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Test-name ledger: collect and compare the test inventory (v0.7.3 M0.1).

Test identity is the full (target, name) pair everywhere: ledger rows,
rename rows and removal rows all carry the target. Test names alone are
ambiguous (29 names repeat across targets in the B0-candidate ledger).

collect: build every test target once (`cargo test --no-run`), run each
test executable with `--list --format terse` (normal and `--ignored`), and
write one row per test with its target, name and ignored flag.

compare: check two ledgers for equality through an optional rename map
(bijection on full identity, cross-target moves allowed) and an optional
removal file (exact set match on full identity). Prints typed JSON
(schema p11scope-test-ledger-compare/2); exits 0 only when missing and
added rows, ignored-set differences and target-set differences are all
empty. Target inventory (including empty targets) is compared strictly;
there is no flag to accept a removed target.

Ledger schema p11scope-test-ledger/1:
  {"schema": ..., "commit": ..., "dirty": bool, "dirty_files": [...],
   "collected_at": ...,
   "targets": {"<package>::<target>": [{"name": ..., "ignored": bool}, ...]}}
Target ids: "<pkg>::lib" for the library unittests, "<pkg>::<name>" for an
integration test, "<pkg>::bin:<name>" for a binary's unittests.
collect refuses a dirty worktree (or a HEAD that moves mid-build)
unless --allow-dirty records the dirt explicitly; compare refuses a
dirty base. All JSON parsing rejects duplicate keys at every level.

Rename map: the shared architecture/rename-map.json, schema
p11scope-rename-map/1 (owned jointly with the mover: its "files",
"modules" and "tests" tables drive registry rewrites and are partial).
Ledger bijection rows live in "ledger_renames" (total: one row per moved
test):
  {"schema": ..., "ledger_renames": [
    {"target": ..., "old_name": ..., "new_target": ..., "new_name": ...}]}
Old identities must exist in the base ledger; old and new identities are
each unique (bijection). A top-level "renames" dict is rejected: it was a
draft shape that could not express cross-target moves.

Removed file: plain text, one "target<TAB>name" row per removed test.
Neither field may be empty or contain whitespace. A missing test is
accepted iff its full identity is listed; the listed set must exactly
equal the missing set (no extra entries). Bare names are rejected.

Usage:
  python3 -I scripts/dev/test-ledger.py collect --output LEDGER [--target-dir DIR]
      [--cargo PATH] [--cargo-arg ARG]... [--features F] [--no-default-features]
      [--target TRIPLE] [--package PKG]... [--allow-dirty]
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
COMPARE_SCHEMA = "p11scope-test-ledger-compare/2"
RENAME_SCHEMA = "p11scope-rename-map/1"
RENAME_ROW_KEYS = ("target", "old_name", "new_target", "new_name")


class LedgerError(Exception):
    """Typed failure: the message is the verdict's "error" field."""


def _reject_duplicates(pairs):
    """object_pairs_hook: duplicate keys are a typed failure, everywhere."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def strict_loads(text, what):
    """Parse JSON, refusing duplicate keys at every nesting level."""
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicates)
    except json.JSONDecodeError as exc:
        raise LedgerError(f"{what} is not valid JSON: {exc}") from exc
    except ValueError as exc:
        raise LedgerError(f"{what}: {exc}") from exc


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


def package_names_from_metadata(text):
    """Map cargo package id to crate name from metadata JSON (no parsing
    of id strings: names come from structured package tables)."""
    try:
        doc = strict_loads(text, "cargo metadata")
    except LedgerError as exc:
        raise LedgerError(f"cargo metadata unusable: {exc}") from exc
    if not isinstance(doc.get("packages"), list):
        raise LedgerError("cargo metadata has no packages list")
    names = {}
    for package in doc["packages"]:
        if not isinstance(package, dict):
            raise LedgerError("cargo metadata holds a non-object package")
        pid = package.get("id")
        name = package.get("name")
        if not isinstance(pid, str) or not pid:
            raise LedgerError("cargo metadata package without an id")
        if not isinstance(name, str) or not name:
            raise LedgerError(f"cargo metadata package {pid} without a name")
        names[pid] = name
    return names


def cargo_package_names(cargo, cargo_args):
    """Package id to crate name via `cargo metadata` (read-only)."""
    cmd = [cargo, *cargo_args, "metadata", "--locked", "--offline",
           "--no-deps", "--format-version=1"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as exc:
        raise LedgerError(f"cargo metadata failed to run: {exc}")
    if proc.returncode != 0:
        raise LedgerError(
            f"cargo metadata exited {proc.returncode}: "
            f"{proc.stderr.strip()[-1000:]}")
    return package_names_from_metadata(proc.stdout)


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


def executables_from_json(stdout, package_names):
    """(package, target-id, executable) per test artifact in cargo JSON.

    Package names resolve through the cargo metadata map, never by
    splitting id strings.
    """
    found = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        record = strict_loads(line, "cargo test --no-run output")
        if record.get("reason") != "compiler-artifact":
            continue
        profile = record.get("profile", {})
        if not profile.get("test"):
            continue
        executable = record.get("executable")
        if not executable:
            continue
        pid = record.get("package_id", "")
        if pid not in package_names:
            raise LedgerError(
                f"cargo artifact names unknown package id {pid!r}")
        package = package_names[pid]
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


def git_run(argv):
    """Run git; fail closed when git is missing or the command fails."""
    try:
        proc = subprocess.run(
            ["git", *argv], capture_output=True, text=True)
    except OSError as exc:
        raise LedgerError(f"git {' '.join(argv)} failed to run: {exc}")
    if proc.returncode != 0:
        raise LedgerError(
            f"git {' '.join(argv)} exited {proc.returncode}: "
            f"{proc.stderr.strip()[-500:]}")
    return proc.stdout


def git_worktree_status():
    """(head_sha, toplevel, dirty_lines) of the current worktree.

    dirty_lines are raw porcelain v1 status lines (root-relative paths),
    including untracked files. Anything failing here is a typed error:
    collection provenance must never be guessed.
    """
    head = git_run(["rev-parse", "HEAD"]).strip()
    toplevel = git_run(["rev-parse", "--show-toplevel"]).strip()
    status = git_run(
        ["status", "--porcelain=v1", "--untracked-files=all"])
    dirty = [line for line in status.splitlines() if line.strip()]
    return head, toplevel, dirty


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
    head_before, toplevel, dirty_before = git_worktree_status()
    refuse_dirty(dirty_before, args.allow_dirty, "before building")
    stdout = collect_build(
        args.cargo, args.cargo_arg, cargo_extra, args.target_dir)
    head_after, _, dirty_after = git_worktree_status()
    if head_after != head_before:
        raise LedgerError(
            f"HEAD moved during collection ({head_before} -> {head_after}); "
            "refusing to label the ledger")
    output_rel = _output_relative_to(args.output, toplevel)
    dirty = sorted((set(dirty_before) | set(dirty_after)) - output_rel)
    refuse_dirty(dirty, args.allow_dirty, "after building")
    package_names = cargo_package_names(args.cargo, args.cargo_arg)
    executables = executables_from_json(stdout, package_names)
    if not executables:
        raise LedgerError("cargo reported no test executables")
    targets = {}
    for _package, tid, executable in executables:
        normal, ignored = list_executable(executable)
        targets[tid] = merge_listings(normal, ignored)
    ledger = {
        "schema": LEDGER_SCHEMA,
        "commit": head_before,
        "dirty": bool(dirty),
        "dirty_files": dirty,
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
        "dirty": bool(dirty),
        "output": args.output,
    }, indent=2))
    return 0


def _output_relative_to(output, toplevel):
    """Porcelain status lines to ignore for the collect output file."""
    try:
        rel = Path(output).resolve().relative_to(Path(toplevel).resolve())
    except (OSError, ValueError):
        return set()
    return {f"?? {rel.as_posix()}"}


def refuse_dirty(dirty, allowed, when):
    """Refuse a dirty tree unless --allow-dirty records it explicitly."""
    if dirty and not allowed:
        shown = "; ".join(dirty[:5])
        if len(dirty) > 5:
            shown += f"; and {len(dirty) - 5} more"
        raise LedgerError(
            f"worktree is dirty {when} ({shown}); refusing to label "
            "the ledger with a commit (use --allow-dirty to record "
            "a dirty ledger explicitly)")


def load_ledger(path):
    """Validated {(target, name): ignored} plus the raw document."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise LedgerError(f"cannot read ledger {path}: {exc}")
    doc = strict_loads(text, f"ledger {path}")
    if doc.get("schema") != LEDGER_SCHEMA:
        raise LedgerError(
            f"ledger {path}: schema {doc.get('schema')!r} "
            f"is not {LEDGER_SCHEMA!r}")
    if not isinstance(doc.get("dirty"), bool):
        raise LedgerError(
            f"ledger {path}: missing or non-boolean 'dirty' flag "
            "(pre-provenance ledger; recollect)")
    if not isinstance(doc.get("dirty_files"), list) or not all(
            isinstance(entry, str) for entry in doc["dirty_files"]):
        raise LedgerError(
            f"ledger {path}: 'dirty_files' must be a list of strings")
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
    """Validated ledger_renames rows: old identity -> new identity."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise LedgerError(f"cannot read rename map {path}: {exc}")
    doc = strict_loads(text, f"rename map {path}")
    if doc.get("schema") != RENAME_SCHEMA:
        raise LedgerError(
            f"rename map {path}: schema {doc.get('schema')!r} "
            f"is not {RENAME_SCHEMA!r}")
    if "renames" in doc:
        raise LedgerError(
            f"rename map {path}: top-level 'renames' was removed; "
            "express test moves as 'ledger_renames' rows with targets")
    rows = doc.get("ledger_renames", [])
    if not isinstance(rows, list):
        raise LedgerError(
            f"rename map {path}: 'ledger_renames' must be a list")
    renames = {}
    new_keys = set()
    for pos, row in enumerate(rows):
        if not isinstance(row, dict) or set(row) != set(RENAME_ROW_KEYS):
            raise LedgerError(
                f"rename map {path}: row {pos} must hold exactly "
                f"{list(RENAME_ROW_KEYS)}")
        for key in RENAME_ROW_KEYS:
            value = row[key]
            if not isinstance(value, str) or not value:
                raise LedgerError(
                    f"rename map {path}: row {pos} has an empty {key!r}")
        old = (row["target"], row["old_name"])
        new = (row["new_target"], row["new_name"])
        if old in renames:
            raise LedgerError(
                f"rename map {path}: old identity {old[0]}::{old[1]} "
                "is mapped twice")
        if new in new_keys:
            raise LedgerError(
                f"rename map {path}: new identity {new[0]}::{new[1]} "
                "is hit twice (not a bijection)")
        renames[old] = new
        new_keys.add(new)
    return renames


def load_removed(path):
    """(target, name) identities listed in a removed file.

    One "target<TAB>name" row per line; "#" comments and blank lines are
    skipped. Anything else (including bare names) is a typed failure.
    """
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise LedgerError(f"cannot read removed file {path}: {exc}")
    identities = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split("\t")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise LedgerError(
                f"removed file {path}:{lineno}: want 'target<TAB>name', "
                f"got {line!r}")
        target, name = parts
        if any(char.isspace() for char in target + name):
            raise LedgerError(
                f"removed file {path}:{lineno}: whitespace inside "
                f"an identity: {line!r}")
        identities.add((target, name))
    return identities


def _row_key(row):
    return (row["target"], row["name"])


def cmd_compare(args):
    base_entries, base_doc = load_ledger(args.base)
    head_entries, head_doc = load_ledger(args.head)
    if base_doc["dirty"]:
        raise LedgerError(
            f"base ledger {args.base} was collected dirty "
            f"({len(base_doc['dirty_files'])} dirty files); "
            "a base must be clean")
    renames = load_rename_map(args.rename_map) if args.rename_map else {}
    removed = load_removed(args.removed) if args.removed else set()

    for old in renames:
        if old not in base_entries:
            raise LedgerError(
                f"rename of {old[0]}::{old[1]} has no base test (stale map)")
    renamed = 0
    mapped_base = {}
    for key, ignored in base_entries.items():
        new_key = renames.get(key, key)
        if new_key != key:
            renamed += 1
        if new_key in mapped_base:
            raise LedgerError(
                "rename collision: two base tests map to "
                f"{new_key[0]}::{new_key[1]}")
        mapped_base[new_key] = ignored

    missing_keys = mapped_base.keys() - head_entries.keys()
    added_keys = head_entries.keys() - mapped_base.keys()
    missing = sorted(
        ({"target": tid, "name": name} for (tid, name) in missing_keys),
        key=_row_key)
    added = sorted(
        ({"target": tid, "name": name} for (tid, name) in added_keys),
        key=_row_key)
    ignored_changed = sorted(
        ({"target": tid, "name": name,
          "base_ignored": mapped_base[(tid, name)],
          "head_ignored": head_entries[(tid, name)]}
         for (tid, name) in mapped_base.keys() & head_entries.keys()
         if mapped_base[(tid, name)] != head_entries[(tid, name)]),
        key=_row_key)

    removed_accepted = sorted(
        ({"target": tid, "name": name}
         for (tid, name) in set(missing_keys) & removed),
        key=_row_key)
    removed_unexpected = sorted(
        ({"target": tid, "name": name}
         for (tid, name) in removed - set(missing_keys)),
        key=_row_key)
    missing_unexpected = [row for row in missing
                          if (row["target"], row["name"]) not in removed]

    base_targets = set(base_doc["targets"])
    head_targets = set(head_doc["targets"])
    missing_targets = sorted(base_targets - head_targets)
    added_targets = sorted(head_targets - base_targets)

    ok = (not missing_unexpected and not added and not ignored_changed
          and not removed_unexpected
          and not missing_targets and not added_targets)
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
        "missing_targets": missing_targets,
        "added_targets": added_targets,
    }
    print(json.dumps(verdict, indent=2))
    return 0 if ok else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Collect and compare the test-name ledger.")
    sub = parser.add_subparsers(dest="command", required=True)
    collect = sub.add_parser("collect", help="collect the ledger")
    collect.add_argument("--output", required=True)
    collect.add_argument("--allow-dirty", action="store_true",
                         help="record a dirty tree explicitly instead of refusing")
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
