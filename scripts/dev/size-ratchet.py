#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""File-size ratchet for the v0.7.3 split (Task 1).

`check` exits 0 when every recorded file is at or below its recorded
line count and no unrecorded in-scope file is over 1,000 lines;
otherwise it exits 1 and prints a typed JSON violation report. `lower`
rewrites the recorded counts after a split; counts may only go down.

Scope is every `*.rs` file under the root except the named
out-of-scope trees (`crates/ebpf`, `crates/ebpf-common`, `spike/`,
`examples/`) and build/vendored output (`target/`, `third-party/`).
Line counts are newline bytes, exactly `wc -l`.

History checks compare the working ratchet against the committed one
(`git show HEAD:<ratchet>`): a raised count fails until it is
committed (reviewed), and a new record over the limit fails, so a new
big file cannot be recorded instead of split. On a clean tree the
working file equals the committed one and CI enforces growth only.
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True


def _select_toml_parser():
    try:
        import tomllib
    except ModuleNotFoundError as error:
        if error.name != "tomllib":
            raise
        try:
            import tomli as tomllib
        except ModuleNotFoundError as error:
            if error.name != "tomli":
                raise
            raise SystemExit(
                "size-ratchet: need tomllib (Python 3.11+) or the "
                "distro package python3-tomli for Python 3.10")
    return tomllib


tomllib = _select_toml_parser()

SCHEMA = "p11scope-size-ratchet/1"
REPORT_SCHEMA = "p11scope-size-ratchet-report/1"
LIMIT = 1000
OUT_OF_SCOPE = ("crates/ebpf", "crates/ebpf-common", "spike", "examples")
SKIP_DIR_NAMES = {"target", "third-party"}


class RatchetError(Exception):
    pass


def default_root():
    return Path(__file__).resolve().parents[2]


def is_out_of_scope(rel_posix):
    return rel_posix in OUT_OF_SCOPE or any(
        rel_posix.startswith(prefix + "/") for prefix in OUT_OF_SCOPE)


def scope_files(root):
    """(repo-relative posix path, absolute path) for in-scope files."""
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        try:
            rel_dir = here.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            dirnames[:] = []
            continue
        if rel_dir == ".":
            rel_dir = ""
        kept = []
        for name in dirnames:
            if name.startswith(".") or name in SKIP_DIR_NAMES:
                continue
            child = f"{rel_dir}/{name}" if rel_dir else name
            if is_out_of_scope(child):
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in filenames:
            if not name.endswith(".rs"):
                continue
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if is_out_of_scope(rel):
                continue
            found.append((rel, here / name))
    found.sort()
    return found


def count_lines(path):
    """Newline bytes, exactly `wc -l`."""
    with path.open("rb") as handle:
        return handle.read().count(b"\n")


def parse_ratchet(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RatchetError(f"ratchet is not UTF-8: {error}")
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise RatchetError(f"ratchet does not parse: {error}")
    if document.get("schema") != SCHEMA:
        raise RatchetError(f"ratchet schema must be {SCHEMA!r}")
    entries = document.get("file", [])
    if not isinstance(entries, list):
        raise RatchetError("ratchet [[file]] entries must be a list")
    records = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise RatchetError("ratchet [[file]] entries must be tables")
        path = entry.get("path")
        maximum = entry.get("max_lines")
        if not isinstance(path, str) or not path:
            raise RatchetError("ratchet [[file]] path must be a string")
        if (isinstance(maximum, bool) or not isinstance(maximum, int)
                or maximum < 0):
            raise RatchetError(
                f"ratchet max_lines for {path} must be a non-negative int")
        if path in records:
            raise RatchetError(f"ratchet records {path} twice")
        records[path] = maximum
    return records


def load_working_ratchet(path):
    try:
        return parse_ratchet(path.read_bytes())
    except OSError as error:
        raise RatchetError(f"cannot read {path}: {error}")


def load_committed_ratchet(root, ratchet_path):
    """The HEAD version of the ratchet, or None when unavailable."""
    try:
        rel = ratchet_path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "show", f"HEAD:{rel}"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    try:
        return parse_ratchet(proc.stdout)
    except RatchetError:
        return None


def check(root, ratchet_path):
    records = load_working_ratchet(ratchet_path)
    violations = []
    actual = {}
    unreadable = set()
    checked = 0
    for rel, abs_path in scope_files(root):
        checked += 1
        try:
            actual[rel] = count_lines(abs_path)
        except OSError as error:
            unreadable.add(rel)
            violations.append({
                "type": "unreadable", "path": rel, "error": str(error)})
    for rel, maximum in records.items():
        if is_out_of_scope(rel):
            violations.append({"type": "out-of-scope", "path": rel})
            continue
        if rel in unreadable:
            continue
        if rel not in actual:
            violations.append({"type": "missing", "path": rel,
                               "max_lines": maximum})
            continue
        if actual[rel] > maximum:
            violations.append({"type": "grown", "path": rel,
                               "lines": actual[rel], "max_lines": maximum})
    for rel, lines in actual.items():
        if rel not in records and lines > LIMIT:
            violations.append({"type": "new-over-limit", "path": rel,
                               "lines": lines, "limit": LIMIT})
    committed = load_committed_ratchet(root, ratchet_path)
    history = "unavailable"
    if committed is not None:
        history = "compared"
        for rel, maximum in records.items():
            if rel in committed:
                if maximum > committed[rel]:
                    violations.append({
                        "type": "raised", "path": rel,
                        "max_lines": maximum,
                        "committed_max_lines": committed[rel]})
            elif maximum > LIMIT:
                violations.append({
                    "type": "over-recorded", "path": rel,
                    "max_lines": maximum, "limit": LIMIT})
    violations.sort(key=lambda item: (item["type"], item["path"]))
    report = {
        "schema": REPORT_SCHEMA,
        "root": str(root),
        "ratchet": str(ratchet_path),
        "files_checked": checked,
        "records": len(records),
        "history": history,
        "violations": violations,
        "ok": not violations,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


def split_header(text):
    """The leading comment/blank block, preserved across `lower`."""
    kept = []
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped == "" or stripped.startswith("#"):
            kept.append(line)
        else:
            break
    return "".join(kept)


def lower(root, ratchet_path):
    try:
        raw = ratchet_path.read_text(encoding="utf-8")
    except OSError as error:
        raise RatchetError(f"cannot read {ratchet_path}: {error}")
    records = parse_ratchet(raw.encode("utf-8"))
    actual = {}
    for rel, abs_path in scope_files(root):
        try:
            actual[rel] = count_lines(abs_path)
        except OSError:
            continue
    kept = []
    dropped = 0
    for rel, maximum in records.items():
        lines = actual.get(rel)
        if is_out_of_scope(rel) or lines is None:
            dropped += 1
            continue
        if lines > maximum:
            # Grown: keep the ceiling so `check` stays red. Dropping
            # the record here would let `lower` silence growth.
            kept.append((rel, maximum))
            continue
        if lines <= LIMIT:
            dropped += 1
            continue
        kept.append((rel, lines))
    out = [split_header(raw), f'schema = "{SCHEMA}"\n']
    for rel, maximum in kept:
        out.append(f"\n[[file]]\npath = {json.dumps(rel)}\n"
                   f"max_lines = {maximum}\n")
    ratchet_path.write_text("".join(out), encoding="utf-8", newline="\n")
    lowered = sum(1 for (rel, maximum), old in
                  zip(kept, [records[rel] for rel, _ in kept])
                  if maximum < old)
    print(f"size-ratchet: kept {len(kept)} records "
          f"({lowered} lowered, {dropped} dropped)")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        description="file-size ratchet for the v0.7.3 split")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", default=str(default_root()),
                        help="repository root to scan")
    common.add_argument("--ratchet", default=None,
                        help="ratchet TOML (default: <root>/architecture/size-ratchet.toml)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", parents=[common],
                   help="fail when a file grew past its record")
    sub.add_parser("lower", parents=[common],
                   help="rewrite records down after a split")
    return parser


def main(argv):
    args = build_parser().parse_args(argv)
    root = Path(args.root)
    ratchet_path = (Path(args.ratchet) if args.ratchet
                    else root / "architecture" / "size-ratchet.toml")
    try:
        if args.command == "check":
            return check(root, ratchet_path)
        return lower(root, ratchet_path)
    except RatchetError as error:
        print(f"size-ratchet: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
