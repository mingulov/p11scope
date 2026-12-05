#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Clippy-count ratchet for the v0.7.3 split (Task 1).

`check --json <cargo clippy --message-format=json output>` counts
diagnostics per (lint, crate) and fails when a count rises above its
recorded ceiling. A lint recorded at zero is denied: any hit fails.
Counts aggregate over files and deduplicate repeated diagnostics, so
moving code between files of the same crate never trips the gate.

`flags` prints the `-W <lint>` arguments for the recorded lint set, so
CI enables exactly what the ratchet covers; the crate's `Cargo.toml`
gains no new lints in this lane (reports only, owner 12-05).

Unlike the size ratchet there is no absolute ceiling, so a new
(lint, crate) record is allowed and reviewed, while raising a
committed ceiling fails until it is committed (reviewed).
"""

import argparse
import json
import re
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
                "clippy-count-ratchet: need tomllib (Python 3.11+) or the "
                "distro package python3-tomli for Python 3.10")
    return tomllib


tomllib = _select_toml_parser()

SCHEMA = "p11scope-clippy-counts/1"
REPORT_SCHEMA = "p11scope-clippy-counts-report/1"
COUNTED_LEVELS = ("warning", "error")

_PACKAGE_ID_RE = re.compile(r"^(\S+)\s+\S+\s+\(")


class RatchetError(Exception):
    pass


def default_root():
    return Path(__file__).resolve().parents[2]


def parse_crate(package_id):
    """The crate name from a cargo package id, path-independent.

    Modern cargo ids look like `name version (source)`; older registry
    ids carry `...#name@version`. Anything else is kept verbatim as a
    stable key (it then fails as unrecorded unless recorded as such).
    """
    if not isinstance(package_id, str) or not package_id:
        return ""
    match = _PACKAGE_ID_RE.match(package_id)
    if match:
        return match.group(1)
    if "#" in package_id and "@" in package_id:
        return package_id.rsplit("#", 1)[1].split("@", 1)[0]
    return package_id


def parse_counts(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RatchetError(f"counts file is not UTF-8: {error}")
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise RatchetError(f"counts file does not parse: {error}")
    if document.get("schema") != SCHEMA:
        raise RatchetError(f"counts schema must be {SCHEMA!r}")
    entries = document.get("count", [])
    if not isinstance(entries, list):
        raise RatchetError("counts [[count]] entries must be a list")
    records = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise RatchetError("counts [[count]] entries must be tables")
        lint = entry.get("lint")
        crate = entry.get("crate")
        maximum = entry.get("max")
        if not isinstance(lint, str) or not lint:
            raise RatchetError("counts [[count]] lint must be a string")
        if not isinstance(crate, str) or not crate:
            raise RatchetError("counts [[count]] crate must be a string")
        if (isinstance(maximum, bool) or not isinstance(maximum, int)
                or maximum < 0):
            raise RatchetError(
                f"counts max for {lint} in {crate} must be a non-negative int")
        if (lint, crate) in records:
            raise RatchetError(f"counts record {lint} in {crate} twice")
        records[(lint, crate)] = maximum
    return records


def load_working_counts(path):
    try:
        return parse_counts(path.read_bytes())
    except OSError as error:
        raise RatchetError(f"cannot read {path}: {error}")


def load_committed_counts(root, counts_path):
    """The HEAD version of the counts, or None when unavailable."""
    try:
        rel = counts_path.resolve().relative_to(root.resolve()).as_posix()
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
        return parse_counts(proc.stdout)
    except RatchetError:
        return None


def load_clippy_json(path):
    try:
        raw = path.read_bytes().decode("utf-8")
    except OSError as error:
        raise RatchetError(f"cannot read {path}: {error}")
    except UnicodeDecodeError as error:
        raise RatchetError(f"clippy JSON is not UTF-8: {error}")
    try:
        if raw.strip().startswith("["):
            records = json.loads(raw)
            if not isinstance(records, list):
                raise RatchetError("clippy JSON array must hold records")
            return [record for record in records
                    if isinstance(record, dict)]
        records = []
        for line in raw.splitlines():
            # Cargo's own stdout is pure JSON lines, but the cargo.sh
            # wrapper can echo preparation notes ahead of it; only
            # object lines are records.
            if line.startswith("{"):
                record = json.loads(line)
                if isinstance(record, dict):
                    records.append(record)
        return records
    except json.JSONDecodeError as error:
        raise RatchetError(f"clippy JSON does not parse: {error}")


def primary_span(spans):
    if not isinstance(spans, list):
        return {}
    for span in spans:
        if isinstance(span, dict) and span.get("is_primary"):
            return span
    for span in spans:
        if isinstance(span, dict):
            return span
    return {}


def collect_counts(records):
    """(counts, diagnostics, crates): deduped hits per (lint, crate)."""
    seen = set()
    counts = {}
    diagnostics = 0
    crates = set()
    for record in records:
        package_id = record.get("package_id")
        if isinstance(package_id, str) and package_id:
            crates.add(parse_crate(package_id))
        if record.get("reason") != "compiler-message":
            continue
        message = record.get("message")
        if not isinstance(message, dict):
            continue
        if message.get("level") not in COUNTED_LEVELS:
            continue
        code = message.get("code")
        lint = code.get("code") if isinstance(code, dict) else None
        if not lint or not isinstance(lint, str):
            continue
        diagnostics += 1
        span = primary_span(message.get("spans"))
        key = (
            lint,
            parse_crate(package_id),
            span.get("file_name", ""),
            span.get("line_start", 0),
            span.get("column_start", 0),
            message.get("message", ""),
        )
        if key in seen:
            continue
        seen.add(key)
        counts[(lint, key[1])] = counts.get((lint, key[1]), 0) + 1
    return counts, diagnostics, sorted(crates)


def check(root, counts_path, json_path):
    records = load_working_counts(counts_path)
    observed, diagnostics, crates = collect_counts(load_clippy_json(json_path))
    violations = []
    for (lint, crate), hits in observed.items():
        if (lint, crate) not in records:
            violations.append({"type": "unrecorded", "lint": lint,
                               "crate": crate, "hits": hits})
        elif records[(lint, crate)] == 0:
            violations.append({"type": "denied", "lint": lint,
                               "crate": crate, "hits": hits})
        elif hits > records[(lint, crate)]:
            violations.append({"type": "increased", "lint": lint,
                               "crate": crate, "hits": hits,
                               "max": records[(lint, crate)]})
    committed = load_committed_counts(root, counts_path)
    history = "unavailable"
    if committed is not None:
        history = "compared"
        for (lint, crate), maximum in records.items():
            if ((lint, crate) in committed
                    and maximum > committed[(lint, crate)]):
                violations.append({
                    "type": "raised", "lint": lint, "crate": crate,
                    "max": maximum,
                    "committed_max": committed[(lint, crate)]})
    violations.sort(key=lambda item: (item["type"], item["lint"],
                                      item["crate"]))
    report = {
        "schema": REPORT_SCHEMA,
        "root": str(root),
        "counts": str(counts_path),
        "diagnostics": diagnostics,
        "history": history,
        "crates": crates,
        "observed": [
            {"lint": lint, "crate": crate, "hits": hits}
            for (lint, crate), hits in sorted(observed.items())
        ],
        "violations": violations,
        "ok": not violations,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


def flags(counts_path):
    records = load_working_counts(counts_path)
    lints = sorted({lint for lint, _crate in records})
    print(" ".join(f"-W {lint}" for lint in lints))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        description="clippy-count ratchet for the v0.7.3 split")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", default=str(default_root()),
                        help="repository root (for the committed baseline)")
    common.add_argument("--ratchet", default=None,
                        help="counts TOML (default: <root>/architecture/clippy-counts.toml)")
    sub = parser.add_subparsers(dest="command", required=True)
    check_parser = sub.add_parser(
        "check", parents=[common],
        help="fail when a (lint, crate) count rose")
    check_parser.add_argument("--json", required=True,
                              help="cargo clippy --message-format=json output")
    sub.add_parser("flags", parents=[common],
                   help="print the -W flags for the recorded lints")
    return parser


def main(argv):
    args = build_parser().parse_args(argv)
    root = Path(args.root)
    counts_path = (Path(args.ratchet) if args.ratchet
                   else root / "architecture" / "clippy-counts.toml")
    try:
        if args.command == "check":
            return check(root, counts_path, Path(args.json))
        return flags(counts_path)
    except RatchetError as error:
        print(f"clippy-count-ratchet: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
