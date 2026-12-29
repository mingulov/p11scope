#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Every number a p11scope command prints equals the driver's own record.

usage: same_numbers_compare.py OUTDIR --known LIST [--require-matrix]
       [--print-differences]

OUTDIR holds the cell folders same_numbers_run.py made. For each cell the
numbers read from the report (JSON fields; the lines of `trace`, which has no
other form, are read whole and an unknown line is a damaged report) are
compared with the driver's record of the same run. One rule, exact: a number
that differs is red unless the known-differences list holds that command,
provider, scene and number with exactly that value, and a listed number that
no longer differs is red too. A cell that did not run, or whose report is
missing or damaged, is red. No tolerance.

Writes OUTDIR/results.jsonl (one row per cell) and exits 0 when every cell
passes, 1 otherwise, 2 when the list itself is damaged.
"""

import argparse
import collections
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from same_numbers_cells import (  # noqa: E402
    COMMANDS, MATRIX, SETS, tables_may_be_missing)

SCHEMA = "p11scope/known-differences/v1"
ISSUE_RE = re.compile(r"^(KI-[0-9]{2}|[RN][0-9]+)$")
ROW_KEYS = {"provider", "scene", "command", "issue", "reason", "numbers"}
# The key type names of the driver as inventory names the families.
FAMILY = {"AES": "aes", "GENERIC": "generic_secret", "RSA": "rsa", "EC": "ec"}
# The return codes `trace` prints by name that the driver can produce.
RV = {
    "CKR_OK": 0x0, "CKR_SLOT_ID_INVALID": 0x3, "CKR_GENERAL_ERROR": 0x5,
    "CKR_ARGUMENTS_BAD": 0x7, "CKR_ATTRIBUTE_SENSITIVE": 0x11,
    "CKR_ATTRIBUTE_TYPE_INVALID": 0x12, "CKR_ATTRIBUTE_VALUE_INVALID": 0x13,
    "CKR_DEVICE_ERROR": 0x30, "CKR_FUNCTION_NOT_SUPPORTED": 0x54,
    "CKR_KEY_HANDLE_INVALID": 0x60, "CKR_KEY_FUNCTION_NOT_PERMITTED": 0x68,
    "CKR_MECHANISM_INVALID": 0x70, "CKR_MECHANISM_PARAM_INVALID": 0x71,
    "CKR_OBJECT_HANDLE_INVALID": 0x82, "CKR_OPERATION_ACTIVE": 0x90,
    "CKR_OPERATION_NOT_INITIALIZED": 0x91, "CKR_PIN_INCORRECT": 0xa0,
    "CKR_SESSION_HANDLE_INVALID": 0xb3, "CKR_SIGNATURE_INVALID": 0xc0,
    "CKR_TEMPLATE_INCOMPLETE": 0xd0, "CKR_TOKEN_NOT_PRESENT": 0xe0,
    "CKR_RANDOM_SEED_NOT_SUPPORTED": 0x120,
    "CKR_RANDOM_NO_RNG": 0x121, "CKR_USER_ALREADY_LOGGED_IN": 0x100,
    "CKR_BUFFER_TOO_SMALL": 0x150, "CKR_CRYPTOKI_NOT_INITIALIZED": 0x190,
    "CKR_CRYPTOKI_ALREADY_INITIALIZED": 0x191,
}
TRACE_CALL = re.compile(
    r"\d\d:\d\d:\d\d\.\d{6} .*?\(PID \d+, TID \d+\)"
    r"(?: exe=\"[^\"]*\")?(?: sess#\d+)? (C_\w+)(?: (?:CKM_\w+|0x[0-9a-fA-F]+))?"
    r" -> (CKR_\w+|0x[0-9a-fA-F]+) [0-9.]+(?:ns|us|ms|s)")
# The summary `trace` writes after the events.
TRACE_SUMMARY = re.compile(
    r"(\d+) completed calls?; (\d+) returned errors?; "
    r"\d+ entr(?:y|ies) without an observed return\.")
TRACE_HEADERS = (
    "CAPTURE privacy=", "Trace - completed call events in arrival order",
    "Executable labels use verified observed paths", "Trace times are UTC.",
    "Calls on unverified functions are not decoded (names only).",
)

# trace's own words for a library that a program could use before its hooks
# were set. The other commands carry the same in their JSON, as a
# late_discovery window of the library.
TRACE_EARLY_CALLS = re.compile(
    r"A program could use this library before all its functions were hooked, "
    r"calls until then are not counted: (.+)\.")


class Damaged(Exception):
    """A record that cannot be read as what it claims to be."""


def call_numbers(calls, errors):
    numbers = {"calls": sum(calls.values())}
    numbers.update({f"calls {name}": n for name, n in calls.items()})
    numbers.update({f"error {name} {rv:#x}": n
                    for (name, rv), n in errors.items()})
    return numbers


def surviving_image(lines):
    """(pid, exec count) of the image that reaches the end of the scene."""
    first = lines[0].split()[1]
    return first, sum(line.split()[1::2] == [first, "exec"]
                      for line in lines)


def truth(path, command, image=None):
    """What the driver did, as the numbers one command is to print. With
    image, only what that one process image did."""
    attached = command not in ("run", "metrics")
    # --pid is that process: what its children call is not asked of it.
    only_first = command.endswith("-pid")
    first = None
    calls = collections.Counter()
    errors = collections.Counter()
    uses = collections.Counter()
    failed = collections.Counter()
    keys = collections.Counter()
    opened = closed = 0
    live = collections.Counter()
    programs = set()
    execs = collections.Counter()
    ended = False
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        phase, pid, _tid, what, *rest = line.split()
        if what == "died":
            raise Damaged("the driver died: " + " ".join(rest))
        if what == "end":
            ended = True
        if what == "exec":
            execs[pid] += 1
        first = first or pid
        if only_first and pid != first:
            continue
        if image is not None and (pid, execs[pid]) != image:
            continue
        # An attached command starts after the getter call that loads the
        # library; the driver marks what came before that as "pre".
        if attached and phase == "pre":
            continue
        if what == "call":
            name, rv = rest[0], int(rest[1], 16)
            calls[name] += 1
            programs.add((pid, execs[pid]))
            if rv:
                errors[(name, rv)] += 1
        elif what == "use":
            uses[int(rest[0], 16)] += 1
            if int(rest[1], 16):
                failed[int(rest[0], 16)] += 1
        elif what == "key":
            keys[(rest[0], FAMILY[rest[1]])] += 1
        elif what == "session":
            if rest[0] == "open":
                opened += 1
                live[pid] += 1
            elif rest[0] == "close":
                closed += 1
                live[pid] -= 1
            else:
                closed += live[pid]
                live[pid] = 0
    if not ended or not calls:
        raise Damaged("the driver did not reach the end of the scene")
    numbers = call_numbers(calls, errors)
    numbers["calls at another library"] = 0
    numbers["calls at no program"] = 0
    numbers["sessions opened"] = opened
    numbers["sessions closed"] = closed
    for mech, n in uses.items():
        numbers[f"mechanism {mech:#x} calls"] = n
        if failed[mech]:
            numbers[f"mechanism {mech:#x} errors"] = failed[mech]
    for (op, family), n in keys.items():
        numbers[f"key {op} {family}"] = n
    numbers["programs"] = len(programs)
    numbers["complete"] = "COMPLETE"
    return numbers


def add_mechanisms(total, rows):
    for row in rows:
        calls, errors = total.get(row["mechanism"], (0, 0))
        total[row["mechanism"]] = (calls + row["calls"], errors + row["errors"])


def mechanism_numbers(mechanisms):
    numbers = {}
    for mech, (calls, errors) in mechanisms.items():
        numbers[f"mechanism {mech:#x} calls"] = calls
        if errors:
            numbers[f"mechanism {mech:#x} errors"] = errors
    return numbers


def state_module(path, state):
    return path.startswith(str(state) + "/")


def profile_numbers(report, meta, state):
    """profile, metrics and run: the numbers of the report document."""
    identity = lambda m: (m["sha256"], tuple(m["dev"]), m["ino"])
    paths = {identity(m): m["path"] for m in report["capture"]["modules"]}
    calls = collections.Counter()
    errors = collections.Counter()
    elsewhere = 0
    system = meta["command"].endswith("-system")
    for function in report["functions"]:
        if function["module"] is None and not function["calls"]:
            continue
        path = paths[identity(function["module"])]
        if path != meta["module"]:
            # A --system capture also sees the machine's other programs:
            # only the libraries of this run belong to the comparison.
            if not system or state_module(path, state):
                elsewhere += function["calls"]
            continue
        name = "|".join(function["names"])
        calls[name] += function["calls"]
        for rv, n in (function.get("rv_counts") or {}).items():
            if int(rv, 16):
                errors[(name, int(rv, 16))] += n
    numbers = call_numbers(calls, errors)
    numbers["calls at another library"] = elsewhere
    evidence = report["evidence"]
    if not system:
        numbers["complete"] = evidence["completeness"]
    if meta["command"] != "metrics":
        numbers["sessions opened"] = report["sessions"]["opened"]
        numbers["sessions closed"] = report["sessions"]["closed"]
        mechanisms = {}
        add_mechanisms(mechanisms, report["mechanisms"])
        numbers.update(mechanism_numbers(mechanisms))
    kinds = {"calls", "per-function"}
    if not system:
        kinds.add("complete")
    if meta["command"] != "metrics":
        kinds |= {"mechanism", "sessions"}
    return numbers, kinds


def trace_numbers(path, _meta, _state):
    calls = collections.Counter()
    errors = collections.Counter()
    evidence = counts = summary = None
    reasons = False
    early = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        match = TRACE_CALL.fullmatch(line)
        total = TRACE_SUMMARY.fullmatch(line)
        if match:
            name, rv = match.groups()
            code = int(rv, 16) if rv.startswith("0x") else RV[rv]
            calls[name] += 1
            if code:
                errors[(name, code)] += 1
        elif TRACE_EARLY_CALLS.fullmatch(line):
            early += TRACE_EARLY_CALLS.fullmatch(line)[1].split(", ")
        elif total:
            summary = tuple(map(int, total.groups()))
        elif line == "CALLER ERROR REASONS:":
            reasons = True
        elif reasons or line.startswith("coverage: "):
            continue
        elif line.startswith("EVIDENCE "):
            evidence = json.loads(line[len("EVIDENCE "):])
        elif line.startswith("COUNT_EVIDENCE "):
            counts = json.loads(line[len("COUNT_EVIDENCE "):])
        elif line and not line.startswith(TRACE_HEADERS):
            raise Damaged(f"trace line not understood: {line[:120]}")
    if evidence is None or counts is None or summary is None:
        raise Damaged("the trace has no evidence lines")
    # The sentence names a gap of a library; it excuses no number below.
    with_gap = {row["path"] for row in evidence.get("discovery", [])
                if any(window["reason"] == "late_discovery"
                       for window in row.get("unobserved_windows") or [])}
    for path in early:
        if path not in with_gap:
            raise Damaged(f"early calls named without a window: {path[:120]}")
    numbers = call_numbers(calls, errors)
    if counts["raw_calls"] != numbers["calls"]:
        numbers["calls in the evidence line"] = counts["raw_calls"]
    if summary != (numbers["calls"], sum(errors.values())):
        numbers["calls and errors in the summary"] = "%d and %d" % summary
    numbers["complete"] = evidence["completeness"]
    return numbers, {"calls", "per-function", "complete"}


def inventory_numbers(path, meta, state):
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    if report["schema"] != "p11scope/inventory/v1":
        raise Damaged(f"report schema {report['schema']!r}")
    paths = {m["id"]: m["paths"] for m in report["modules"]}
    mine = {i for i, p in paths.items() if meta["module"] in p}
    system = meta["command"].endswith("-system")
    counted = lambda i: (not system or state_module(paths[i][0], state))
    calls = at_no_program = elsewhere = 0
    programs = set()
    mechanisms = {}
    for edge in report["edges"]:
        n = edge["entries"]["count"] or 0
        if edge["module"] in mine:
            calls += n
            if n:
                programs.add(edge["caller"])
        elif counted(edge["module"]):
            elsewhere += n
    departed = 0
    for module in report["modules"]:
        gone = module.get("departed_use")
        unbound = module.get("unbound_use")
        if module["id"] not in mine:
            if counted(module["id"]):
                elsewhere += (gone["entries"]["count"] if gone else 0)
                elsewhere += (unbound["entries"] if unbound else 0)
            continue
        if gone:
            calls += gone["entries"]["count"]
            departed += gone["callers"]
            add_mechanisms(mechanisms, gone.get("mechanisms") or [])
        if unbound:
            calls += unbound["entries"]
            at_no_program += unbound["entries"]
    for edge in report["semantic_edges"]:
        if edge["module"] in mine:
            add_mechanisms(mechanisms, edge["mechanisms"] or [])
    numbers = {"calls": calls, "calls at no program": at_no_program,
               "calls at another library": elsewhere,
               "programs": len(programs) + departed}
    observations = report["object_observations"]
    if observations["status"] == "unavailable":
        numbers["key and session tables"] = "unavailable"
    else:
        keys = collections.Counter()
        for row in observations["key_operations"]:
            family = (row.get("inferred_family") or {}).get("value")
            keys[(row["category"], family or "unknown")] += row["started"]
        for (op, family), n in keys.items():
            numbers[f"key {op} {family}"] = n
        states = [s["status"] for s in observations["sessions"]]
        numbers["sessions opened"] = len(states)
        numbers["sessions closed"] = states.count("closed")
    if mechanisms:
        numbers.update(mechanism_numbers(mechanisms))
        kinds = {"mechanism"}
    else:
        numbers["mechanism tables"] = "unavailable"
        kinds = set()
    kinds |= {"calls", "programs", "key", "sessions"}
    return numbers, kinds


def read_report(folder, meta, state):
    name = meta["command"].split("-")[0]
    if name == "trace":
        return trace_numbers(folder / "report.txt", meta, state)
    if name == "inventory":
        return inventory_numbers(folder / "report.json", meta, state)
    report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    schema = "p11scope/observed-profile/v3"
    if meta["command"] == "metrics":
        schema += "-metrics"
    if report["schema"] != schema:
        raise Damaged(f"report schema {report['schema']!r}")
    return profile_numbers(report, meta, state)


def table_rows(numbers, table):
    """{row: {number name: value}} of one table: a mechanism's calls and
    errors are one row."""
    rows = collections.defaultdict(dict)
    for name, value in numbers.items():
        if name.startswith(table + " ") and name != "mechanism tables":
            rows[name.removesuffix(" calls").removesuffix(" errors")][name] = value
    return rows


# inventory's own statement that rows of the module were not bound to a
# caller, so that what it prints under a caller may be short (R17).
UNBOUND_GAP = "used by an unidentified caller image"
# metadata_at_use of a key row, as far as its family goes.
METADATA_FAMILY = {"aes": "aes", "ec": "ec", "generic": "generic_secret",
                   "rsa": "rsa"}


def short_of_the_ended_program(folder, meta, want, got, notes):
    """In a cell where a program ended early, take out of want and got what
    the report may lack of it: a row that was not read (R3), and, only when
    the report states UNBOUND_GAP, a row that holds part of its calls or a
    call of it whose key lost its type (R17). The rows are added to notes."""
    path = folder / "work" / "truth.txt"
    survivor = truth(path, meta["command"], surviving_image(
        path.read_text(encoding="utf-8").splitlines()))
    report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    mine = {m["id"] for m in report["modules"]
            if meta["module"] in m["paths"]}
    gap = any(g["subject"] == UNBOUND_GAP and g["module"] in mine
              for g in report["gaps"])
    untyped = collections.Counter()
    for row in report["object_observations"].get("key_operations", []):
        if (row.get("inferred_family") or {}).get("value") is None:
            family = METADATA_FAMILY.get(
                str(row.get("metadata_at_use")).split("_")[0])
            untyped[row["category"], family] += row["started"]
    for (category, family), calls in sorted(untyped.items(), key=str):
        name = f"key {category} {family}"
        unknown = f"key {category} unknown"
        # The call is the program's only if its own row lacks it.
        if gap and got.get(name, 0) + calls <= want.get(name, 0):
            got[unknown] -= calls
            if not got[unknown]:
                del got[unknown]
            notes["R17"].append(f"{unknown} {calls}, a call of {name}")
    for table in ("key", "mechanism"):
        have, full, alive = (table_rows(numbers, table)
                             for numbers in (got, want, survivor))
        for row, numbers in sorted(full.items()):
            there = have.get(row, {})
            least = alive.get(row, {})
            if there == numbers:
                continue
            if there != least:
                between = all(
                    least.get(n, 0) <= there.get(n, 0) <= numbers.get(n, 0)
                    for n in numbers.keys() | there.keys())
                if not (gap and between):
                    continue  # compared as usual: red
                notes["R17"].append(", ".join(
                    f"{n} {there.get(n, 0)} of {v}"
                    for n, v in sorted(numbers.items())
                    if there.get(n, 0) != v))
            else:
                notes["R3"].append(row)
            for name in numbers:
                del want[name]
            want.update(there)


def differences(folder, state, notes=None):
    """{number: value the command printed} where it is not the driver's.
    notes, {"R3": [], "R17": []}, takes what those two let be short."""
    meta = json.loads((folder / "cell.json").read_text(encoding="utf-8"))
    if meta["error"]:
        raise Damaged(meta["error"])
    for key in ("driver_rc", "observer_rc"):
        if meta.get(key, 0) != 0:
            raise Damaged(f"{key} {meta[key]}")
    want = truth(folder / "work" / "truth.txt", meta["command"])
    got, kinds = read_report(folder, meta, state)
    if tables_may_be_missing(meta["scene"], meta["command"]):
        short_of_the_ended_program(
            folder, meta, want, got,
            notes if notes is not None else {"R3": [], "R17": []})
    # A number that the command cannot print at all is one difference of
    # its own, not one per row.
    absent = {"key and session tables": ("key", "sessions"),
              "mechanism tables": ("mechanism",)}
    skipped = {kind for name, parts in absent.items() if name in got
               for kind in parts}
    # A library with no call at all has no call of any function either: the
    # total says it once.
    if got.get("calls") == 0 and want.get("calls"):
        skipped.add("per-function")
    result = {}
    for name in set(want) | set(got):
        kind = name.split()[0]
        if kind == "error" or name.startswith("calls C_"):
            kind = "per-function"
        if name in absent:
            result[name] = got[name]
            continue
        if kind in skipped or (kind not in kinds and name not in got):
            continue
        printed = got.get(name, 0)
        if printed != want.get(name, 0):
            result[name] = printed
    return result


def load_known(path):
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if set(document) != {"schema", "rows"} or document["schema"] != SCHEMA:
        raise Damaged("the list wants exactly schema and rows")
    known = collections.defaultdict(dict)
    for row in document["rows"]:
        if set(row) != ROW_KEYS:
            raise Damaged(f"row keys {sorted(row)}")
        cell = (row["provider"], row["scene"], row["command"])
        if cell[2] not in COMMANDS or not ISSUE_RE.match(row["issue"]) or \
                not row["reason"] or not row["numbers"]:
            raise Damaged(f"row {cell} {row['issue']!r}")
        for name, value in row["numbers"].items():
            if type(value) not in (int, str):
                raise Damaged(f"{cell} {name}: a number or a word is wanted")
            if name in known[cell]:
                raise Damaged(f"{cell} {name} is listed twice")
            known[cell][name] = (row["issue"], value)
    return known


def judge(found, listed):
    """The problems of one cell: unlisted differences and stale entries."""
    problems = []
    listed = {name: value for name, (_, value) in listed.items()}
    for name in sorted(set(found) | set(listed)):
        if name not in listed:
            problems.append(f"{name} is {found[name]}, not the driver's")
        elif name not in found:
            problems.append(f"{name}: listed as {listed[name]}, but it no "
                            "longer differs (take it off the list)")
        elif type(found[name]) is not type(listed[name]) or \
                found[name] != listed[name]:
            problems.append(f"{name} is {found[name]}, listed {listed[name]}")
    return problems


def compare(out, known, matrix, missed=None):
    """(results rows, {cell: differences}) for the cells of the matrix.
    missed, a dict, takes {cell: notes} of differences()."""
    state = out.resolve() / "state"
    rows, found = [], {}
    extra = sorted(set(known) - set(MATRIX))
    for cell in matrix:
        name = "same-numbers-" + "-".join(cell)
        folder = out / "cells" / ".".join(cell)
        try:
            notes = {"R3": [], "R17": []}
            found[cell] = differences(folder, state, notes)
            problems = judge(found[cell], known.get(cell, {}))
            detail = (f"{len(found[cell])} listed differences"
                      if not problems else "; ".join(problems[:6]))
            if notes["R3"]:
                detail += "; R3: missing " + ", ".join(notes["R3"])
            if notes["R17"]:
                detail += "; R17: short " + "; ".join(notes["R17"])
            if missed is not None:
                missed[cell] = notes
        except (Damaged, OSError, ValueError, KeyError, TypeError) as error:
            problems = [f"{type(error).__name__}: {error}"]
            detail = problems[0]
        rows.append({"cell": name, "pass": not problems,
                     "qualification": "failed" if problems else "qualified",
                     "detail": detail})
    if extra:
        rows.append({"cell": "same-numbers-list", "pass": False,
                     "qualification": "failed",
                     "detail": f"the list names cells that do not exist: "
                               f"{extra[:3]}"})
    return rows, found


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("out", type=Path)
    parser.add_argument("--known", type=Path, required=True)
    parser.add_argument("--require", choices=sorted(SETS),
                        help="every cell of this set must have run")
    parser.add_argument("--print-differences", action="store_true")
    args = parser.parse_args(argv)
    try:
        known = load_known(args.known)
    except (Damaged, OSError, ValueError, KeyError, TypeError) as error:
        print(f"same-numbers: the list is damaged: {error}", file=sys.stderr)
        return 2
    matrix = SETS[args.require] if args.require else tuple(
        cell for cell in MATRIX
        if (args.out / "cells" / ".".join(cell)).is_dir())
    missed = {}
    rows, found = compare(args.out, known, matrix, missed)
    (args.out / "results.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    for row in rows:
        print(f"{'PASS' if row['pass'] else 'FAIL'} {row['cell']} "
              f"{row['detail']}")
    may = [cell for cell in found if tables_may_be_missing(*cell[1:])]
    if may:
        counts = ", ".join(
            f"{table} rows missing in "
            f"{sum(any(r.startswith(table) for r in n['R3']) for n in missed.values())}"
            for table in ("key", "mechanism"))
        short = sum(bool(n["R17"]) for n in missed.values())
        print(f"R3: of {len(may)} cells where they may be: {counts}")
        print(f"R17: short numbers in {short} of them")
    if args.require == "full":
        for cell, numbers in found.items():
            for name, (issue, value) in sorted(known.get(cell, {}).items()):
                if name not in numbers:
                    print(f"not seen: {'.'.join(cell)} {issue} {name} "
                          f"(listed as {value})")
    if args.print_differences:
        for cell, numbers in found.items():
            if numbers:
                print("DIFF " + json.dumps(
                    dict(zip(("provider", "scene", "command"), cell),
                         numbers=dict(sorted(numbers.items())))))
    return 0 if rows and all(row["pass"] for row in rows) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
