#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Every number and word a p11scope command shows equals the driver's record.

usage: same_numbers_compare.py OUTDIR --known LIST [--require SET]
       [--print-differences]

OUTDIR holds the cell folders same_numbers_run.py made. For each cell the
numbers of the report and of the screen are compared with the driver's record
of the same run, and with each other (same_numbers_reports.py). One rule,
exact: a number that differs is red unless the known-differences list holds
that command, provider, scene and number with exactly that value, and a listed
number that no longer differs is red too. A row may say more, for a fault that
does not show every time or not alike:
  "may": true      a second set for the cell: its numbers replace the listed
                   ones (null: that one does not differ), all of them or none;
  {"between": [a, b]}  any number in that range. A range on "calls" leaves the
                   numbers of the single functions, the errors and the succeeded
                   calls uncompared while the calls are below b;
  "says": [...]    sentences the trace or screen must print about the cell's
                   library.
A cell that did not run, or whose
report or screen is missing or damaged, is red. No tolerance. The only rows
that may be short are those of a program that ended early, and by no more
calls than inventory itself gives as missing (short_of_the_ended_program). In
the scenes lategone, lateload and asked, calls can come before the hooks: there
the word must be partial in every command and nothing may be counted above what
the driver did; the other numbers of those cells are not compared.

Compared: calls, errors, succeeded calls, errors by return code and calls
without a return, per function; the word of the report as each command printed
it; calls at another library or at no program; programs; mechanisms with their
errors; sessions opened, closed and still open; logins; key operations by
kind and key family with result, mechanism and stated size; generated key
objects with type and size; the note about child programs; the sums of the
containers, of the libraries and of the layers against the rows; the totals,
tables and word on the screen against the file.

Not compared, because the driver keeps no record to hold them to or they
differ from run to run: times and latencies; the highest number of sessions
open at once; the word of a --system report (other programs of the machine
belong to it; it is only held to its own screen); gaps, notes and reasons in
words; inventory's lines per program and per provider on the screen (only its
totals are read); objects inventory did not see generated; the size of a
private key that no operation shows.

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
    COMMANDS, MATRIX, SETS, WORD_SCENES, tables_may_be_missing)
from same_numbers_reports import read_report  # noqa: E402
from same_numbers_truth import (  # noqa: E402
    Damaged, library_version, surviving_image, threads, truth)

SCHEMA = "p11scope/known-differences/v1"
ISSUE_RE = re.compile(r"^(KI-[0-9]{2}|[RN][0-9]+)( (KI-[0-9]{2}|[RN][0-9]+))*$")
ROW_KEYS = {"provider", "scene", "command", "issue", "reason", "numbers"}
MORE_KEYS = {"may", "says"}

# The places where inventory says how many calls of a program it could not
# put into its key and mechanism tables. Its own words; an unknown wording
# gives no number, and then nothing may be short.
LACKING = (
    ("unrouted", "semantic calls unrouted",
     re.compile(r"^(\d+) calls? shed without a route")),
    ("without details", "calls counted without key details",
     re.compile(r"^(\d+) calls?:")),
    ("of one caller", "caller ",
     re.compile(r"(\d+) (?:of its )?calls? (?:made by this caller before its "
                r"exec )?have no key details")),
)
# The column of a table row that counts its calls.
COLUMN = re.compile(r" (?:calls|errors|completed|failed|sized|unfinished"
                    r"|mechanism 0x[0-9a-f]+)$")
TABLES = ("key", "mechanism")


def table_rows(numbers, table):
    """{row: {number name: value}} of one table: a mechanism's calls and
    errors are one row, and all columns of a key operation."""
    rows = collections.defaultdict(dict)
    for name, value in numbers.items():
        if name.startswith(table + " ") and name != "mechanism tables":
            rows[COLUMN.sub("", name)][name] = value
    return rows


def calls_of(row, name):
    """How many calls, operations or objects a row counts."""
    return row.get(f"{name} calls", row.get(name, 0))


def lacking_calls(folder, meta):
    """The number of calls the report itself gives as missing from its
    tables. The statements overlap (one call can be named by its caller, by
    the total of shed calls and in the object tables), so the largest of them
    counts, never their sum."""
    report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    mine = {m["id"] for m in report["modules"]
            if meta["module"] in m["paths"]}
    stated = collections.Counter()
    for gap in report["gaps"]:
        if gap["module"] is not None and gap["module"] not in mine:
            continue
        for kind, subject, pattern in LACKING:
            if gap["subject"].startswith(subject) and \
                    (match := pattern.search(gap["reason"])):
                stated[kind] += int(match[1])
    observations = report["object_observations"]
    for row in observations.get("unattributed") or []:
        stated["unattributed"] += row["count"]
    return max(stated.values(), default=0)


def short_of_the_ended_program(folder, meta, want, got, notes):
    """In a cell where a program ended early, take out of want and got what
    the report may lack of it: rows of the ended image that were not read
    (R3) or hold part of its calls (R17), and together no more calls than the
    report itself gives as missing from that table. The rows are added to
    notes."""
    path = folder / "work" / "truth.txt"
    survivor = truth(path, meta["command"], surviving_image(
        path.read_text(encoding="utf-8").splitlines()))
    stated = lacking_calls(folder, meta)
    for table in TABLES:
        have, full, alive = (table_rows(numbers, table)
                             for numbers in (got, want, survivor))
        short = {}
        lacking = 0
        for row, numbers in full.items():
            there, least = have.get(row, {}), alive.get(row, {})
            if there == numbers:
                continue
            if not all(least.get(n, 0) <= there.get(n, 0) <= numbers.get(n, 0)
                       for n in numbers.keys() | there.keys()):
                continue  # compared as usual: red
            short[row] = there
            lacking += calls_of(numbers, row) - calls_of(there, row)
        # Operations the report lists without a key are a part of what the
        # rows of their kind lack, not rows of their own.
        keyless = {row: numbers for row, numbers in have.items()
                   if row.endswith(" without a key")}
        for row, numbers in list(keyless.items()):
            kind = row.removesuffix(" without a key") + " "
            lacked = sum(calls_of(full[other], other) - calls_of(there, other)
                         for other, there in short.items()
                         if other.startswith(kind))
            if calls_of(numbers, row) > lacked:
                del keyless[row]  # more than is lacking: compared, red
        if not short:
            continue
        if lacking > stated:
            notes["short"].append(
                f"{table} rows lack {lacking}, the report gives {stated}")
            continue
        for row, there in sorted(short.items()):
            numbers = full[row]
            if there == alive.get(row, {}):
                notes["R3"].append(row)
            else:
                notes["R17"].append(", ".join(
                    f"{n} {there.get(n, 0)} of {v}"
                    for n, v in sorted(numbers.items())
                    if there.get(n, 0) != v))
            for name in numbers:
                del want[name]
                got.pop(name, None)
        for row, numbers in keyless.items():
            notes["R17"].append(f"{row} {calls_of(numbers, row)}")
            for name in numbers:
                del got[name]


def new_notes():
    return {"R3": [], "R17": [], "short": []}


def word_only(folder, want, got, odd):
    """A scene in which how much is missed depends on when the hooks came:
    the report must say partial, and counts nothing the driver did not do
    (before an attached command's hooks included)."""
    result = dict(odd)
    if got.get("complete") != "PARTIAL":
        result["complete"] = got.get("complete", "no word")
    counted = got.get("calls", 0) + got.get("calls at another library", 0)
    done = sum(threads(folder / "work" / "truth.txt").values())
    if counted > done:
        result["calls above what the driver did"] = counted - done
    return result


def differences(folder, state, notes=None):
    """{number: value the command printed} where it is not the driver's, and
    where the command disagrees with itself. notes takes what R3 and R17 let
    be short."""
    meta = json.loads((folder / "cell.json").read_text(encoding="utf-8"))
    if meta["error"]:
        raise Damaged(meta["error"])
    for key in ("driver_rc", "observer_rc"):
        if meta.get(key, 0) != 0:
            raise Damaged(f"{key} {meta[key]}")
    want = truth(folder / "work" / "truth.txt", meta["command"])
    got, kinds, odd = read_report(folder, meta, state)
    if meta["scene"] in WORD_SCENES:
        return word_only(folder, want, got, odd)
    if tables_may_be_missing(meta["scene"], meta["command"]):
        notes = notes if notes is not None else new_notes()
        short_of_the_ended_program(folder, meta, want, got, notes)
        # A report that lacks what R3 or R17 names says partial for it.
        if any(notes.values()):
            kinds = kinds - {"complete"}
            got.pop("complete", None)
            want.pop("complete", None)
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
    result = dict(odd)
    for name in set(want) | set(got):
        kind = "per-function" if per_function(name) else name.split()[0]
        if name in absent:
            result[name] = got[name]
            continue
        if kind in skipped or (kind not in kinds and name not in got):
            continue
        printed = got.get(name, 0)
        if printed != want.get(name, 0):
            result[name] = printed
    return result


class Known(collections.defaultdict):
    """{cell: {number: (issue, value)}}, with the second sets of numbers and
    the sentences a cell must print beside it."""

    def __init__(self):
        super().__init__(dict)
        self.may = collections.defaultdict(list)
        self.says = collections.defaultdict(list)


def a_value(value):
    if type(value) is dict and set(value) == {"between"}:
        ends = value["between"]
        return type(ends) is list and len(ends) == 2 and \
            all(type(end) is int for end in ends) and ends[0] < ends[1]
    # A number that belongs to the library's own insides is listed for each
    # library version it was measured with.
    values = value.values() if type(value) is dict else [value]
    return bool(values) and all(type(v) in (int, str) for v in values)


def load_known(path):
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if set(document) != {"schema", "rows"} or document["schema"] != SCHEMA:
        raise Damaged("the list wants exactly schema and rows")
    known = Known()
    for row in document["rows"]:
        if not ROW_KEYS <= set(row) <= ROW_KEYS | MORE_KEYS:
            raise Damaged(f"row keys {sorted(row)}")
        cell = (row["provider"], row["scene"], row["command"])
        says = row.get("says", [])
        if cell[2] not in COMMANDS or not ISSUE_RE.match(row["issue"]) or \
                not row["reason"] or not row["numbers"] or \
                row.get("may", True) is not True or type(says) is not list or \
                not all(type(text) is str and text for text in says):
            raise Damaged(f"row {cell} {row['issue']!r}")
        may = "may" in row
        for name, value in row["numbers"].items():
            if not (may and value is None) and not a_value(value):
                raise Damaged(f"{cell} {name}: a number or a word is wanted")
            if not may and name in known[cell]:
                raise Damaged(f"{cell} {name} is listed twice")
            if not may:
                known[cell][name] = (row["issue"], value)
        if may:
            known.may[cell].append(
                {name: (row["issue"], value)
                 for name, value in row["numbers"].items()})
        known.says[cell] += says
    return known


def per_function(name):
    """A number that only a command which sees each return value prints."""
    return name.split()[0] in ("error", "errors", "succeeded") or " C_" in name


def judge(found, listed, version=None, may=()):
    """The problems of one cell: unlisted differences and stale entries. A
    second set of may replaces the listed numbers as a whole."""
    problems = judge_one(found, listed, version)
    for other in may:
        both = {**listed, **other}
        if problems and not judge_one(found, {
                name: entry for name, entry in both.items()
                if entry[1] is not None}, version):
            return []
    return problems


def judge_one(found, listed, version):
    problems = []
    listed = {name: value for name, (_, value) in listed.items()}
    for name, value in list(listed.items()):
        if type(value) is not dict or "between" in value:
            continue
        if version in value:
            listed[name] = value[version]
        else:
            del listed[name]
            problems.append(f"{name}: the list has no number for library "
                            f"version {version} (it has {sorted(value)})")
    ranged = listed.get("calls")
    if type(ranged) is dict and type(found.get("calls")) is int and \
            found["calls"] < ranged["between"][1]:
        found = {n: v for n, v in found.items() if not per_function(n)}
        listed = {n: v for n, v in listed.items() if not per_function(n)}
    for name in sorted(set(found) | set(listed)):
        if name not in listed:
            problems.append(f"{name} is {found[name]}, not the driver's")
        elif name not in found:
            problems.append(f"{name}: listed as {listed[name]}, but it no "
                            "longer differs (take it off the list)")
        elif type(listed[name]) is dict:
            low, high = listed[name]["between"]
            if type(found[name]) is not int or not low <= found[name] <= high:
                problems.append(f"{name} is {found[name]}, listed between "
                                f"{low} and {high}")
        elif type(found[name]) is not type(listed[name]) or \
                found[name] != listed[name]:
            problems.append(f"{name} is {found[name]}, listed {listed[name]}")
    return problems


def unsaid(folder, sentences):
    """The problems of the sentences a cell must print about its library."""
    if not sentences:
        return []
    module = json.loads(
        (folder / "cell.json").read_text(encoding="utf-8"))["module"]
    path = folder / "report.txt"
    if not path.exists():
        path = folder / "observer.out"
    lines = path.read_text(encoding="utf-8").splitlines()
    return [f"not said about the library: {text}" for text in sentences
            if not any(text in line and module in line for line in lines)]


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
            notes = new_notes()
            found[cell] = differences(folder, state, notes)
            problems = judge(found[cell], known.get(cell, {}),
                             library_version(folder / "work" / "truth.txt"),
                             known.may.get(cell, ()))
            problems += unsaid(folder, known.says.get(cell, []))
            detail = (f"{len(found[cell])} listed differences"
                      if not problems else "; ".join(problems[:6]))
            if notes["R3"]:
                detail += "; R3: missing " + ", ".join(notes["R3"])
            if notes["R17"]:
                detail += "; R17: short " + "; ".join(notes["R17"])
            if notes["short"]:
                detail += "; " + "; ".join(notes["short"])
            if missed is not None:
                missed[cell] = notes
        except (Damaged, OSError, ValueError, KeyError, TypeError,
                IndexError) as error:
            problems = [f"{type(error).__name__}: {error}"]
            detail = problems[0]
        rows.append({"cell": name, "pass": not problems,
                     "qualification": "failed" if problems else "qualified",
                     "detail": detail})
    # Rows that are lacking in every cell where they may be are lacking
    # always, whatever each report says about it.
    may = [cell for cell in (missed or {})
           if tables_may_be_missing(*cell[1:])]
    never = [table for table in TABLES if len(may) > 1 and all(
        any(row.startswith(table) for row in missed[cell]["R3"])
        for cell in may)]
    if never:
        rows.append({"cell": "same-numbers-missing-rows", "pass": False,
                     "qualification": "failed",
                     "detail": f"{', '.join(never)} rows of the ended program "
                               f"are missing in all {len(may)} cells where "
                               "they may be"})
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
