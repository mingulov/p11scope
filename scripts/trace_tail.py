#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""The sentences that `p11scope trace` and `run --trace` print after EVIDENCE.

One list for every checker that reads a trace line by line. A line that is not
in it is refused there. src/trace.rs terminal_summary writes these lines. Two
kinds of it are left out on purpose, because no checked workload may cause
them: the notes on a --module file that nobody used, and the list of callers
whose calls failed, which names processes.
"""
import re

HINT = "run with -v for details"
# src/provider_sum.rs PASSED_ON_CALLS
PASSED_ON = (
    "A call that is passed on from one provider to another counts at each of them, "
    "so this can be more than the calls the programs made.")
# src/render/causes.rs totals_line
TOTALS = re.compile(
    r"(?:At least )?[0-9]+ completed calls?; [0-9]+ returned errors?; "
    r"[0-9]+ entr(?:y|ies) without an observed return\.")
# src/mechanism_names.rs hidden_mechanisms_line
HIDDEN_MECHANISMS = re.compile(
    r"mechanism value not in the registry \(names unconfirmed\): [1-9][0-9]*")
# src/render/verdict/library_gaps.rs early_calls_line: both name three
# libraries at most and the number of the others.
EARLY_CALLS = (
    "Mapped before the watch started, earlier calls are not counted: ",
    "A program could use this library before all its functions were hooked, "
    "calls until then are not counted: ",
)
MORE = re.compile(r"(.*), and [1-9][0-9]* more", re.DOTALL)


def libraries_of(evidence):
    """The paths of the libraries that an EVIDENCE record lists."""
    rows = evidence.get("discovery") if isinstance(evidence, dict) else None
    rows = rows if isinstance(rows, list) else []
    return {row["path"] for row in rows if isinstance(row, dict) and isinstance(row.get("path"), str)}


def _names_libraries(text, libraries):
    if not text.endswith("."):
        return False
    text, more = text[:-1], MORE.fullmatch(text[:-1])
    paths = (more[1] if more else text).split(", ")
    if len(paths) > 3 or (more and len(paths) != 3) or paths != sorted(set(paths)):
        return False
    return all(path in libraries for path in paths)


def is_tail_line(line, libraries):
    """Whether `line` is one of these sentences. A sentence about libraries has
    to name some of `libraries`, the ones the EVIDENCE record lists."""
    if line in (HINT, PASSED_ON) or line.startswith("coverage: "):
        return True
    if TOTALS.fullmatch(line) or HIDDEN_MECHANISMS.fullmatch(line):
        return True
    return any(line.startswith(start) and _names_libraries(line[len(start):], libraries)
               for start in EARLY_CALLS)
