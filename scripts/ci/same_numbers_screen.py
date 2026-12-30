# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""What a user reads on the screen, to be compared with the report of the
same run. Only lines that carry a number or the word of the report are read;
the latencies are not."""

import collections
import re

from same_numbers_truth import Damaged

SUMMARY = re.compile(
    r"(\d+) completed calls?; (\d+) returned errors?; "
    r"(\d+) entr(?:y|ies) without an observed return\.")
WORD = re.compile(r"coverage: (complete|partial)\b.*")
FUNCTION = re.compile(
    r"(C_\w+(?:\|C_\w+)*)(?: \[[^\]]*\])?\s+\S+\s+(\d+)\s+(\d+)\s.*\s(\d+)")
REASON = re.compile(r"(C_\w+(?:\|C_\w+)*): ((?:CKR_\w+|0x[0-9a-fA-F]+) x\d+"
                    r"(?:, (?:CKR_\w+|0x[0-9a-fA-F]+) x\d+)*)")
MECHANISM = re.compile(r"(\S+)\s+(\d+)\s+(\d+)")
SESSIONS = re.compile(
    r"sessions: (\d+) opened, peak (\d+) at once, (\d+) still open"
    r"(?:; logins: (.+))?")
# The note about child programs, the same words in every command.
CHILDREN = re.compile(
    r"note: (?:child programs of the observed process are not included"
    r"|(\d+) child programs? of the observed process made no part of this "
    r"report); `run` or `--cgroup` includes them\.")
# inventory's totals.
ALL_ENTRIES = re.compile(r"Entries at all providers: (\d+)\..*")
# Only the lines of ended programs; a line of a listed caller says "At least"
# too, and its entries are in the report's edges.
ENDED_ENTRIES = re.compile(
    r"applications? .+ \(ended[^)]*\) -> module .+: "
    r"At least (\d+) entries observed\b.*")
ENDED_REST = re.compile(
    r"ended programs at \d+ more provider files?: at least (\d+) entries")
UNIDENTIFIED = re.compile(r"unidentified callers: at least (\d+) calls? .*")
KEY_HEADER = re.compile(
    r"key operations: (\d+) keys? on \d+ providers?; rev (\d+) (\S+); "
    r"(\d+) sessions?")
KEY_TALLY = re.compile(
    r"  .+: (\w+) (\d+) completed, (\d+) returned (?:an )?errors?, "
    r"(\d+) active \w+(?:;.*| \(.*)?")


def lines_of(path):
    return path.read_text(encoding="utf-8").splitlines()


def word(lines):
    """The word of the report: exactly one coverage line."""
    found = [m[1].upper() for m in map(WORD.fullmatch, lines) if m]
    if len(found) != 1:
        raise Damaged(f"{len(found)} coverage lines on the screen")
    return found[0]


def children(lines):
    """(yes or no, the count if the note states one)."""
    found = [m for m in map(CHILDREN.fullmatch, lines) if m]
    if len(found) > 1:
        raise Damaged("two notes about child programs")
    if not found:
        return "no", None
    count = found[0][1]
    return "yes", int(count) if count else None


def unread(line):
    return Damaged(f"screen line not understood: {line[:120]}")


def table_screen(path):
    """The screen of run, metrics and profile."""
    lines = lines_of(path)
    screen = {"word": word(lines), "children": children(lines),
              "functions": collections.Counter(),
              "failed": collections.Counter(),
              "pending": 0, "reasons": collections.Counter(),
              "mechanisms": collections.Counter(), "summary": None,
              # No line about sessions is printed when there was none.
              "sessions": (0, 0), "logins": 0}
    table = None
    for line in lines:
        head = line.split()
        if head[:3] == ["FUNCTION", "PROVIDER", "CALLS"]:
            table = "functions"
        elif head[:2] == ["MECHANISM", "CALLS"]:
            table = "mechanisms"
        elif line == "ERROR REASONS:":
            table = "reasons"
        elif match := SUMMARY.fullmatch(line):
            screen["summary"] = tuple(map(int, match.groups()))
        elif match := SESSIONS.fullmatch(line):
            screen["sessions"] = (int(match[1]), int(match[3]))
            screen["logins"] = sum(
                map(int, re.findall(r" x(\d+)", match[4] or "")))
            table = None
        elif line.startswith("sessions: "):
            raise unread(line)
        elif table == "functions" and (match := FUNCTION.fullmatch(line)):
            screen["functions"][match[1]] += int(match[2])
            screen["failed"][match[1]] += int(match[3])
            screen["pending"] += int(match[4])
        elif table == "reasons" and (match := REASON.fullmatch(line)):
            for part in match[2].split(", "):
                rv, n = part.split(" x")
                screen["reasons"][(match[1], rv)] += int(n)
        elif table == "mechanisms" and (match := MECHANISM.fullmatch(line)):
            screen["mechanisms"][(match[1], int(match[3]))] += int(match[2])
        else:
            table = None
    if screen["summary"] is None:
        raise Damaged("no line of totals on the screen")
    return screen


def inventory_screen(path):
    lines = lines_of(path)
    screen = {"word": word(lines), "children": children(lines),
              "all entries": None, "ended entries": 0, "unidentified": None,
              "keys": None, "tallies": collections.Counter()}
    for line in lines:
        if match := ALL_ENTRIES.fullmatch(line):
            screen["all entries"] = int(match[1])
        elif match := UNIDENTIFIED.fullmatch(line):
            screen["unidentified"] = int(match[1])
        elif match := (ENDED_ENTRIES.fullmatch(line)
                       or ENDED_REST.fullmatch(line)):
            screen["ended entries"] += int(match[1])
        elif ("(ended" in line and " -> module " in line
              or line.startswith("ended programs at ")):
            raise unread(line)
        elif match := KEY_HEADER.fullmatch(line):
            screen["keys"] = (int(match[1]), int(match[2]), match[3],
                              int(match[4]))
        elif match := KEY_TALLY.fullmatch(line):
            for column, value in zip(("completed", "failed", "active"),
                                     match.groups()[1:]):
                screen["tallies"][(match[1], column)] += int(value)
        elif line.startswith("  ") and " completed, " in line \
                and " active " in line:
            raise unread(line)
    return screen
