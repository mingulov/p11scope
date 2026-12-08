#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Judge the Rocky public-CLI leg: the uniform 43-cell gate plus the F1 carve-out.

Usage: python3 -I scripts/ci/judge-rocky-public-cli.py CELLS_DIR

CELLS_DIR holds results.jsonl plus the per-cell evidence (system.json,
mt-system.json) that scripts/qualify-public-cli.sh wrote. Every cell
except `system` and `mt-system` is judged exactly like the uniform
gate in privileged-tests.yml (closed 43-cell set, smoke pair,
declared expected-failure quartet, intermittent quartet, everything
else a qualified pass). `system` and `mt-system` fail on the Rocky
5.14 vendor kernel because fanotify lacks FAN_REPORT_PIDFD there, so
file learning is unavailable; the producer discloses exactly one
skip for it and the oracle fails the cell at the gap gate.

The carve-out pins that failure on typed records, never on prose:
the row must read pass=false with qualification failed and the
oracle's exact gap-gate detail, and the cell's own v3 profile report
must carry exactly one skip — the producer's LEARNED_SKIP_SUBJECT
with LEARNED_UNAVAILABLE_REASON (src/render.rs,
src/records/skip.rs) — with zero descendant gaps, no skipped
modules, a lossy/skipped observation and zeroed loss counters. Any
other failure — another detail, another skip, an extra gap, a
missing report — fails naming it. An unexpected pass fails too.

Exit 0 when the leg matches; exit 1 with named problems otherwise.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
# A gate must not mutate the tree it validates: importing the shared
# row validator must not drop __pycache__ into staged scripts.
sys.dont_write_bytecode = True
from result_row import duplicate_cells, parse_json_strict, validate_row  # noqa: E402

# The uniform 43-cell closed set (privileged-tests.yml public-cli
# judge `need` set; tests/python/test_judge_rocky_public_cli.py pins
# the agreement, so a uniform change fails there until this judge is
# re-pinned, never silently).
NEED = frozenset({
    "doctor", "profile-pid", "names-pid", "verdict-pid", "metrics-pid",
    "trace-pid", "run-short", "run-cover", "run-prearm", "parent-chain",
    "mt-exact", "system", "sigint", "second-sigint", "mt-metrics",
    "mt-errors", "mt-shared", "mt-churn", "mt-trace",
    "counter-latency-mt", "mt-system", "mt-system-metrics",
    "metrics-shortlived-scope", "inventory-mt-pid", "inventory-mt-system",
    "inventory-provider-info-pid", "fifo-refused", "inventory-event-stdout",
    "profile-cgroup", "metrics-cgroup", "trace-cgroup", "inventory-cgroup",
    "counter-counts-pid", "counter-timestamps-pid", "counter-latency-pid",
    "counter-counts-system", "counter-timestamps-system",
    "counter-latency-system", "select-endpoint-pid", "select-endpoint-system",
    "profile-pid-ia32", "run-ia32", "startup-to-capturing",
})
SMOKE_CELLS = frozenset({"trace-pid", "mt-trace"})
EXPECTED_CELLS = frozenset({"profile-cgroup", "trace-cgroup",
                            "profile-pid-ia32", "run-ia32"})
INTERMITTENT_CELLS = frozenset({"counter-counts-system",
                                "counter-timestamps-system",
                                "counter-latency-system",
                                "select-endpoint-system"})
# The F1 carve-out: the only cells that may fail on the Rocky leg,
# and only with the exact typed signature below.
ROCKY_F1_CELLS = frozenset({"system", "mt-system"})

# The producer's exact F1 skip (src/render.rs LEARNED_SKIP_SUBJECT /
# LEARNED_UNAVAILABLE_REASON, ported to src/records/skip.rs; the
# suite pins both against the Rust sources).
F1_SKIP = {"name": "learned provider file",
           "reason": "file learning was unavailable; short-lived first "
                     "loads of new provider files were not learned"}
# The oracle's exact gap-gate detail for this shape
# (scripts/public-cli-oracle.py: no burst note attaches when causes
# are ["skipped"], so the message stands alone).
F1_DETAIL = "lossy or unknown observation gap class"
# The oracle's loss counters (scripts/public-cli-oracle.py
# LOSS_COUNTERS; the suite pins the agreement).
LOSS_COUNTERS = ("event_loss", "in_flight_at_end", "start_insert_failures",
                 "unmatched_returns", "rv_update_failures",
                 "cgroup_scope_failures", "abi_refusals", "malformed_records",
                 "discovery_ring_loss", "discovery_state_failures",
                 "discovery_read_failures", "discovery_truncated",
                 "task_uprobe_link_losses")


def fail(message):
    print("judge-rocky-public-cli: %s" % message, file=sys.stderr)
    return 1


def read_rows(cells):
    path = cells / "results.jsonl"
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None, ["missing results file: %s" % path]
    except (OSError, UnicodeDecodeError) as error:
        return None, ["cannot read %s: %s" % (path, error)]
    rows = []
    problems = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = parse_json_strict(line)
        except ValueError as error:
            problems.append("line %d: %s" % (number, error))
            continue
        if not isinstance(row, dict):
            problems.append("line %d: row is not an object" % number)
            continue
        for problem in validate_row(row):
            problems.append("line %d: %s" % (number, problem))
        rows.append(row)
    if problems:
        return None, problems
    if not rows:
        return None, ["no result rows"]
    for cell in duplicate_cells(rows):
        problems.append("duplicate cell %s" % cell)
    if problems:
        return None, problems
    return rows, []


def check_f1_evidence(cells, cell):
    """The typed F1 signature for one carved cell, or problem lines."""
    path = cells / ("%s.json" % cell)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ["missing evidence for %s: %s" % (cell, path)]
    except (OSError, UnicodeDecodeError) as error:
        return ["cannot read %s: %s" % (path, error)]
    try:
        report = parse_json_strict(text)
    except ValueError as error:
        return ["%s is not strict JSON: %s" % (path.name, error)]
    if not isinstance(report, dict):
        return ["%s is not an object" % path.name]
    problems = []
    if report.get("schema") != "p11scope/observed-profile/v3":
        problems.append("%s: not a v3 profile report" % cell)
    capture = report.get("capture")
    if not isinstance(capture, dict) or capture.get("scope") != "system":
        problems.append("%s: report capture scope is not system" % cell)
    evidence = report.get("evidence")
    if not isinstance(evidence, dict):
        return problems + ["%s: missing capture evidence" % cell]
    if evidence.get("skipped") != [F1_SKIP]:
        problems.append("%s: skipped is not exactly the F1 row" % cell)
    if evidence.get("modules_skipped") != []:
        problems.append("%s: modules_skipped is not empty" % cell)
    if evidence.get("pid_descendant_gaps") != 0:
        problems.append("%s: pid_descendant_gaps is not 0" % cell)
    gap_classes = evidence.get("gap_classes")
    observation = gap_classes.get("observation") if isinstance(gap_classes, dict) else None
    observation = observation if isinstance(observation, dict) else {}
    if observation.get("status") != "lossy" or observation.get("causes") != ["skipped"]:
        problems.append("%s: observation is not lossy/skipped" % cell)
    for key in LOSS_COUNTERS:
        value = evidence.get(key)
        if type(value) is not int or value != 0:
            problems.append("%s: loss counter %s is not zero" % (cell, key))
    return problems


def main(argv):
    if len(argv) != 1:
        return fail("usage: judge-rocky-public-cli.py CELLS_DIR")
    cells = Path(argv[0])
    if not cells.is_dir():
        return fail("cells dir not found: %s" % cells)
    rows, problems = read_rows(cells)
    if rows is None:
        for problem in problems:
            print("judge-rocky-public-cli: %s" % problem, file=sys.stderr)
        return 1
    by_cell = {}
    for row in rows:
        by_cell.setdefault(row.get("cell"), row)
    for name in sorted(NEED - set(by_cell)):
        problems.append("missing cell " + name)
    for name in sorted(set(by_cell) - NEED):
        problems.append("extra cell " + name)
    actual_expected = set()
    actual_smoke = set()
    for row in rows:
        cell, passed, qual = row["cell"], row["pass"], row["qualification"]
        detail = row["detail"][:200] if isinstance(row.get("detail"), str) else ""
        if cell in ROCKY_F1_CELLS:
            if passed or qual != "failed":
                problems.append("unexpected pass " + cell)
                print("UNEXPECTED-PASS %s %s" % (cell, detail))
            elif row.get("detail") != F1_DETAIL:
                problems.append("wrong detail for %s" % cell)
                print("FAIL %s %s" % (cell, detail))
            else:
                evidence_problems = check_f1_evidence(cells, cell)
                if evidence_problems:
                    problems.extend(evidence_problems)
                    print("FAIL %s %s" % (cell, detail))
                else:
                    print("ROCKY-F1 %s %s" % (cell, detail))
        elif qual == "expected-failure":
            actual_expected.add(cell)
            if passed:
                problems.append("unexpected pass " + cell)
                print("UNEXPECTED PASS %s %s" % (cell, detail))
            elif cell in EXPECTED_CELLS:
                print("EXPECTED %s %s" % (cell, detail))
            elif cell in INTERMITTENT_CELLS:
                print("INTERMITTENT %s %s" % (cell, detail))
            else:
                problems.append("undeclared expected " + cell)
                print("UNDECLARED EXPECTED %s %s" % (cell, detail))
        elif qual == "nonqualifying":
            if cell in SMOKE_CELLS:
                actual_smoke.add(cell)
                print("SMOKE %s %s" % (cell, detail))
            else:
                problems.append("non-smoke nonqualifying " + cell)
                print("FAIL %s %s" % (cell, detail))
        elif passed and qual == "failed":
            problems.append("inconsistent row " + cell)
            print("INCONSISTENT %s %s" % (cell, detail))
        elif not passed:
            problems.append("failed cell " + cell)
            print("FAIL %s %s" % (cell, detail))
        else:
            print("PASS %s %s" % (cell, detail))
    for name in sorted(EXPECTED_CELLS - actual_expected):
        problems.append("missing expected " + name)
    for name in sorted(actual_expected - EXPECTED_CELLS - INTERMITTENT_CELLS):
        problems.append("extra expected " + name)
    for name in sorted(SMOKE_CELLS - actual_smoke):
        problems.append("missing smoke " + name)
    for name in sorted(actual_smoke - SMOKE_CELLS):
        problems.append("extra smoke " + name)
    if problems:
        for problem in problems:
            print("judge-rocky-public-cli: %s" % problem, file=sys.stderr)
        return 1
    print("judge-rocky-public-cli: 43 rows ok "
          "(2 ROCKY-F1, 4 expected failures)")
    return 0


def entry(argv):
    try:
        return main(argv)
    except (OSError, RecursionError, TypeError, ValueError, KeyError,
            UnicodeError) as exc:
        print("judge-rocky-public-cli: internal refusal: %s: %s"
              % (type(exc).__name__, exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(entry(sys.argv[1:]))
