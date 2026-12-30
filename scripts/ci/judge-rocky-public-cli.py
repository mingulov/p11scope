#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Judge the Rocky public-CLI leg: the uniform gate plus the F1 record carve-out.

Usage: python3 -I scripts/ci/judge-rocky-public-cli.py CELLS_DIR

CELLS_DIR holds results.jsonl plus the per-cell typed failure sidecars
(<cell>.typed-failure.json) that scripts/qualify-public-cli.sh wrote.
The judge runs the uniform check-cell-results.py gate over all 47 rows
with the rocky declaration (the four declared expected failures plus
the two F1 carved cells, the same smoke pair, intermittent quartet
and required set the uniform gate uses; no known-failing ledger, which
cannot express a kernel-scoped row -- the oracle's typed F1 record is
this leg's known-failing instrument), pins the closed 47-cell set
itself (the ledger-less uniform run cannot see extra rows), then accepts `system` and
`mt-system` only from the oracle's typed rocky-f1 record: each carved
row must read pass=false with qualification expected-failure and its
run-bound sidecar must equal the exact record the oracle mints for the
exact F1 shape after every later check passes. Any other failure -- a
missing or stale sidecar, a wrong record field, another failed cell,
an unexpected pass -- fails naming it.

Exit 0 when the leg matches; exit 1 with named problems otherwise.
"""

import importlib.util
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
# A gate must not mutate the tree it validates: importing the shared
# row validator must not drop __pycache__ into staged scripts.
sys.dont_write_bytecode = True
from result_row import duplicate_cells, parse_json_strict, validate_row  # noqa: E402

# The uniform 47-cell closed set (privileged-tests.yml public-cli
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
    "counter-prearm-overlay",
    "one-file-stays",
    "one-file-ended",
    "one-file-identity",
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
# Owning lanes of the intermittent cells (the CELL=LANE declarations
# of the uniform gate in privileged-tests.yml; pinned there too).
INTERMITTENT_LANES = {
    "counter-counts-system": "task/v072-c16",
    "counter-timestamps-system": "task/v072-c16",
    "counter-latency-system": "task/v072-c16",
    "select-endpoint-system": "task/v072-c16",
}
# The F1 carve-out: the only cells that may land expected-failure on
# the Rocky leg beyond the declared quartet, and only with the exact
# typed F1 record below.
ROCKY_F1_CELLS = frozenset({"system", "mt-system"})


def f1_record(cell):
    """The exact rocky-f1 record for one carved cell.

    scripts/public-cli-oracle.py rocky_f1_gap_signature mints exactly
    this dict for the exact F1 shape after every later check passes;
    the suite pins the agreement behaviorally (no literal to drift),
    so an oracle change fails there until this judge is re-pinned.
    """
    return {"cell": cell, "branch": "rocky_f1_known_gap", "lane": "profile",
            "mode": "profile", "known_gap": "rocky_f1",
            "all_other_checks": "pass"}


def fail(message):
    print("judge-rocky-public-cli: %s" % message, file=sys.stderr)
    return 1


def checker_module():
    """The uniform gate module, for its run-bound sidecar loader.

    The record check reuses check-cell-results.py's own
    cell_sidecar_signature (strict JSON, exact cell/run_id/signature
    keys, run binding, typed-signature validation), never a copy.
    """
    path = Path(__file__).resolve().parent / "check-cell-results.py"
    spec = importlib.util.spec_from_file_location("rocky_uniform_checker", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def uniform_gate_argv(cells):
    """The uniform gate with the rocky declaration: every row judged,
    the two carved cells declared expected-failure, everything else
    exactly as the mainline declaration."""
    checker = str(Path(__file__).resolve().parent / "check-cell-results.py")
    argv = [sys.executable, "-I", checker, str(cells / "results.jsonl")]
    for cell in sorted(SMOKE_CELLS):
        argv += ["--allow-nonqualifying", cell]
    for cell in sorted(EXPECTED_CELLS | ROCKY_F1_CELLS):
        argv += ["--expected-failure", cell]
    for cell in sorted(NEED - EXPECTED_CELLS - INTERMITTENT_CELLS):
        argv += ["--require", cell]
    for cell in sorted(INTERMITTENT_CELLS):
        argv += ["--intermittent-failure",
                "%s=%s" % (cell, INTERMITTENT_LANES[cell])]
    return argv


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


def check_f1_records(cells, by_cell, checker):
    """Each carved cell needs its exact run-bound oracle record."""
    problems = []
    for cell in sorted(ROCKY_F1_CELLS):
        row = by_cell.get(cell)
        if row is None:
            problems.append("missing carved cell " + cell)
            continue
        detail = row["detail"][:200] if isinstance(row.get("detail"), str) else ""
        if row.get("pass") is not False or row.get("qualification") != "expected-failure":
            problems.append("carved cell %s is not a failed expected-failure row" % cell)
            print("UNEXPECTED-PASS %s %s" % (cell, detail))
            continue
        if not (cells / ("%s.typed-failure.json" % cell)).is_file():
            problems.append("missing F1 sidecar for %s" % cell)
            print("FAIL %s %s" % (cell, detail))
            continue
        signature, error = checker.cell_sidecar_signature(cells, cell, row.get("run_id"))
        if error is not None:
            problems.append(error)
            print("FAIL %s %s" % (cell, detail))
            continue
        if signature != f1_record(cell):
            problems.append("wrong F1 record for %s" % cell)
            print("FAIL %s %s" % (cell, detail))
            continue
        print("ROCKY-F1 %s %s" % (cell, detail))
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
    # The closed 47-cell set: the ledger-less uniform run cannot see
    # extra rows, so the judge pins the set itself.
    for name in sorted(NEED - set(by_cell)):
        problems.append("missing cell " + name)
    for name in sorted(set(by_cell) - NEED):
        problems.append("extra cell " + name)
    # The uniform gate first: every row judged, the carved cells
    # declared, the closed set enforced. Its own voice passes through.
    uniform = subprocess.run(uniform_gate_argv(cells), capture_output=True,
                             text=True, timeout=300)
    sys.stdout.write(uniform.stdout)
    sys.stderr.write(uniform.stderr)
    if uniform.returncode != 0:
        problems.append("uniform check-cell-results gate failed (rc=%d)"
                        % uniform.returncode)
    problems.extend(check_f1_records(cells, by_cell, checker_module()))
    if problems:
        for problem in problems:
            print("judge-rocky-public-cli: %s" % problem, file=sys.stderr)
        return 1
    print("judge-rocky-public-cli: %d rows ok "
          "(%d ROCKY-F1, %d expected failures)"
          % (len(by_cell), len(ROCKY_F1_CELLS), len(EXPECTED_CELLS)))
    return 0


def entry(argv):
    try:
        return main(argv)
    except (OSError, RecursionError, TypeError, ValueError, KeyError,
            UnicodeError, subprocess.TimeoutExpired) as exc:
        print("judge-rocky-public-cli: internal refusal: %s: %s"
              % (type(exc).__name__, exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(entry(sys.argv[1:]))
