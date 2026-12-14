#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Implementation-mutation sweep over the shard count and ledger guards.

For every guard below, the sweep copies the two verifier scripts plus
their suites into a temporary tree (same relative layout, so the
suites' runpy imports resolve), applies exactly one anchored code
mutation disabling that guard, syntax-checks the mutant, and runs the
guard's suite class. The mutant is killed only when the run fails AND
the table's named killing test is among the failures; a mutant the
suite still passes, or one killed by a different test, fails the
sweep. Anchors are exact source text asserted unique: a guard that
moves without updating its anchor errors loudly instead of silently
passing, and the file:line column is informational (anchors rule).

Site table (V = count model in scripts/ci-test-partition.py,
L/R = ledger/run verifier in scripts/ci-nextest-partition.py):

| site | guard | mutant | killing test |
| V1 :287 | missing running/result lines raise | if False | test_missing_summary_refuses |
| V2 :291 | running != assigned raises | if False | test_missing_test_refuses |
| V3 :294 | terminal sum != assigned raises | if False | test_terminal_sum_mismatch_refuses |
| V4 :299 | filtered != listed - assigned raises | if False | test_short_filtered_refuses |
| L1 :570 | libtest-only rows reported | append -> pass | test_missing_rows_are_named |
| L2 :574 | nextest-only rows reported | append -> pass | test_missing_rows_are_named |
| L3 :578 | ignored-flag flips reported | if False | test_an_ignored_flag_flip_is_named |
| L4 :586 | sharded target in archive reported | if False | test_the_sharded_target_is_refused |
| L5 :596 | binary lost every test reported | append -> pass | test_a_binary_losing_every_test_is_named |
| L6 :600 | binary outside selection reported | append -> pass | test_a_binary_outside_the_selection_is_named |
| L7 :607 | stale empty-bin entry reported | if False | test_the_empty_bin_allowlist_excuses_and_goes_stale |
| L8 :611 | indexed binary missing via libtest | if False | test_an_indexed_binary_missing_from_both_is_named |
| L9 :614 | indexed binary missing in archive | if False | test_an_indexed_binary_missing_from_both_is_named |
| R1 :700 | event-file problems carried over | list -> [] | test_event_problems_fail_the_run |
| R2 :701 | suite failure reported | if False | test_a_failed_suite_is_named |
| R3 :710 | unqualified event name reported | append -> pass | test_an_event_name_without_binary_is_named |
| R4 :715 | outside-selection event reported | append -> pass | test_an_unknown_binary_is_named |
| R5 :722 | ambiguous attribution reported | if False | test_ambiguous_attribution_is_named |
| R6 :731 | unlisted execution reported | append -> pass | test_an_unlisted_execution_is_named |
| R7 :729 | unlisted all-ignored events pass through | if False | test_an_unlisted_ignored_event_passes |
| R8 :733 | double attribution reported | if False | test_aliased_execution_is_named_twice |
| R9 :738 | missing runnable execution reported | if False | test_a_missing_execution_is_named |
| R10 :742 | eventless runnable binary reported | if False | test_a_binary_losing_every_event_is_named |
| R11 :747 | executed ignored row reported | if False | test_an_ignored_row_with_execution_is_named |
| R12 :749 | non-ok terminal reported | elif False | test_a_failed_outcome_is_named |
| R13 :723 | unattributable ignored skipped | passthrough removed | test_unattributable_ignored_events_pass |

R7's killer is a positive test: the mutant breaks the passthrough,
so a passing run must fail. All other killers are negative tests
that fail when their guard stops firing.

Run: python3 -I scripts/ci-mutation-sweep.py
"""

import ast
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]

PARTITION_SCRIPT = "scripts/ci-test-partition.py"
NEXTEST_SCRIPT = "scripts/ci-nextest-partition.py"
PARTITION_SUITE = "tests/python/test_ci_test_partition.py"
NEXTEST_SUITE = "tests/python/test_ci_nextest_partition.py"

# (site, script, anchor, replacement, suite, class, killing test, guard)
MUTANTS = [
    ("V1", PARTITION_SCRIPT,
     "    if not running or not results:\n",
     "    if False:  # MUTANT V1\n",
     PARTITION_SUITE, "VerifySummaryOracleTests",
     "test_missing_summary_refuses", "missing summary raises"),
    ("V2", PARTITION_SCRIPT,
     "    if running[0] != assigned:\n",
     "    if False:  # MUTANT V2\n",
     PARTITION_SUITE, "VerifySummaryOracleTests",
     "test_missing_test_refuses", "running == assigned"),
    ("V3", PARTITION_SCRIPT,
     "    if passed + failed + ignored + measured != assigned:\n",
     "    if False:  # MUTANT V3\n",
     PARTITION_SUITE, "VerifySummaryOracleTests",
     "test_terminal_sum_mismatch_refuses", "terminal sum == assigned"),
    ("V4", PARTITION_SCRIPT,
     "    if filtered != listed - assigned:\n",
     "    if False:  # MUTANT V4\n",
     PARTITION_SUITE, "VerifySummaryOracleTests",
     "test_short_filtered_refuses", "filtered == listed - assigned"),
    ("L1", NEXTEST_SCRIPT,
     '        problems.append(f"libtest-only row: {binary_id} {name}")\n',
     "        pass  # MUTANT L1\n",
     NEXTEST_SUITE, "LedgerTests",
     "test_missing_rows_are_named", "libtest-only rows reported"),
    ("L2", NEXTEST_SCRIPT,
     '        problems.append(f"nextest-only row: {binary_id} {name}")\n',
     "        pass  # MUTANT L2\n",
     NEXTEST_SUITE, "LedgerTests",
     "test_missing_rows_are_named", "nextest-only rows reported"),
    ("L3", NEXTEST_SCRIPT,
     "        if libtest[key] != nextest[key]:\n",
     "        if False:  # MUTANT L3\n",
     NEXTEST_SUITE, "LedgerTests",
     "test_an_ignored_flag_flip_is_named", "flag flips reported"),
    ("L4", NEXTEST_SCRIPT,
     '        if "artifact_contracts" in binary_id:\n',
     "        if False:  # MUTANT L4\n",
     NEXTEST_SUITE, "LedgerTests",
     "test_the_sharded_target_is_refused", "sharded target reported"),
    ("L5", NEXTEST_SCRIPT,
     "        problems.append(\n"
     '            f"binary lost every test: {binary_id} "\n'
     '            f"({libtest_bins[binary_id]} libtest rows, none in the archive)")\n',
     "        pass  # MUTANT L5\n",
     NEXTEST_SUITE, "LedgerTests",
     "test_a_binary_losing_every_test_is_named", "binary loss reported"),
    ("L6", NEXTEST_SCRIPT,
     "        problems.append(\n"
     '            f"binary outside the rest selection: {binary_id} "\n'
     '            f"({nextest_bins[binary_id]} archive rows, none from libtest)")\n',
     "        pass  # MUTANT L6\n",
     NEXTEST_SUITE, "LedgerTests",
     "test_a_binary_outside_the_selection_is_named", "outside binary reported"),
    ("L7", NEXTEST_SCRIPT,
     "                if binary_id in libtest_bins or binary_id in nextest_bins:\n",
     "                if False:  # MUTANT L7\n",
     NEXTEST_SUITE, "LedgerTests",
     "test_the_empty_bin_allowlist_excuses_and_goes_stale",
     "stale allowlist reported"),
    ("L8", NEXTEST_SCRIPT,
     "            if binary_id not in libtest_bins:\n",
     "            if False:  # MUTANT L8\n",
     NEXTEST_SUITE, "LedgerTests",
     "test_an_indexed_binary_missing_from_both_is_named",
     "indexed binary listed via libtest"),
    ("L9", NEXTEST_SCRIPT,
     "            if binary_id not in nextest_bins:\n",
     "            if False:  # MUTANT L9\n",
     NEXTEST_SUITE, "LedgerTests",
     "test_an_indexed_binary_missing_from_both_is_named",
     "indexed binary held in archive"),
    ("R1", NEXTEST_SCRIPT,
     '    problems = [f"events file: {problem}" for problem in event_problems]\n',
     "    problems = []  # MUTANT R1\n",
     NEXTEST_SUITE, "RunEventTests",
     "test_event_problems_fail_the_run", "event problems carried over"),
    ("R2", NEXTEST_SCRIPT,
     "    if suite_failed:\n",
     "    if False:  # MUTANT R2\n",
     NEXTEST_SUITE, "RunEventTests",
     "test_a_failed_suite_is_named", "suite failure reported"),
    ("R3", NEXTEST_SCRIPT,
     "            problems.append(f\"event name does not qualify its binary: "
     '{raw[:100]}")\n',
     "            pass  # MUTANT R3\n",
     NEXTEST_SUITE, "RunEventTests",
     "test_an_event_name_without_binary_is_named", "unqualified name reported"),
    ("R4", NEXTEST_SCRIPT,
     "            problems.append(f\"event for a test outside the rest selection: "
     '{raw[:100]}")\n',
     "            pass  # MUTANT R4\n",
     NEXTEST_SUITE, "RunEventTests",
     "test_an_unknown_binary_is_named", "outside event reported"),
    ("R5", NEXTEST_SCRIPT,
     "            if len(owners) != 1:\n",
     "            if False:  # MUTANT R5\n",
     NEXTEST_SUITE, "RunEventTests",
     "test_ambiguous_attribution_is_named", "ambiguity reported"),
    ("R6", NEXTEST_SCRIPT,
     "            problems.append(f\"executed but never listed: {binary_id} {path}\")\n",
     "            pass  # MUTANT R6\n",
     NEXTEST_SUITE, "RunEventTests",
     "test_an_unlisted_execution_is_named", "unlisted execution reported"),
    ("R7", NEXTEST_SCRIPT,
     "            if all(state == \"ignored\" for state in states):\n"
     "                continue\n"
     '            problems.append(f"executed but never listed: {binary_id} {path}")\n',
     "            if False:  # MUTANT R7\n"
     "                continue\n"
     '            problems.append(f"executed but never listed: {binary_id} {path}")\n',
     NEXTEST_SUITE, "RunEventTests",
     "test_an_unlisted_ignored_event_passes", "ignored passthrough kept"),
    ("R8", NEXTEST_SCRIPT,
     "        if (binary_id, path) in seen:\n",
     "        if False:  # MUTANT R8\n",
     NEXTEST_SUITE, "RunEventTests",
     "test_aliased_execution_is_named_twice", "double attribution reported"),
    ("R9", NEXTEST_SCRIPT,
     "        if not partition_rows[key]:\n",
     "        if False:  # MUTANT R9\n",
     NEXTEST_SUITE, "RunEventTests",
     "test_a_missing_execution_is_named", "missing execution reported"),
    ("R10", NEXTEST_SCRIPT,
     "        if any(not ignored for ignored in by_binary[binary_id].values()):\n",
     "        if False:  # MUTANT R10\n",
     NEXTEST_SUITE, "RunEventTests",
     "test_a_binary_losing_every_event_is_named", "eventless binary reported"),
    ("R11", NEXTEST_SCRIPT,
     '            if any(state != "ignored" for state in states):\n',
     "            if False:  # MUTANT R11\n",
     NEXTEST_SUITE, "RunEventTests",
     "test_an_ignored_row_with_execution_is_named", "executed ignored reported"),
    ("R12", NEXTEST_SCRIPT,
     '        elif states != ["ok"]:\n',
     "        elif False:  # MUTANT R12\n",
     NEXTEST_SUITE, "RunEventTests",
     "test_a_failed_outcome_is_named", "non-ok terminal reported"),
    ("R13", NEXTEST_SCRIPT,
     "            if len(owners) != 1:\n"
     '                if all(state == "ignored" for state in states):\n'
     "                    continue\n",
     "            if len(owners) != 1:\n",
     NEXTEST_SUITE, "RunEventTests",
     "test_unattributable_ignored_events_pass",
     "unattributable ignored skipped"),
]


def build_tree():
    """A temp tree with the verifier scripts plus their suites.

    The partition suite inserts ``scripts/lib`` on ``sys.path`` and
    imports ``splitsources`` from it, so that module must be copied
    too; without it the baseline dies at import before any mutant
    runs and the sweep proves nothing.
    """
    tree = Path(tempfile.mkdtemp(prefix="ci-mutation-sweep-"))
    for rel in (PARTITION_SCRIPT, NEXTEST_SCRIPT, PARTITION_SUITE,
                NEXTEST_SUITE, "scripts/lib/splitsources.py"):
        target = tree / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, target)
    return tree


def run_class(tree, suite, classname):
    """(returncode, output) running one suite class in the tree."""
    completed = subprocess.run(
        [sys.executable, "-I", str(tree / suite), classname],
        cwd=tree, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace",
    )
    return completed.returncode, completed.stdout


def main():
    tree = build_tree()
    try:
        return sweep(tree)
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def sweep(tree):
    baseline = [
        (PARTITION_SUITE, "VerifySummaryOracleTests"),
        (NEXTEST_SUITE, "LedgerTests"),
        (NEXTEST_SUITE, "RunEventTests"),
    ]
    for suite, classname in baseline:
        status, output = run_class(tree, suite, classname)
        if status != 0:
            # A red baseline is a hard error, never a silent stop: no
            # mutant result from this run may be read as evidence.
            print(f"BASELINE RED {classname} is red on unmutated code; "
                  f"aborting before any mutant runs:\n{output}",
                  flush=True, file=sys.stderr)
            return 2
        print(f"baseline {classname}: green", flush=True)
    killed = 0
    for site, script, anchor, replacement, suite, classname, killer, guard in MUTANTS:
        path = tree / script
        text = path.read_text(encoding="utf-8")
        if text.count(anchor) != 1:
            print(f"{site} {script}: anchor not unique "
                  f"({text.count(anchor)} hits) for {guard}: ERROR", flush=True)
            return 1
        path.write_text(text.replace(anchor, replacement, 1), encoding="utf-8")
        try:
            ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError as error:
            print(f"{site} {script}: mutant breaks syntax ({error}): ERROR",
                  flush=True)
            return 1
        status, output = run_class(tree, suite, classname)
        fired = f"{killer} (" in output or f": {killer}\n" in output
        if status != 0 and fired:
            print(f"{site} {guard}: killed by {killer} ok", flush=True)
            killed += 1
        elif status != 0:
            print(f"{site} {guard}: red but {killer} did not fire: SURVIVED",
                  flush=True)
        else:
            print(f"{site} {guard}: suite green: SURVIVED", flush=True)
        shutil.copyfile(ROOT / script, path)
    print(f"killed {killed}/{len(MUTANTS)}", flush=True)
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
