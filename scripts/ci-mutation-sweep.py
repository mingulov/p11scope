#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mutation sweep over the shard count model and the nextest ledger.

Each row of the class table below is one fault the verifiers must
catch (MUST-KILL) or accept (MUST-PASS). The sweep applies every
mutant to a known-good base, runs the real verifier
(`verify_summary`, `compare_ledger`, `verify_run`), and reports the
verbatim `killed N/M` line. Exit 0 only when every MUST-KILL is
killed and every MUST-PASS passes, so hosted CI can run this file
directly.

Class table (C = count model, L = ledger, R = run verifier):

| class | fault | killer | verdict |
| C1 | a selected test never runs (running < assigned) | running check | MUST-KILL |
| C2 | filtered undercounted (unselected ignoreds dropped) | filtered check | MUST-KILL |
| C4 | an extra test runs (running > assigned) | running check | MUST-KILL |
| L1 | one archive row dropped | libtest-only row | MUST-KILL |
| L2 | one archive row added | nextest-only row | MUST-KILL |
| L3 | an ignored flag flips | flag diff | MUST-KILL |
| L4 | a binary loses every archive row | binary cut (+ rows) | MUST-KILL |
| L5 | an indexed binary drops from both listings | index check | MUST-KILL |
| L6 | the sharded target enters the archive | sharded-target check | MUST-KILL |
| R1 | one runnable event vanishes | never-executed row | MUST-KILL |
| R2 | a binary's every event vanishes | binary cut (+ rows) | MUST-KILL |
| R3 | an unlisted test executes | never-listed row | MUST-KILL |
| R4 | an ok flips to failed | terminal outcomes | MUST-KILL |
| R7 | one test reports twice (double terminal) | terminal outcomes | MUST-KILL |
| R8 | two raw names attribute to one row | executed-twice | MUST-KILL |
| P1 | oracle: selected ignored reports ignored | (accept) | MUST-PASS |
| P2 | oracle: unselected ignoreds stay filtered | (accept) | MUST-PASS |
| P3 | an ignored event is absent | (accept) | MUST-PASS |
| P4 | an all-ignored binary owns no events | (accept) | MUST-PASS |
| P5 | an exact run verifies | (accept) | MUST-PASS |

Not swept, by design (model boundaries, each pinned elsewhere):

| class | fault | why not swept |
| C3 | a matched ignored misreports as passed | counts-only model: totals agree, identities are libtest's own --exact match (spec boundary) |
| C5 | an ignored name dropped from the pool | spec-level pool membership: F1's ride-the-pool rule, pinned by test_pool_chunks_carry_ignored_names |
| L7 | an unindexed binary in both listings | unreachable: parse_libtest_lists refuses unknown sections before the ledger runs |

Run: python3 -I scripts/ci-mutation-sweep.py
"""

import runpy
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
PART = runpy.run_path(str(ROOT / "scripts/ci-test-partition.py"))
NEXT = runpy.run_path(str(ROOT / "scripts/ci-nextest-partition.py"))

# Verbatim `rustc --test` outputs (runnable a1/a2, ignored b1/b2):
# `--exact a1 a2 b1` and `--exact a1`. Pinned independently here so
# the sweep does not share fixtures with the suites it double-checks.
ORACLE_SELECTED_IGNORED = (
    "     Running unittests src/lib.rs (target/debug/deps/oracle-1a2b3c4d5e6f7890)\n"
    "\n"
    "running 3 tests\n"
    "test b1 ... ignored\n"
    "test a1 ... ok\n"
    "test a2 ... ok\n"
    "\n"
    "test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; "
    "1 filtered out; finished in 0.00s\n"
    "\n"
)
ORACLE_UNSELECTED_IGNORED = (
    "\n"
    "running 1 test\n"
    "test a1 ... ok\n"
    "\n"
    "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
    "3 filtered out; finished in 0.00s\n"
    "\n"
)
ORACLE_MISSING = (
    "\n"
    "running 1 test\n"
    "test a1 ... ok\n"
    "\n"
    "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
    "3 filtered out; finished in 0.00s\n"
    "\n"
)

BASE_ROWS = {("p11scope", "a::one"): False,
             ("p11scope::alpha", "b::one"): False,
             ("p11scope::alpha", "b::two"): True}
BASE_INDEX = {("p11scope", "src/lib.rs"): ("p11scope", "lib", "p11scope"),
              ("alpha", "tests/alpha.rs"): ("p11scope", "test", "alpha")}
BASE_BINARIES = {("p11scope", "p11scope"): [("p11scope", "lib")],
                 ("p11scope", "alpha"): [("p11scope::alpha", "test")]}
BASE_OUTCOMES = {"p11scope::p11scope$a::one": ["ok"],
                 "p11scope::alpha$b::one": ["ok"]}


def raises(probe):
    try:
        probe()
    except PART["PartitionError"]:
        return True
    return False


def count_cases():
    verify = PART["verify_summary"]
    cases = []
    cases.append(("C1", True, lambda: raises(
        lambda: verify(ORACLE_MISSING, 2, 4))))
    short = ORACLE_UNSELECTED_IGNORED.replace("3 filtered out", "1 filtered out")
    cases.append(("C2", True, lambda: raises(
        lambda: verify(short, 1, 4))))
    extra = ORACLE_UNSELECTED_IGNORED.replace(
        "running 1 test", "running 2 tests").replace(
        "1 passed", "2 passed").replace("3 filtered out", "2 filtered out")
    cases.append(("C4", True, lambda: raises(
        lambda: verify(extra, 1, 4))))
    cases.append(("P1", False, lambda: raises(
        lambda: verify(ORACLE_SELECTED_IGNORED, 3, 4))))
    cases.append(("P2", False, lambda: raises(
        lambda: verify(ORACLE_UNSELECTED_IGNORED, 1, 4))))
    return cases


def ledger_cases():
    compare = NEXT["compare_ledger"]
    cases = []
    dropped = dict(BASE_ROWS)
    del dropped[("p11scope::alpha", "b::one")]
    cases.append(("L1", True, lambda: bool(
        compare(dict(BASE_ROWS), dropped))))
    added = dict(BASE_ROWS)
    added[("p11scope::alpha", "b::nine")] = False
    cases.append(("L2", True, lambda: bool(
        compare(dict(BASE_ROWS), added))))
    flipped = dict(BASE_ROWS)
    flipped[("p11scope::alpha", "b::two")] = False
    cases.append(("L3", True, lambda: bool(
        compare(dict(BASE_ROWS), flipped))))
    binary_gone = {key: value for key, value in BASE_ROWS.items()
                   if key[0] != "p11scope::alpha"}
    cases.append(("L4", True, lambda: any(
        "binary lost every test" in problem for problem in
        compare(dict(BASE_ROWS), binary_gone))))
    cases.append(("L5", True, lambda: any(
        "in the archive" in problem for problem in
        compare(dict(binary_gone), dict(binary_gone), dict(BASE_INDEX)))))
    sharded = dict(BASE_ROWS)
    sharded[("p11scope::artifact_contracts", "x")] = False
    cases.append(("L6", True, lambda: any(
        "sharded target" in problem for problem in
        compare(dict(BASE_ROWS), sharded))))
    return cases


def run_cases():
    verify = NEXT["verify_run"]
    binaries = {key: list(value) for key, value in BASE_BINARIES.items()}
    cases = []
    one_gone = dict(BASE_OUTCOMES)
    del one_gone["p11scope::alpha$b::one"]
    cases.append(("R1", True, lambda: bool(
        verify(dict(BASE_ROWS), one_gone, False, [], binaries))))
    lib_gone = {"p11scope::alpha$b::one": ["ok"]}
    cases.append(("R2", True, lambda: any(
        "executed none" in problem for problem in
        verify(dict(BASE_ROWS), lib_gone, False, [], binaries))))
    unlisted = dict(BASE_OUTCOMES)
    unlisted["p11scope::alpha$zzz"] = ["ok"]
    cases.append(("R3", True, lambda: bool(
        verify(dict(BASE_ROWS), unlisted, False, [], binaries))))
    failed = dict(BASE_OUTCOMES)
    failed["p11scope::alpha$b::one"] = ["failed"]
    cases.append(("R4", True, lambda: bool(
        verify(dict(BASE_ROWS), failed, False, [], binaries))))
    double = dict(BASE_OUTCOMES)
    double["p11scope::alpha$b::one"] = ["ok", "ok"]
    cases.append(("R7", True, lambda: bool(
        verify(dict(BASE_ROWS), double, False, [], binaries))))
    aliased = {("p11scope", "dupe"): [("p11scope", "lib")],
               ("p11scope", "other"): [("p11scope", "lib")]}
    rows = {("p11scope", "a::one"): False}
    events = {"p11scope::dupe$a::one": ["ok"], "p11scope::other$a::one": ["ok"]}
    cases.append(("R8", True, lambda: any(
        "executed twice" in problem for problem in
        verify(rows, events, False, [], aliased))))
    cases.append(("P3", False, lambda: bool(
        verify(dict(BASE_ROWS), dict(BASE_OUTCOMES), False, [], binaries))))
    ignored_only = {("p11scope", "a::one"): False,
                    ("p11scope::alpha", "b::one"): True,
                    ("p11scope::alpha", "b::two"): True}
    lib_only = {"p11scope::p11scope$a::one": ["ok"]}
    cases.append(("P4", False, lambda: bool(
        verify(ignored_only, lib_only, False, [], binaries))))
    exact = dict(BASE_OUTCOMES)
    exact["p11scope::alpha$b::two"] = ["ignored"]
    cases.append(("P5", False, lambda: bool(
        verify(dict(BASE_ROWS), exact, False, [], binaries))))
    return cases


def main():
    killable = []
    passable = []
    for case in count_cases() + ledger_cases() + run_cases():
        name, must_kill, probe = case
        try:
            refused = probe()
        except (PART["PartitionError"], NEXT["NextestPartitionError"]) as error:
            refused, detail = True, f" raised {error}"
        else:
            detail = ""
        ok = refused == must_kill
        want = "MUST-KILL" if must_kill else "MUST-PASS"
        got = "killed" if refused else "passed"
        print(f"{name} {want}: {got}{detail} {'ok' if ok else 'UNEXPECTED'}",
              flush=True)
        (killable if must_kill else passable).append(ok)
    killed = sum(1 for ok in killable if ok)
    print(f"killed {killed}/{len(killable)}", flush=True)
    return 0 if killed == len(killable) and all(passable) else 1


if __name__ == "__main__":
    sys.exit(main())
