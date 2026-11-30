#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Guard-deletion sweep for the mt-system barrier clause table.

Lane-evidence tool: for every clause row, copy the tree, delete that
row's guard in the copy, run the row's listed killer test(s) there,
and require the tabled outcome. The tree is never written
(byte-identical before/after is asserted).

NOT registered in scripts/run-python-suites.py and never run in CI:
run manually with a private TMPDIR and record the printed table in
the lane report as evidence. The registered suite keeps the direct
killing tests only; this script replays their mutants on demand.

Known limitations (kept, not fixed: this runner is evidence
tooling, not a CI gate): a timed-out nested row reaps only the
nested runner's group, so a control harness started before the
timeout can leak; rerun-room only, and the recorded run had no
timeouts. Row outcomes parse `unittest -v` text: loader failures
refuse via the id check, but suite-level errors outside the named
ids are not reconciled against the process exit status.
"""

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "python"))
import test_mt_system_barrier as suite


class RowFailure(AssertionError):
    """A sweep row (or runner self-check) missed its tabled outcome."""


def fail(message):
    raise RowFailure(message)


def check(cond, message):
    if not cond:
        fail(message)


def reap(proc):
    # Best-effort group reap: never raises, never masks the
    # in-flight failure.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        pass


def parse_unittest_verbose(text):
    """Typed verdicts from `unittest -v` output: (ran_count_or_None, {test_id: word}).

    Test ids are Class.test; words are ok/FAIL/ERROR, kept verbatim
    so skips and loader failures stay visible (loader failures
    render under unittest.loader._FailedTest, never under the
    named id)."""
    ran = None
    verdicts = {}
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("Ran ") and " test" in stripped:
            try:
                ran = int(stripped.split()[1])
            except (IndexError, ValueError):
                pass
        elif " ... " in line:
            head, _, tail = line.partition(" ... ")
            test, _, cls = head.partition(" (")
            word = tail.split()[0] if tail.split() else ""
            test, cls = test.strip(), cls.strip().rstrip(")")
            if test.startswith("test_") and cls and word:
                # Nested runs render module-qualified ids
                # (__main__.Cls.test); reduce to the selector form.
                if cls.startswith("__main__."):
                    cls = cls[len("__main__."):]
                if cls.endswith("." + test):
                    cls = cls[:-(len(test) + 1)]
                verdicts["%s.%s" % (cls, test)] = word
    return ran, verdicts


def run_row(work, rid, rel, edits, suite_name, selectors, expect, timeout):
    # Execute one guard-deletion row in a hermetic copy: the tree
    # is never written (the sweep asserts byte-identity after all
    # rows). The nested run gets its own process group and
    # scratch dir; a completed run must select exactly the named
    # tests with matching typed verdicts (never exit codes
    # alone), and leave zero live group members behind.
    # Returns the observed outcome ("pass"/"fail"); raises
    # RowFailure on any mismatch.
    check(selectors, "a sweep row must name tests (no bare reruns)")
    root = work / ("tree-" + rid)
    if root.exists():
        shutil.rmtree(root)
    shutil.copytree(ROOT / "scripts", root / "scripts", symlinks=True)
    (root / "tests" / "python").mkdir(parents=True)
    for name in ("tests/python/test_mt_system_barrier.py",
                 "tests/python/test_public_cli_oracle.py"):
        shutil.copy2(ROOT / name, root / name)
    (root / "crates" / "discover" / "tests").mkdir(parents=True)
    shutil.copytree(ROOT / "crates/discover/tests/fixture",
                    root / "crates/discover/tests/fixture")
    (root / "tests" / "fixtures").mkdir(parents=True)
    shutil.copytree(ROOT / "tests/fixtures/public-cli",
                    root / "tests/fixtures/public-cli")
    if rel is not None:
        target = root / rel
        text = target.read_text()
        for piece, sub in edits:
            hits = text.count(piece)
            check(hits == 1, "mutant anchor drifted for %s" % rid)
            text = text.replace(piece, sub, 1)
        target.write_text(text)
    row_tmp = work / ("tmp-" + rid)
    row_tmp.mkdir(exist_ok=True)
    row_env = dict(os.environ, TMPDIR=str(row_tmp))
    started = time.time()
    nested_out = row_tmp / "nested-stdout.log"
    nested_err = row_tmp / "nested-stderr.log"
    # Files, not pipes: a leaked grandchild holding a pipe open
    # would stall the wait and mask the leak as a hang. -u keeps
    # the nested forensics tail complete.
    with open(nested_out, "w") as so, open(nested_err, "w") as se:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-u", suite_name, "-v"] + selectors,
            cwd=root / "tests" / "python", text=True,
            stdout=so, stderr=se,
            start_new_session=True, env=row_env)
        try:
            proc.wait(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
    out = nested_out.read_text(errors="replace")
    err = nested_err.read_text(errors="replace")
    try:
        tail = "\n".join((out + "\n" + err).splitlines()[-30:])
        if timed_out:
            # A hang is never a kill: reap the group so it
            # cannot leak, then fail the row loudly.
            reap(proc)
            leftovers = suite.poll_group_empty(proc)
            check(leftovers == [],
                  "row %s: unkillable nested processes: %r" % (rid, leftovers))
            fail("row %s: nested run hung past %ds (hangs never count)\n%s"
                 % (rid, timeout, tail))
        ran, verdicts = parse_unittest_verbose(err)
        check(ran == len(selectors),
              "row %s: runner selected %r, wanted %d\n%s"
              % (rid, ran, len(selectors), tail))
        for selector in selectors:
            check(selector in verdicts,
                  "row %s: %s selected but not observed (saw %r)\n%s"
                  % (rid, selector, sorted(verdicts), tail))
        if expect == "pass":
            bad = {key: val for key, val in verdicts.items()
                   if val != "ok"}
            check(bad == {},
                  "row %s: expected all green, got %r\n%s" % (rid, verdicts, tail))
            outcome = "pass"
        elif expect == "fail":
            bad = [sel for sel in selectors
                   if verdicts.get(sel) not in ("FAIL", "ERROR")]
            check(bad == [],
                  "row %s: expected failures, got %r\n%s" % (rid, verdicts, tail))
            outcome = "fail"
        else:
            fail("row %s: bad expect %r" % (rid, expect))
        leftovers = suite.poll_group_empty(proc)
        check(leftovers == [],
              "row %s: leaked nested processes: %r" % (rid, leftovers))
    finally:
        reap(proc)
    print("sweep %s: got %s want %s (%.1fs)"
          % (rid, outcome, expect, time.time() - started), flush=True)
    return outcome


# (row, target, find, replacement, suite, selectors, expect, timeout, extra edit).
# Row BASE guards the vehicle itself: the pristine copy must run the
# positive green, so broken copies cannot fake reds. Survivors assert
# their disposition (green), so drift in either direction reds.
ROWS = [
    ("BASE", None, None, None,
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_barrier_end_to_end_exact"], "pass", 90, None),
    ("L1", "scripts/qualify-public-cli.sh",
     "[[ $_cline =~ ^CHILD\\ pid=([0-9]+)$ ]]",
     "[[ $_cline =~ ^child\\ pid=([0-9]+)$ ]]",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_barrier_end_to_end_exact"], "fail", 60, None),
    ("L2", "scripts/qualify-public-cli.sh",
     '[ "${_cf[0]:-Z}" != Z ] && [ "${_cf[0]:-Z}" != X ] && ',
     "",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_zombie_child_is_typed_refusal"], "fail", 90, None),
    ("L3", "scripts/qualify-public-cli.sh",
     ' && [ "${_cf[1]:-}" = "$wl" ]',
     "",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_foreign_child_record_is_typed_refusal"], "fail", 90, None),
    ("L4", "scripts/qualify-public-cli.sh",
     '[ "${#barrier_kids[@]}" = 4 ] || barrier_ok=0\n',
     "",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_stray_child_is_typed_refusal"], "fail", 90, None),
    ("L5", "scripts/qualify-public-cli.sh",
     'if ! alive "$holder"; then',
     "if false; then  # MUTANT",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_holder_death_is_typed_refusal"], "fail", 90, None),
    ("L6", "scripts/qualify-public-cli.sh",
     'if ! alive "$wl"; then',
     "if false; then  # MUTANT",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_workload_root_death_is_typed_refusal"], "fail", 90, None),
    ("L7", "scripts/qualify-public-cli.sh",
     '[ "${fields[0]:-Z}" != Z ] && [ "${fields[0]:-Z}" != X ] && ',
     "",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_holder_death_is_typed_refusal"], "pass", 90, None),
    ("L8", "scripts/qualify-public-cli.sh",
     ' && [ "${fields[19]:-}" = "${CHILDREN[$1]:-unknown}" ]',
     "",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_barrier_end_to_end_exact"], "pass", 90, None),
    ("L9", "scripts/qualify-public-cli.sh",
     "generation() {",
     "generation() {\n  return 1  # MUTANT",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_barrier_end_to_end_exact"], "fail", 90, None),
    ("L10", "scripts/qualify-public-cli.sh",
     "terminate() {",
     "terminate() {\n  LAST_EXIT=0\n  return 0  # MUTANT",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_barrier_end_to_end_exact"], "fail", 25, None),
    ("L11", "scripts/qualify-public-cli.sh",
     '    if [ -n "${CHILDREN[$wl]:-}" ]; then\n'
     "      sleep 0.01\n"
     '      (exec sleep 86400 9<>"$barrier") & holder=$!\n'
     '      if ! register "$holder"; then\n'
     '        wait "$holder" 2>/dev/null || true\n'
     '        terminate "$wl" || true\n'
     "        result \"$cell\" 0 'barrier holder failed' failed; return 1\n"
     "      fi\n"
     "    fi ;;",
     "    : ;; # MUTANT S4a: holder spawn moved pre-launch",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_barrier_end_to_end_exact"], "fail", 90,
     ('      MT_FORK_BARRIER=$barrier asuser "$fixture" "$MODULE" 4 8 250 "$gate" 0',
      "      sleep 0.01\n"
      '      (exec sleep 86400 9<>"$barrier") & holder=$!\n'
      '      register "$holder" || { result "$cell" 0 \'barrier holder failed\' failed; return 1; }\n'
      '      MT_FORK_BARRIER=$barrier asuser "$fixture" "$MODULE" 4 8 250 "$gate" 0')),
    ("L12", "scripts/system-cell-census.py",
     "        for pid in sorted(set(known) - live):",
     "        for pid in []:  # MUTANT",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_holder_death_is_typed_refusal"], "fail", 90, None),
    ("L13", "scripts/public-cli-oracle.py",
     '        burst_note = ("census: pid_descendant_gaps=%s ambient_proven=%d "',
     '        burst_note = ("MUTANT-B1 "',
     "test_public_cli_oracle.py",
     ["BurstClassificationTests.test_burst_fully_joined_stays_a_failure_with_census_evidence",
      "BurstClassificationTests.test_burst_with_one_unproven_gap_stays_a_failure_with_census_evidence",
      "BurstClassificationTests.test_burst_with_two_unproven_gaps_fails_in_strict_mode",
      "BurstClassificationTests.test_burst_over_join_is_noted_never_raised",
      "BurstClassificationTests.test_over_join_with_lone_gap_reports_the_gap"],
     "fail", 90, None),
    ("L14", "tests/python/test_mt_system_barrier.py",
     'if cmd[:2] == [b"sleep", b"86400"]:',
     'if cmd[:2] == [b"sleep", b"1"]:  # MUTANT',
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_holder_death_is_typed_refusal"], "fail", 90, None),
    ("L15", "scripts/qualify-public-cli.sh",
     '  if [ -n "$census_pid" ] && [ "$census_pid" != pending ]; then\n    : >> "$cell.census.stop"',
     '  if [ -n "$holder" ]; then terminate "$holder" || true; fi  # MUTANT\n'
     '  if [ -n "$census_pid" ] && [ "$census_pid" != pending ]; then\n    : >> "$cell.census.stop"',
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_barrier_end_to_end_exact"], "fail", 90, None),
    ("L16", "tests/python/test_mt_system_barrier.py",
     "                    if pid in exclude:\n                        continue\n",
     "",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_cleanup_exclude_spares_live_pid"], "fail", 90, None),
    ("L17", "tests/python/test_mt_system_barrier.py",
     "                except ValueError:\n"
     "                    continue\n"
     "                if pid in exclude:\n"
     "                    continue\n",
     "                except ValueError:\n"
     "                    continue\n",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_cleanup_exclude_spares_live_kids_pid"],
     "fail", 90, None),
    ("L18", "scripts/qualify-public-cli.sh",
     '        [ "${#barrier_want[@]}" = 4 ] || barrier_ok=0\n',
     "",
     "test_mt_system_barrier.py",
     ["BarrierControlTests.test_suppressed_child_record_is_typed_refusal"],
     "fail", 90, None),
]

TREE_FILES = ["scripts/qualify-public-cli.sh", "scripts/system-cell-census.py",
              "scripts/public-cli-oracle.py", "tests/python/test_mt_system_barrier.py",
              "tests/python/test_public_cli_oracle.py"]

MAIN_GUARD = 'if __name__ == "__main__":'


def expect_refusal(work, rid, rel, edits, suite_name, selectors, expect, timeout, needle):
    try:
        run_row(work, rid, rel, edits, suite_name, selectors, expect, timeout)
    except RowFailure as refused:
        check(needle in str(refused),
              "self-check %s refused for the wrong reason: %s" % (rid, refused))
        print("self-check %s: refused as required (%s)" % (rid, needle), flush=True)
        return
    fail("self-check %s: runner accepted what it must refuse" % rid)


def meta_bogus_selector(work):
    # The selection proof is load-bearing: a row naming a test
    # that does not exist must refuse (Ran matches but the id is
    # never observed), never count a loader error as a kill.
    expect_refusal(work, "BOGUS", None, [],
                   "test_mt_system_barrier.py",
                   ["BarrierControlTests.test_bogus"], "fail", 60,
                   "not observed")


def meta_leak(work):
    # A nested run that goes green but leaves a live group member
    # behind must fail the row: leaks never ride on a green
    # verdict.
    expect_refusal(work, "LEAK", "tests/python/test_mt_system_barrier.py",
                   [(MAIN_GUARD,
                     'os.spawnl(os.P_NOWAIT, "/bin/sleep", "sleep", "30")  # MUTANT-LEAK\n'
                     + MAIN_GUARD)],
                   "test_mt_system_barrier.py",
                   ["BarrierControlTests.test_cleanup_exclude_spares_live_pid"],
                   "pass", 60, "leaked nested")


def meta_hang(work):
    # A nested run that never exits must fail the row loudly
    # (hangs never count as kills), and the group must be reaped
    # so the hang cannot leak.
    expect_refusal(work, "HANG", "tests/python/test_mt_system_barrier.py",
                   [(MAIN_GUARD,
                     "time.sleep(300)  # MUTANT-HANG\n" + MAIN_GUARD)],
                   "test_mt_system_barrier.py",
                   ["BarrierControlTests.test_cleanup_exclude_spares_live_pid"],
                   "fail", 5, "hung past")


def main():
    pristine = {name: (ROOT / name).read_bytes() for name in TREE_FILES}
    failures = []
    with tempfile.TemporaryDirectory() as raw:
        work = Path(raw)
        for row in ROWS:
            rid, rel, find, repl, suite_name, selectors, expect, timeout, extra = row
            try:
                run_row(work, rid, rel, [(find, repl)] + ([extra] if extra else []),
                        suite_name, selectors, expect, timeout)
            except RowFailure as failed:
                print("sweep %s: ROW FAILURE\n%s" % (rid, failed), flush=True)
                failures.append(rid)
        for name, meta in (("BOGUS", meta_bogus_selector),
                           ("LEAK", meta_leak),
                           ("HANG", meta_hang)):
            try:
                meta(work)
            except RowFailure as failed:
                print("self-check %s: FAILURE\n%s" % (name, failed), flush=True)
                failures.append(name)
    for name, data in pristine.items():
        if (ROOT / name).read_bytes() != data:
            failures.append("TREE-DIRTY:" + name)
    if failures:
        print("SWEEP RED: %r" % (failures,), flush=True)
        return 1
    print("SWEEP GREEN: %d rows + 3 self-checks, tree byte-identical" % len(ROWS),
          flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
