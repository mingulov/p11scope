#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Guard-deletion sweep for the rocky F1 carve-out (closure rows K1-K20).

Lane-evidence tool: for every row, copy the tree, apply that row's
mutant in the copy, run the row's listed killer test(s) there, and
require the tabled outcome. The tree is never written
(byte-identical before/after is asserted).

The copy is the whole tree (minus .git, lane scratch, and bytecode),
because every suite reads beyond its own file and a curated list
reds rows on missing inputs instead of the mutant. Each suite has a
pristine control row (BASE/BASEJ/BASEW) that runs first, and no fail
row of a suite counts while its control is red in the same sweep.
A kill is a FAIL verdict; an ERROR verdict is a vehicle failure
unless the row names why its mutant must ERROR (see ERROR_REASONS).

NOT registered in scripts/run-python-suites.py and never run in CI:
run manually with a private TMPDIR and record the printed table in
the lane report as evidence. The registered suites keep the direct
killing tests only; this script replays their mutants on demand.

Known limitations (kept, not fixed: this runner is evidence
tooling, not a CI gate): nested runs are short oracle/judge
subprocess tests with no control harness, so there is no leak or
hang self-check, only the bogus-selector one; a timed-out nested
row is reaped by group kill. Row outcomes parse `unittest -v`
text (subtests render one line per case; every word is kept, so a
partially failing test never reads green): loader failures refuse
via the id check, but suite-level errors outside the named ids
are not reconciled against the process exit status.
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
    """Typed verdicts from `unittest -v` output: (ran_count_or_None, {test_id: [words]}).

    Test ids are Class.test; words are ok/FAIL/ERROR, kept verbatim
    so skips and loader failures stay visible (loader failures
    render under unittest.loader._FailedTest, never under the
    named id). Subtests render one line per case
    (`test (Cls) (params) ... WORD`); every word is kept, so a
    partially failing test never reads green.
    """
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
            test, _, rest = head.partition(" (")
            word = tail.split()[0] if tail.split() else ""
            cls = rest.split(")", 1)[0] if ")" in rest else rest
            test, cls = test.strip(), cls.strip()
            if test.startswith("test_") and cls and word:
                if cls.startswith("__main__."):
                    cls = cls[len("__main__."):]
                if cls.endswith("." + test):
                    cls = cls[:-(len(test) + 1)]
                verdicts.setdefault("%s.%s" % (cls, test), []).append(word)
    return ran, verdicts


def run_row(work, rid, rel, edits, suite_name, selectors, expect, timeout,
            error_reason=None):
    # Execute one guard-deletion row in a hermetic copy: the tree
    # is never written (the sweep asserts byte-identity after all
    # rows). A completed run must select exactly the named tests
    # with matching typed verdicts (never exit codes alone).
    # A kill is a FAIL verdict: an ERROR means the vehicle broke
    # (missing input, crashed harness), never that the mutant died,
    # unless the row names why its mutant must ERROR.
    # Returns the observed outcome ("pass"/"fail"); raises
    # RowFailure on any mismatch.
    check(selectors, "a sweep row must name tests (no bare reruns)")
    root = work / ("tree-" + rid)
    if root.exists():
        shutil.rmtree(root)
    # The whole tree, not a curated list: every suite reads beyond
    # its own file (the oracle suite pins producer sources; the
    # judge suite reads the workflow and the oracle; the workflow
    # suite reads every workflow plus ci.yml in setUp, the
    # campaign, the ledger, and the release registry), and a
    # curated copy reds rows on missing inputs instead of the
    # mutant. Only the version-control pointer, lane scratch, and
    # regenerable bytecode stay out; the nested run executes the
    # named suite file directly, so unselected files are inert
    # context, never coverage.
    shutil.copytree(ROOT, root, symlinks=True,
                    ignore=shutil.ignore_patterns(
                        ".git", "tmp", "__pycache__", "*.pyc"))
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
    # would stall the wait. -u keeps the nested forensics tail
    # complete.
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
                   if any(word != "ok" for word in val)}
            check(bad == {},
                  "row %s: expected all green, got %r\n%s" % (rid, verdicts, tail))
            outcome = "pass"
        elif expect == "fail":
            if error_reason is None:
                errored = [sel for sel in selectors
                           if "ERROR" in verdicts.get(sel, [])]
                check(errored == [],
                      "row %s: vehicle failure, not a kill "
                      "(ERROR verdicts: %r)\n%s" % (rid, errored, tail))
            bad = [sel for sel in selectors
                   if "FAIL" not in verdicts.get(sel, [])
                   and not (error_reason is not None
                            and "ERROR" in verdicts.get(sel, []))]
            check(bad == [],
                  "row %s: expected failures, got %r\n%s" % (rid, verdicts, tail))
            outcome = "fail"
        else:
            fail("row %s: bad expect %r" % (rid, expect))
    finally:
        reap(proc)
    print("sweep %s: got %s want %s (%.1fs)"
          % (rid, outcome, expect, time.time() - started), flush=True)
    return outcome


ORACLE = "scripts/public-cli-oracle.py"
HSHELL = "scripts/qualify-public-cli.sh"
VNGSH = "scripts/qualify-public-cli-vng.sh"
JUDGE = "scripts/ci/judge-rocky-public-cli.py"
WFPRIV = ".github/workflows/privileged-tests.yml"
OSUITE = "test_public_cli_oracle.py"
JSUITE = "test_judge_rocky_public_cli.py"
WSUITE = "test_privileged_tests_workflow.py"

# (row, target, find, replacement, suite, selectors, expect, timeout,
# extra edit). Rows BASE/BASEJ/BASEW guard the vehicle itself: the
# pristine copy must run one positive per suite green, and no fail
# row of a suite counts while its control is red, so broken copies
# cannot fake reds.
ROWS = [
    ("BASE", None, None, None,
     OSUITE,
     ["RockyF1Tests.test_exact_f1_shape_files_the_record"],
     "pass", 180, None),
    ("BASEJ", None, None, None,
     JSUITE,
     ["JudgeRockyPublicCliTests.test_accepts_the_exact_f1_leg"],
     "pass", 120, None),
    ("BASEW", None, None, None,
     WSUITE,
     ["PrivilegedTestsWorkflowTests.test_rocky_leg_is_fetched_and_carved_out"],
     "pass", 120, None),
    ("K1", ORACLE,
     '    parser.add_argument("--allow-rocky-f1-gap", action="store_true",\n'
     '                        help="rocky F1 carve-out: on the exact fanotify-unavailable shape "\n'
     '                             "(system scope, profile mode, the single learned-unavailable "\n'
     '                             "skip, lossy/skipped observation, no skipped modules, zero "\n'
     '                             "descendant gaps, zeroed loss counters), open the gap gate, "\n'
     '                             "run every later check, and file the typed rocky-f1 record "\n'
     '                             "instead of passing; the rocky leg alone passes this flag, "\n'
     '                             "and any other shape still fails")\n',
     "",
     OSUITE,
     ["RockyF1Tests.test_exact_f1_shape_files_the_record"],
     "fail", 120, None),
    ("K2", ORACLE,
     "                                      allow_rocky_f1_gap=args.allow_rocky_f1_gap,\n",
     "",
     OSUITE,
     ["RockyF1Tests.test_exact_f1_shape_files_the_record"],
     "fail", 120, None),
    ("K3a", ORACLE,
     '    if CELL_SCOPES.get(cell) != "system":',
     "    if False:  # MUTANT",
     OSUITE,
     ["RockyF1Tests.test_shape_is_profile_system_cells_only"],
     "fail", 120, None),
    ("K3b", ORACLE,
     '    if mode != "profile" or cell in SMOKE_CELLS:',
     "    if False:  # MUTANT",
     OSUITE,
     ["RockyF1Tests.test_shape_is_profile_system_cells_only"],
     "fail", 120, None),
    ("K3c", ORACLE,
     '    if observation.get("status") != "lossy":\n'
     "        return None\n"
     '    if observation.get("causes") != ["skipped"]:',
     "    if False:  # MUTANT\n"
     "        return None\n"
     '    if observation.get("causes") != ["skipped"]:',
     OSUITE,
     ["RockyF1Tests.test_inexact_gap_shape_files_no_record"],
     "fail", 180, None),
    ("K3d", ORACLE,
     '    if observation.get("causes") != ["skipped"]:',
     "    if False:  # MUTANT",
     OSUITE,
     ["RockyF1Tests.test_inexact_gap_shape_files_no_record"],
     "fail", 180, None),
    ("K3e", ORACLE,
     '    if evidence.get("skipped") != [LEARNED_UNAVAILABLE_SKIP]:',
     "    if False:  # MUTANT",
     OSUITE,
     ["RockyF1Tests.test_inexact_gap_shape_files_no_record"],
     "fail", 180, None),
    ("K3f", ORACLE,
     '    if evidence.get("modules_skipped") != []:\n'
     "        return None\n"
     '    gaps = evidence.get("pid_descendant_gaps")',
     "    if False:  # MUTANT\n"
     "        return None\n"
     '    gaps = evidence.get("pid_descendant_gaps")',
     OSUITE,
     ["RockyF1Tests.test_inexact_gap_shape_files_no_record"],
     "fail", 180, None),
    ("K3g", ORACLE,
     "    if type(gaps) is not int or gaps != 0:",
     "    if False:  # MUTANT",
     OSUITE,
     ["RockyF1Tests.test_inexact_gap_shape_files_no_record"],
     "fail", 180, None),
    ("K3h", ORACLE,
     "    for key in LOSS_COUNTERS:\n"
     "        value = evidence.get(key)\n"
     "        if type(value) is not int or value != 0:\n"
     "            return None\n"
     '    return {"cell": cell, "branch": ROCKY_F1_BRANCH',
     "    for key in ():  # MUTANT\n"
     "        value = evidence.get(key)\n"
     "        if type(value) is not int or value != 0:\n"
     "            return None\n"
     '    return {"cell": cell, "branch": ROCKY_F1_BRANCH',
     OSUITE,
     ["RockyF1Tests.test_shape_rejects_loss_and_untyped_evidence"],
     "fail", 120, None),
    ("K3i", ORACLE,
     '    if mode != "profile" or cell in SMOKE_CELLS:\n'
     "        return None\n"
     "    if not isinstance(evidence, dict):",
     '    if mode != "profile" or cell in SMOKE_CELLS:\n'
     "        return None\n"
     "    if False:  # MUTANT",
     OSUITE,
     ["RockyF1Tests.test_shape_rejects_loss_and_untyped_evidence"],
     "fail", 120, None),
    ("K4", ORACLE,
     "                if allow_rocky_f1_gap is True else None)",
     "                if allow_rocky_f1_gap else None)  # MUTANT",
     OSUITE,
     ["RockyF1Tests.test_flag_must_be_true_not_truthy"],
     "fail", 120, None),
    ("K5", ORACLE,
     "    if rocky_f1 is None:",
     "    if True:  # MUTANT",
     OSUITE,
     ["RockyF1Tests.test_exact_f1_shape_files_the_record"],
     "fail", 120, None),
    ("K6", ORACLE,
     "    if rocky_f1 is not None:",
     "    if False:  # MUTANT",
     OSUITE,
     ["RockyF1Tests.test_exact_f1_shape_files_the_record"],
     "fail", 120, None),
    ("K7", ORACLE,
     "file learning was unavailable; short-lived first ",
     "file learning was disabled by the operator; short-lived first ",
     OSUITE,
     ["RockyF1Tests.test_f1_skip_matches_the_producer"],
     "fail", 120, None),
    ("K8", HSHELL,
     '  if [[ "${4:-}" = system || "${4:-}" = mt-system ]] \\\n'
     '      && [ "${P11SCOPE_ALLOW_ROCKY_F1_GAP:-0}" = 1 ]; then\n'
     "    extra+=(--allow-rocky-f1-gap)\n"
     "  fi\n",
     "",
     JSUITE,
     ["RockyPlumbingTests.test_harness_maps_rocky_env_to_flag_on_carved_cells_only"],
     "fail", 60, None),
    ("K9", VNGSH,
     "P11SCOPE_ALLOW_ROCKY_F1_GAP=1 ${MODULE",
     "${MODULE",
     JSUITE,
     ["RockyPlumbingTests.test_vng_sets_rocky_env_on_rocky_leg_only"],
     "fail", 60,
     ("${MODULE:+MODULE=$MODULE }"
      "${P11SCOPE_STARTUP_BOUND_S:+P11SCOPE_STARTUP_BOUND_S=$P11SCOPE_STARTUP_BOUND_S }"
      "THREADS=4 $REPO/scripts/qualify-public-cli.sh $BIN /tmp/qual/cells > $OUT/qual.log 2>&1",
      "P11SCOPE_ALLOW_ROCKY_F1_GAP=1 ${MODULE:+MODULE=$MODULE }"
      "${P11SCOPE_STARTUP_BOUND_S:+P11SCOPE_STARTUP_BOUND_S=$P11SCOPE_STARTUP_BOUND_S }"
      "THREADS=4 $REPO/scripts/qualify-public-cli.sh $BIN /tmp/qual/cells > $OUT/qual.log 2>&1")),
    ("K10", JUDGE,
     "    if uniform.returncode != 0:",
     "    if False:  # MUTANT",
     JSUITE,
     ["JudgeRockyPublicCliTests.test_rejects_a_dropped_uniform_row"],
     "fail", 60, None),
    ("K11", JUDGE,
     "    for name in sorted(NEED - set(by_cell)):\n"
     '        problems.append("missing cell " + name)\n',
     "",
     JSUITE,
     ["JudgeRockyPublicCliTests.test_rejects_a_missing_cell"],
     "fail", 60, None),
    ("K12", JUDGE,
     "    for name in sorted(set(by_cell) - NEED):\n"
     '        problems.append("extra cell " + name)\n',
     "",
     JSUITE,
     ["JudgeRockyPublicCliTests.test_rejects_an_extra_cell"],
     "fail", 60, None),
    ("K13", JUDGE,
     "        if signature != f1_record(cell):\n"
     '            problems.append("wrong F1 record for %s" % cell)\n'
     '            print("FAIL %s %s" % (cell, detail))\n'
     "            continue\n",
     "",
     JSUITE,
     ["JudgeRockyPublicCliTests.test_rejects_a_wrong_record_field"],
     "fail", 60, None),
    ("K14", JUDGE,
     '        signature, error = checker.cell_sidecar_signature(cells, cell, row.get("run_id"))\n'
     "        if error is not None:\n"
     "            problems.append(error)\n"
     '            print("FAIL %s %s" % (cell, detail))\n'
     "            continue\n",
     '        signature = json.loads((cells / ("%s.typed-failure.json" % cell)).read_text())'
     '["signature"]\n',
     JSUITE,
     ["JudgeRockyPublicCliTests.test_rejects_a_stale_sidecar"],
     "fail", 60,
     ("import importlib.util",
      "import importlib.util\nimport json")),
    ("K15", JUDGE,
     '        if row.get("pass") is not False or row.get("qualification") != "expected-failure":\n'
     '            problems.append("carved cell %s is not a failed expected-failure row" % cell)\n'
     '            print("UNEXPECTED-PASS %s %s" % (cell, detail))\n'
     "            continue\n",
     "",
     JSUITE,
     ["JudgeRockyPublicCliTests.test_rejects_an_unexpected_f1_pass"],
     "fail", 60, None),
    ("K16", WFPRIV,
     '          if [ "${{ matrix.rocky }}" != true ]; then\n',
     "",
     WSUITE,
     ["PrivilegedTestsWorkflowTests.test_rocky_leg_is_fetched_and_carved_out"],
     "fail", 120, None),
    ("K17", WFPRIV,
     '              expected_cells = expected_cells | {"system", "mt-system"}\n',
     "",
     WSUITE,
     ["PrivilegedTestsWorkflowTests.test_rocky_leg_is_fetched_and_carved_out"],
     "fail", 120, None),
    ("K18", WFPRIV,
     '          if [ "${{ matrix.rocky }}" = true ]; then\n'
     '            python3 -I scripts/ci/judge-rocky-public-cli.py "$out/cells"\n'
     "          fi\n",
     "          if false; then\n"
     '            python3 -I scripts/ci/judge-rocky-public-cli.py "$out/cells"\n'
     "          fi\n",
     WSUITE,
     ["PrivilegedTestsWorkflowTests.test_rocky_judge_block_runs_the_judge_on_rocky_only"],
     "fail", 120, None),
    ("K19a", WFPRIV,
     "              0|1|2) ;;",
     "              0|2) ;;  # MUTANT",
     WSUITE,
     ["PrivilegedTestsWorkflowTests.test_rocky_rc_arm_admits_01_and_2_only"],
     "fail", 120, None),
    ("K19b", WFPRIV,
     "              0|1|2) ;;\n"
     "              *) exit 1 ;;",
     "              0|1|2) ;;\n"
     "              *) ;;  # MUTANT",
     WSUITE,
     ["PrivilegedTestsWorkflowTests.test_rocky_rc_arm_admits_01_and_2_only"],
     "fail", 120, None),
    ("K20", WFPRIV,
     "          # Carved cells need verified records (this gate never depends\n"
     "          # on the judge above having run).\n"
     '          if "${{ matrix.rocky }}" == "true":\n'
     "              spec = importlib.util.spec_from_file_location(\n"
     '                  "inline_uniform_checker", "scripts/ci/check-cell-results.py")\n'
     "              checker = importlib.util.module_from_spec(spec)\n"
     "              try:\n"
     "                  spec.loader.exec_module(checker)\n"
     "              except (OSError, ImportError) as exc:\n"
     '                  problems.append("cannot load the record checker: %s" % exc)\n'
     "                  checker = None\n"
     "              if checker is not None:\n"
     "                  cells_dir = Path(sys.argv[1]).parent\n"
     '                  for cell in ("system", "mt-system"):\n'
     "                      row = cells.get(cell)\n"
     "                      if row is None:\n"
     "                          continue\n"
     '                      if row.get("pass") is not False or row.get("qualification") != "expected-failure":\n'
     "                          continue\n"
     "                      signature, error = checker.cell_sidecar_signature(\n"
     '                          cells_dir, cell, row.get("run_id"))\n'
     "                      if error is not None or signature != dict(f1_record, cell=cell):\n"
     '                          problems.append("carved cell %s lacks a verified F1 record" % cell)\n',
     "",
     JSUITE,
     ["JudgeRockyPublicCliTests.test_inline_gate_demands_the_record_on_rocky"],
     "fail", 120, None),
]

TREE_FILES = [ORACLE, HSHELL, VNGSH, JUDGE, WFPRIV]

# Rows whose mutant must ERROR (not FAIL) the nested test, with the
# reason why. Every other fail row refuses ERROR verdicts as vehicle
# failures: an erroring kill is a broken copy or harness, never
# evidence the guard died.
ERROR_REASONS = {
    "K3i": "the neutered evidence-type guard crashes on untyped evidence "
           "(AttributeError), so the unit test errors instead of failing",
    "K4": "the truthy flag opens the gate and the record files, so the "
          "killer (which demands the FIRST-error) gets KnownFailing and "
          "errors instead of failing",
}


def expect_refusal(work, rid, rel, edits, suite_name, selectors, expect,
                   timeout, needle):
    try:
        run_row(work, rid, rel, edits, suite_name, selectors, expect,
                timeout)
    except RowFailure as refused:
        check(needle in str(refused),
              "self-check %s refused for the wrong reason: %s" % (rid, refused))
        print("self-check %s: refused as required (%s)" % (rid, needle),
              flush=True)
        return
    fail("self-check %s: runner accepted what it must refuse" % rid)


def meta_bogus_selector(work):
    # The selection proof is load-bearing: a row naming a test
    # that does not exist must refuse (Ran matches but the id is
    # never observed), never count a loader error as a kill.
    expect_refusal(work, "BOGUS", None, [],
                   OSUITE,
                   ["RockyF1Tests.test_bogus"], "fail", 60,
                   "not observed")


def main():
    pristine = {name: (ROOT / name).read_bytes() for name in TREE_FILES}
    failures = []
    controls = {}
    ordered = ([row for row in ROWS if row[0].startswith("BASE")]
               + [row for row in ROWS if not row[0].startswith("BASE")])
    with tempfile.TemporaryDirectory() as raw:
        work = Path(raw)
        for row in ordered:
            rid, rel, find, repl, suite_name, selectors, expect, timeout, extra = row
            if not rid.startswith("BASE") and controls.get(suite_name) is not True:
                print("sweep %s: ROW FAILURE\nrow %s: control for %s is not "
                      "green in this sweep; refusing to count"
                      % (rid, rid, suite_name), flush=True)
                failures.append(rid)
                continue
            try:
                run_row(work, rid, rel, [(find, repl)] + ([extra] if extra else [])
                        if rel is not None else [],
                        suite_name, selectors, expect, timeout,
                        ERROR_REASONS.get(rid))
                if rid.startswith("BASE"):
                    controls[suite_name] = True
            except RowFailure as failed:
                print("sweep %s: ROW FAILURE\n%s" % (rid, failed), flush=True)
                failures.append(rid)
        try:
            meta_bogus_selector(work)
        except RowFailure as failed:
            print("self-check BOGUS: FAILURE\n%s" % failed, flush=True)
            failures.append("BOGUS")
    for name, data in pristine.items():
        if (ROOT / name).read_bytes() != data:
            failures.append("TREE-DIRTY:" + name)
    if failures:
        print("SWEEP RED: %r" % (failures,), flush=True)
        return 1
    print("SWEEP GREEN: %d rows + 1 self-check, tree byte-identical" % len(ROWS),
          flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
