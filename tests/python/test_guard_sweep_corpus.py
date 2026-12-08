#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Behavioral sweep-corpus completeness gate (no source-text matching).

The sweep (test_guard_removal_sweep.py) runs each guard-removal mutant
against the checker self-test plus CANARY_TEST_CLASSES. A class that
belongs in that list but is missing — behind a helper refactor, a
direct load_path(CAPTURE_CHECKER), or any other shape no lexical scan
can enumerate — leaves its guards' mutants falsely green behind
disposition rows. This suite closes that class behaviorally: it
instruments a checker copy (a hit call before every enumerated guard,
the same enumerate_guards source the sweep uses), runs the sweep's
own corpus legs, and requires the measured unreached-guard set to
EQUAL the committed baseline in guard_reachability_registry.py. Any
drift in either direction fails loudly:

- newly unreached: coverage was silently lost (typically a corpus
  class dropped out). Restore the coverage — never just re-pin.
- newly reached: coverage grew. Review the delta, then re-pin.

Positive control: the same measurement with the control class removed
from both widths must miss guards (the pin set) — proving the gate
fires on a missing class. Negative control: the real corpus matches
the registry exactly.
"""

import ast
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(ROOT / "tests" / "python"))
sys.dont_write_bytecode = True
import test_guard_removal_sweep as sweep
from guard_reachability_registry import UNREACHED

# The control class for the missing-class simulation: removing it from
# both widths must unreach guards (today exactly the pin set — the
# class is their sole coverer). If that ever stops holding, the
# control fails loudly demanding a newly-picked control class; it
# never silently passes.
CONTROL_CLASS = "PinOmissionNotesCanaryTests"

# Functions the control class is known to solely cover. The reduced
# delta must stay inside this set: a wider delta means the control
# class covers more than believed and the control needs review.
CONTROL_FUNCS = frozenset({"exact_pin_omission_notes", "exact_evidence_keys"})

HIT_PREAMBLE = '''import os as _os
def _record_hit(gid):
    _path = _os.environ.get("SWEEP_HITS")
    if _path:
        with open(_path, "a", encoding="utf-8") as _handle:
            _handle.write(gid + "\\n")
'''


class CorpusError(Exception):
    """The measurement itself is broken (not a coverage verdict)."""


def instrument(source, guards):
    """Checker text with a hit call before every enumerated guard.

    Text insertion in reverse line order (no shifting); the preamble
    goes right after the shebang so it runs on import and as __main__
    alike. Direct file append per hit: loads re-execute the file, so
    in-memory state would be lost.
    """
    lines = source.splitlines(keepends=True)
    if not lines[0].startswith("#!"):
        raise CorpusError("checker lost its shebang line")
    by_line = {}
    for _, lineno, _, _, _, gid in guards:
        by_line.setdefault(lineno, []).append(gid)
    for lineno in sorted(by_line, reverse=True):
        src = lines[lineno - 1]
        indent = src[: len(src) - len(src.lstrip())]
        calls = "".join(f'{indent}_record_hit("{gid}")\n'
                        for gid in by_line[lineno])
        lines[lineno - 1:lineno - 1] = [calls]
    text = lines[0] + HIT_PREAMBLE + "".join(lines[1:])
    try:
        ast.parse(text)
    except SyntaxError as error:
        raise CorpusError(f"instrumented checker is not syntax: {error}")
    if text.count('_record_hit("') != len(guards):
        raise CorpusError("instrumented guard count != enumerated count")
    return text


def run(cmd, cwd, env, timeout):
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            cwd=cwd, env=env,
        )
    except subprocess.TimeoutExpired:
        return None
    return proc.returncode


def measure(base):
    """Run the corpus legs against an instrumented checker.

    Returns (returncodes, hit_sets): rc per leg name (None on timeout)
    and guard-id hit set per leg. Legs: selftest, canary64, canary32,
    plus reduced64/reduced32 (control class dropped, positive control).
    """
    source = sweep.CHECKER.read_text(encoding="utf-8")
    guards, _ = sweep.enumerate_guards(source)
    work = sweep.stage_layout(instrument(source, guards), base)
    checker = work / "scripts" / "check-capture-evidence.py"
    all_ids = {guard[5] for guard in guards}
    classes = list(sweep.CANARY_TEST_CLASSES)
    reduced = [name for name in classes if name != CONTROL_CLASS]
    legs = [("selftest", None, None)]
    for bits in (64, 32):
        legs.append((f"canary{bits}", bits, classes))
        legs.append((f"reduced{bits}", bits, reduced))
    rcs, hits = {}, {}
    try:
        for name, bits, selected in legs:
            hitfile = work / f"hits-{name}.txt"
            hitfile.write_text("", encoding="utf-8")
            env = {**os.environ, "TMPDIR": str(work),
                   "SWEEP_HITS": str(hitfile)}
            if bits is None:
                rc = run([sys.executable, "-I", str(checker), "--self-test"],
                         str(ROOT), env, sweep.SUITE_TIMEOUT)
            else:
                rc = run([sys.executable, "-I", str(sweep.TESTFILE),
                          "--target-bits", str(bits), *selected],
                         str(ROOT),
                         {**env, "P11SCOPE_CAPTURE_CHECKER_OVERRIDE":
                          str(checker)},
                         sweep.SUITE_TIMEOUT)
            rcs[name] = rc
            got = {line.strip()
                   for line in hitfile.read_text(encoding="utf-8").splitlines()
                   if line.strip()}
            bogus = got - all_ids
            if bogus:
                raise CorpusError(
                    f"leg {name} recorded unknown guard ids: "
                    f"{sorted(bogus)[:5]}")
            hits[name] = got
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return rcs, hits, all_ids


class GuardSweepCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base = Path(os.environ.get("TMPDIR", "/tmp"))
        base.mkdir(parents=True, exist_ok=True)
        cls.work_base = Path(tempfile.mkdtemp(prefix="corpus-gate-",
                                              dir=str(base)))
        try:
            cls.rcs, cls.hits, cls.all_ids = measure(cls.work_base)
        except CorpusError:
            shutil.rmtree(cls.work_base, ignore_errors=True)
            raise
        cls.addClassCleanup(shutil.rmtree, cls.work_base,
                            ignore_errors=True)
        cls.full = (cls.hits["selftest"] | cls.hits["canary64"]
                    | cls.hits["canary32"])
        cls.reduced = (cls.hits["selftest"] | cls.hits["reduced64"]
                       | cls.hits["reduced32"])

    def test_corpus_legs_green(self):
        """Every measured leg passed: coverage rests on a green corpus."""
        bad = {name: rc for name, rc in self.rcs.items() if rc != 0}
        self.assertEqual(
            bad, {},
            f"corpus legs failed (rc None = timeout); coverage invalid, "
            f"fix the corpus before reading reachability: {bad}",
        )

    def test_unreached_matches_registry(self):
        """Negative control: the real corpus reproduces the baseline."""
        measured = self.all_ids - self.full
        newly_unreached = sorted(measured - UNREACHED)
        newly_reached = sorted(UNREACHED - measured)
        if newly_unreached or newly_reached:
            by_func = {}
            for gid in newly_unreached:
                by_func.setdefault(gid.split(":")[0], []).append(gid)
            lines = []
            if newly_unreached:
                lines.append(
                    "NEWLY UNREACHED (coverage silently lost — "
                    "typically a corpus class dropped out; restore it, "
                    "never just re-pin):")
                for func in sorted(by_func):
                    lines.append(
                        f"  [{func}] {len(by_func[func])} guards, e.g. "
                        f"{by_func[func][0]}")
                lines.extend(f"  UNREACHED {gid}"
                             for gid in newly_unreached)
            if newly_reached:
                lines.append(
                    "NEWLY REACHED (review the delta, then re-pin "
                    "guard_reachability_registry.py):")
                lines.extend(f"  REACHED {gid}" for gid in newly_reached)
            self.fail("\n".join(lines))

    def test_reduced_control_fires(self):
        """Positive control: a corpus missing one class goes red."""
        if CONTROL_CLASS not in sweep.CANARY_TEST_CLASSES:
            self.fail(
                f"control class {CONTROL_CLASS} is not in "
                f"CANARY_TEST_CLASSES (add it back; only pick a "
                f"newly-sole-covering control class if the class was "
                f"deliberately removed from the corpus)")
        delta = sorted(self.full - self.reduced)
        self.assertTrue(
            delta,
            f"dropping {CONTROL_CLASS} from both widths unreached "
            f"nothing: the control is ineffective, pick a class with "
            f"unique coverage")
        outside = sorted(gid for gid in delta
                         if gid.split(":")[0] not in CONTROL_FUNCS)
        self.assertEqual(
            outside, [],
            f"dropping {CONTROL_CLASS} unreached guards outside its "
            f"known set {sorted(CONTROL_FUNCS)}; review the control: "
            f"{outside}")


if __name__ == "__main__":
    unittest.main()
