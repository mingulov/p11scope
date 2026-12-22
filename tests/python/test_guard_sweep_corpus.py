#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Guard-corpus completeness gate: reachability pin plus inventory pin.

The checker's guards are exercised by the corpus: the checker
self-test plus CANARY_TEST_CLASSES (guard_enumeration.py). A class
that belongs in that list but is missing — behind a helper refactor, a
direct load_path(CAPTURE_CHECKER), or any other shape no lexical scan
can enumerate — would leave its guards unexercised. This suite closes
that class two ways:

- Reachability pin (behavioral): it instruments a checker copy (a hit
  call before every guard that enumerate_guards finds), runs the corpus
  legs, and requires the measured unreached-guard set to EQUAL the
  committed baseline in guard_reachability_registry.py. Any drift in
  either direction fails loudly: newly unreached means coverage was
  silently lost (typically a corpus class dropped out — restore it,
  never just re-pin); newly reached means coverage grew (review the
  delta, then re-pin).
- Inventory pin (membership): it derives the TestCase inventory of
  the canary file itself with a unittest loader and fails closed on
  any discovered class in neither CANARY_TEST_CLASSES nor the
  committed NOT_CHECKER_CLASSES reasons. Reachability cannot see an
  added class (unlisted classes never execute), so only the inventory
  pin catches additions.

Positive controls: the reachability measurement with the control
class removed from both widths must miss guards (the pin set), and an
appended unlisted class must fail the inventory. Negative controls:
the real corpus matches the registry exactly and lists every
checker-touching class.
"""

import ast
import importlib.util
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
import guard_enumeration as guards_mod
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
    _path = _os.environ.get("CORPUS_HITS")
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
    for _, lineno, _, _, gid in guards:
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


def discover_canary_classes(path):
    """TestCase class names the unittest loader finds in a canary file.

    Exactly the classes a corpus leg could execute (a TestCase with no
    test methods contributes nothing and is invisible here, as it is to
    the legs). Import by path under a private module name; the canary
    file's __main__ guard keeps collection side-effect free.
    """
    name = f"_canary_inventory_{abs(hash(str(path)))}"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        del sys.modules[name]
    suite = unittest.TestLoader().loadTestsFromModule(module)
    found = set()

    def walk(node):
        for item in node:
            if isinstance(item, unittest.TestSuite):
                walk(item)
            else:
                found.add(type(item).__name__)

    walk(suite)
    return found


def check_inventory(discovered, listed, excluded):
    """Typed inventory records; empty means the inventory is pinned.

    Fails closed in all four directions: a discovered class in
    neither list is UNLISTED (a new checker-touching class cannot
    land silently); an exclusion naming no discovered class is
    STALE-NOT-CHECKER (a removed class cannot leave a stale reason);
    a listed class no longer discovered is STALE-CHECKER (a removed
    class, or a listed class with no tests that the loader cannot
    see, cannot linger in the corpus selection); and a class in both
    lists is OVERLAP (the selection is contradictory).
    """
    records = [f"UNLISTED {name}" for name in sorted(discovered)
               if name not in listed and name not in excluded]
    records += [f"STALE-NOT-CHECKER {name}" for name in sorted(excluded)
                if name not in discovered]
    records += [f"STALE-CHECKER {name}" for name in sorted(listed)
                if name not in discovered and name not in excluded]
    records += [f"OVERLAP {name}" for name in
                sorted(set(listed) & set(excluded))]
    return records


def diff_reachability(measured, baseline):
    """(newly_unreached, newly_reached) id lists, both sorted."""
    return sorted(measured - baseline), sorted(baseline - measured)


def measure(base):
    """Run the corpus legs against an instrumented checker.

    Returns (returncodes, hit_sets, all_ids): rc per leg name (None on
    timeout), guard-id hit set per leg, and the enumerated id set.
    Legs: selftest, canary64, canary32, plus reduced64/reduced32
    (control class dropped, positive control).
    """
    source = guards_mod.read_source_text(guards_mod.CHECKER)
    guards = guards_mod.enumerate_guards(source)
    work = guards_mod.stage_layout(instrument(source, guards), base)
    checker = work / "scripts" / "check-capture-evidence.py"
    all_ids = {guard[4] for guard in guards}
    classes = list(guards_mod.CANARY_TEST_CLASSES)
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
                   "CORPUS_HITS": str(hitfile)}
            if bits is None:
                rc = run([sys.executable, "-I", str(checker), "--self-test"],
                         str(ROOT), env, guards_mod.SUITE_TIMEOUT)
            else:
                rc = run([sys.executable, "-I", str(guards_mod.TESTFILE),
                          "--target-bits", str(bits), *selected],
                         str(ROOT),
                         {**env, "P11SCOPE_CAPTURE_CHECKER_OVERRIDE":
                          str(checker)},
                         guards_mod.SUITE_TIMEOUT)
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


def measure_in(base):
    """measure() in a fresh scratch dir under base, cleaned on failure.

    Any exception from the measurement (CorpusError or a setup error
    like OSError) removes the scratch dir and re-raises; the caller
    owns cleanup on success.
    """
    work_base = Path(tempfile.mkdtemp(prefix="corpus-gate-", dir=str(base)))
    try:
        result = measure(work_base)
    except Exception:
        shutil.rmtree(work_base, ignore_errors=True)
        raise
    return work_base, result


class GuardSweepCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base = Path(os.environ.get("TMPDIR", "/tmp"))
        base.mkdir(parents=True, exist_ok=True)
        cls.work_base, measured = measure_in(base)
        cls.rcs, cls.hits, cls.all_ids = measured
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

    def test_class_inventory_pinned(self):
        """Membership pin: every discovered class is listed or excused."""
        discovered = discover_canary_classes(guards_mod.TESTFILE)
        records = check_inventory(discovered, guards_mod.CANARY_TEST_CLASSES,
                                  guards_mod.NOT_CHECKER_CLASSES)
        self.assertEqual(
            records, [],
            "canary class inventory drifted: list a new checker-touching "
            "class in CANARY_TEST_CLASSES, or excuse a non-touching one "
            "in NOT_CHECKER_CLASSES with its reason — never silently:\n"
            + "\n".join(f"  {record}" for record in records),
        )

    def test_unreached_matches_registry(self):
        """Negative control: the real corpus reproduces the baseline."""
        measured = self.all_ids - self.full
        newly_unreached, newly_reached = diff_reachability(measured, UNREACHED)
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
        if CONTROL_CLASS not in guards_mod.CANARY_TEST_CLASSES:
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


class CorpusVerdictTests(unittest.TestCase):
    """Fast verdict units: both directions of both pins must fire."""

    def stub_registry_case(self, all_ids, full):
        case = GuardSweepCorpusTests("test_unreached_matches_registry")
        case.all_ids = all_ids
        case.full = full
        return case

    def test_newly_reached_fires(self):
        """A registry id the corpus now reaches fails naming REACHED."""
        sample = min(UNREACHED)
        measured = set(UNREACHED) - {sample}
        newly_unreached, newly_reached = diff_reachability(measured, UNREACHED)
        self.assertEqual((newly_unreached, newly_reached), ([], [sample]))
        case = self.stub_registry_case(set(UNREACHED), {sample})
        with self.assertRaises(AssertionError) as caught:
            case.test_unreached_matches_registry()
        self.assertIn(f"REACHED {sample}", str(caught.exception))
        self.assertNotIn("UNREACHED ", str(caught.exception))

    def test_newly_unreached_fires(self):
        """A measured id missing from the registry fails naming UNREACHED."""
        extra = "zz_control_probe:call:require:000000000000:0"
        self.assertNotIn(extra, UNREACHED)
        measured = set(UNREACHED) | {extra}
        newly_unreached, newly_reached = diff_reachability(measured, UNREACHED)
        self.assertEqual((newly_unreached, newly_reached), ([extra], []))
        case = self.stub_registry_case(measured, set())
        with self.assertRaises(AssertionError) as caught:
            case.test_unreached_matches_registry()
        self.assertIn(f"UNREACHED {extra}", str(caught.exception))

    def test_inventory_unlisted_fails(self):
        """A discovered but unlisted class fails naming UNLISTED."""
        discovered = (set(guards_mod.CANARY_TEST_CLASSES)
                      | set(guards_mod.NOT_CHECKER_CLASSES)
                      | {"FutureCanaryTests"})
        records = check_inventory(discovered, guards_mod.CANARY_TEST_CLASSES,
                                  guards_mod.NOT_CHECKER_CLASSES)
        self.assertEqual(records, ["UNLISTED FutureCanaryTests"])

    def test_inventory_listed_passes(self):
        """The same class, once listed, passes."""
        discovered = (set(guards_mod.CANARY_TEST_CLASSES)
                      | set(guards_mod.NOT_CHECKER_CLASSES)
                      | {"FutureCanaryTests"})
        records = check_inventory(discovered,
                                  (*guards_mod.CANARY_TEST_CLASSES,
                                   "FutureCanaryTests"),
                                  guards_mod.NOT_CHECKER_CLASSES)
        self.assertEqual(records, [])

    def test_inventory_stale_exclusion_fails(self):
        """An exclusion naming no discovered class fails loudly."""
        discovered = (set(guards_mod.CANARY_TEST_CLASSES)
                      | set(guards_mod.NOT_CHECKER_CLASSES))
        excluded = dict(guards_mod.NOT_CHECKER_CLASSES)
        excluded["RemovedCanaryTests"] = "stale reason"
        records = check_inventory(discovered, guards_mod.CANARY_TEST_CLASSES,
                                  excluded)
        self.assertEqual(records, ["STALE-NOT-CHECKER RemovedCanaryTests"])

    def test_inventory_stale_listed_fails(self):
        """A listed class no longer discovered fails naming STALE."""
        discovered = (set(guards_mod.CANARY_TEST_CLASSES)
                      | set(guards_mod.NOT_CHECKER_CLASSES))
        records = check_inventory(discovered,
                                  (*guards_mod.CANARY_TEST_CLASSES,
                                   "RemovedCanaryTests"),
                                  guards_mod.NOT_CHECKER_CLASSES)
        self.assertEqual(records, ["STALE-CHECKER RemovedCanaryTests"])

    def test_inventory_overlap_fails(self):
        """A class in both lists fails naming OVERLAP."""
        discovered = (set(guards_mod.CANARY_TEST_CLASSES)
                      | set(guards_mod.NOT_CHECKER_CLASSES))
        excluded = dict(guards_mod.NOT_CHECKER_CLASSES)
        excluded[guards_mod.CANARY_TEST_CLASSES[0]] = "contradictory reason"
        records = check_inventory(discovered, guards_mod.CANARY_TEST_CLASSES,
                                  excluded)
        self.assertEqual(
            records, [f"OVERLAP {guards_mod.CANARY_TEST_CLASSES[0]}"])

    def test_inventory_clause_mutants_lose_their_records(self):
        """Each new clause is killed by its unit: deleting the clause
        line (plus its continuation) from check_inventory must lose
        exactly its record while the committed function keeps it."""
        source = Path(__file__).read_text(encoding="utf-8")
        node = next(
            item for item in ast.parse(source).body
            if isinstance(item, ast.FunctionDef)
            and item.name == "check_inventory")
        segment = ast.get_source_segment(source, node)
        cases = (
            ("STALE-CHECKER",
             ({"A"}, {"A", "B"}, {}),
             "STALE-CHECKER B"),
            ("OVERLAP",
             ({"A"}, {"A"}, {"A": "reason"}),
             "OVERLAP A"),
        )
        for marker, probe, record in cases:
            with self.subTest(clause=marker):
                kept = []
                matched = False
                continuation_indent = None
                for line in segment.splitlines(keepends=True):
                    if continuation_indent is not None:
                        indent = len(line) - len(line.lstrip(" "))
                        self.assertGreater(
                            indent, continuation_indent,
                            f"mutant cut a non-continuation: {line!r}")
                        continuation_indent = None
                        continue
                    if marker in line and "records +=" in line:
                        stripped = line.lstrip(" ")
                        continuation_indent = len(line) - len(stripped)
                        matched = True
                        continue
                    kept.append(line)
                self.assertTrue(matched, f"marker {marker} never matched")
                namespace = {}
                exec("".join(kept), namespace)  # noqa: S102
                mutant = namespace["check_inventory"]
                self.assertNotIn(
                    record, mutant(*probe),
                    f"mutant still records {marker}")
                self.assertIn(
                    record, check_inventory(*probe),
                    f"committed lost {marker}")

    def test_appended_class_end_to_end(self):
        """A class appended to a canary-file copy is discovered, then red."""
        with tempfile.TemporaryDirectory(prefix="inventory-e2e-") as directory:
            # Mirror the tree layout: the file derives ROOT from its own
            # parents[2] and imports _loader from ROOT/scripts.
            sibdir = Path(directory) / "wt" / "tests" / "python"
            sibdir.mkdir(parents=True)
            (Path(directory) / "wt" / "scripts").symlink_to(
                ROOT / "scripts", target_is_directory=True)
            (sibdir / "json_signal_lifetime_probe.py").symlink_to(
                ROOT / "tests" / "python" / "json_signal_lifetime_probe.py")
            copy = sibdir / "test_canary_evidence.py"
            copy.write_text(
                guards_mod.TESTFILE.read_text(encoding="utf-8")
                + "\n\nclass FutureCanaryTests(unittest.TestCase):\n"
                "    def test_future_shape(self):\n"
                "        pass\n",
                encoding="utf-8",
            )
            discovered = discover_canary_classes(copy)
        self.assertIn("FutureCanaryTests", discovered)
        records = check_inventory(discovered, guards_mod.CANARY_TEST_CLASSES,
                                  guards_mod.NOT_CHECKER_CLASSES)
        self.assertEqual(records, ["UNLISTED FutureCanaryTests"])
        listed = check_inventory(
            discovered, (*guards_mod.CANARY_TEST_CLASSES, "FutureCanaryTests"),
            guards_mod.NOT_CHECKER_CLASSES)
        self.assertEqual(listed, [])

    def test_removed_class_end_to_end(self):
        """A listed class deleted from a canary-file copy is STALE."""
        victim = guards_mod.CANARY_TEST_CLASSES[0]
        with tempfile.TemporaryDirectory(prefix="inventory-e2e-") as directory:
            sibdir = Path(directory) / "wt" / "tests" / "python"
            sibdir.mkdir(parents=True)
            (Path(directory) / "wt" / "scripts").symlink_to(
                ROOT / "scripts", target_is_directory=True)
            (sibdir / "json_signal_lifetime_probe.py").symlink_to(
                ROOT / "tests" / "python" / "json_signal_lifetime_probe.py")
            tree = ast.parse(
                guards_mod.TESTFILE.read_text(encoding="utf-8"))
            pruned = [item for item in tree.body
                      if not (isinstance(item, ast.ClassDef)
                              and item.name == victim)]
            self.assertLess(len(pruned), len(tree.body),
                            f"victim class missing: {victim}")
            tree.body = pruned
            copy = sibdir / "test_canary_evidence.py"
            copy.write_text(ast.unparse(tree), encoding="utf-8")
            discovered = discover_canary_classes(copy)
        self.assertNotIn(victim, discovered)
        records = check_inventory(discovered, guards_mod.CANARY_TEST_CLASSES,
                                  guards_mod.NOT_CHECKER_CLASSES)
        self.assertEqual(records, [f"STALE-CHECKER {victim}"])

    def test_no_test_class_is_stale_end_to_end(self):
        """A listed class with no tests is undiscoverable, hence STALE,
        and breaks its leg loudly (the no-test FutureCanaryTests
        scenario: the loader only sees classes through their tests)."""
        with tempfile.TemporaryDirectory(prefix="inventory-e2e-") as directory:
            sibdir = Path(directory) / "wt" / "tests" / "python"
            sibdir.mkdir(parents=True)
            (Path(directory) / "wt" / "scripts").symlink_to(
                ROOT / "scripts", target_is_directory=True)
            (sibdir / "json_signal_lifetime_probe.py").symlink_to(
                ROOT / "tests" / "python" / "json_signal_lifetime_probe.py")
            copy = sibdir / "test_canary_evidence.py"
            copy.write_text(
                guards_mod.TESTFILE.read_text(encoding="utf-8")
                + "\n\nclass FutureCanaryTests(unittest.TestCase):\n"
                "    pass\n",
                encoding="utf-8",
            )
            discovered = discover_canary_classes(copy)
        self.assertNotIn("FutureCanaryTests", discovered)
        records = check_inventory(
            discovered, (*guards_mod.CANARY_TEST_CLASSES, "FutureCanaryTests"),
            guards_mod.NOT_CHECKER_CLASSES)
        self.assertEqual(records, ["STALE-CHECKER FutureCanaryTests"])
        stale_leg = subprocess.run(
            [sys.executable, "-I", str(guards_mod.TESTFILE),
             "--target-bits", "64", "FutureCanaryTests"],
            cwd=str(ROOT), stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=120)
        self.assertNotEqual(
            stale_leg.returncode, 0,
            "a stale-listed class name must break its leg loudly, "
            "never pass vacuously")

    def test_measure_cleanup_on_setup_error(self):
        """measure_in removes its scratch dir when measure raises."""
        for error in (FileNotFoundError("no fixture"),
                      CorpusError("broken leg")):
            with self.subTest(error=type(error).__name__):
                real_measure = globals()["measure"]
                created = []

                def fake_measure(work_base):
                    created.append(work_base)
                    raise error

                globals()["measure"] = fake_measure
                try:
                    with tempfile.TemporaryDirectory(
                            prefix="inventory-cleanup-") as directory:
                        with self.assertRaises(type(error)):
                            measure_in(Path(directory))
                        self.assertEqual(len(created), 1)
                        self.assertFalse(created[0].exists())
                finally:
                    globals()["measure"] = real_measure


if __name__ == "__main__":
    unittest.main()
