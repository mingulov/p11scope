#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Contract for the pkcs11-check CI cell (scripts/ci/pkcs11-check-cell.sh).

The cell runs the pinned pkcs11-check suite against SoftHSM in three legs
((a) alone, (b) under `p11scope run`, (c) under `p11scope run --manifest`)
and judges them with scripts/ci/pkcs11_check_cell_compare.py. These tests
pin the two hardening fixes: the compare helper judges per-unit return codes
as part of the identical-results check, and every leg removes stale verdict
files before running so a re-run into a reused OUT cannot pass on old
outputs. Deletion is bounded: only the verdict files and the isolation-state
files go; tokens, configs and logs survive.

Run: python3 -I tests/python/test_pkcs11_check_cell.py -v
"""

import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "scripts" / "ci" / "pkcs11_check_cell_compare.py"
SCRIPT = ROOT / "scripts" / "ci" / "pkcs11-check-cell.sh"

_SPEC = importlib.util.spec_from_file_location(
    "pkcs11_check_cell_compare", HELPER)
_COMPARE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_COMPARE)

SUMMARY = {
    "passed": 122, "failed": 0, "skipped": 11, "xfailed": 0,
    "xpassed": 0, "error": 0, "crashed": 0, "timeout": 0,
    "crash_limited": 0, "total": 133, "incomplete": False,
}
COUNT_KEYS = (
    "passed", "failed", "skipped", "xfailed", "xpassed", "error",
    "crashed", "timeout", "crash_limited",
)
# Every file suite_args must delete, and every keeper it must preserve.
STALE = (
    "results.json", "report.jsonl", "observed.json",
    "observer.out", "observer.err",
    ".pkcs11-check-isolation-state.json",
    ".pkcs11-check-isolation-state-policy.json",
)
KEEPERS = ("softhsm2.conf", "stdout.log", "stderr.log", "tokens/keep")


def make_unit(target, status="passed", returncode=0, passed=6, skipped=0):
    counts = {key: 0 for key in COUNT_KEYS}
    counts["passed"] = passed
    counts["skipped"] = skipped
    return {"target": target, "status": status,
            "counts": counts, "returncode": returncode}


def results_doc(units):
    return {"provenance": {"framework": {"version": "0.3.5"}},
            "summary": dict(SUMMARY), "units": units}


def base_units():
    return [make_unit("/venv/lib/python3.14/site-packages/pkcs11_check/testcases/test_interface.py"),
            make_unit("/venv/lib/python3.14/site-packages/pkcs11_check/testcases/test_slot.py",
                      passed=106, skipped=4)]


class EmptyRunTests(unittest.TestCase):
    def test_two_runs_of_nothing_do_not_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = results_doc([])
            empty["summary"] = dict(empty["summary"], total=0, passed=0,
                                    skipped=0)
            path = Path(tmp) / "empty.json"
            path.write_text(json.dumps(empty), encoding="utf-8")
            ok, detail = _COMPARE.compare_results(path, path, "a-vs-b")
            self.assertFalse(ok, detail)
            self.assertIn("no tests ran", detail)


def write_results(path, units):
    Path(path).write_text(json.dumps(results_doc(units)), encoding="utf-8")


def observed_doc():
    return {"schema": "p11scope/observed-profile/v3",
            "functions": [], "evidence": {}}


def pinned_evidence(mode, leg):
    """Evidence carrying exactly the recorded terminal shape for (mode, leg).

    Smoke shapes come from the enforced pin table; full shapes from the
    UNVERIFIED record (single out-of-window sample, never consulted by
    the gate). Every shape carries a complete typed pause record, as
    shipped v3 evidence always does: smoke is fully confirmed
    (sigstop 6/6/0/0, no pause causes); the full UNVERIFIED sample
    carries the pause_partial cause, so its record is the matching
    partial lattice (6 attempts, 5 confirmed, 1 partial).
    """
    table = dict(_COMPARE.EXPECTED_TERMINAL)
    table.update(_COMPARE.EXPECTED_TERMINAL_UNVERIFIED)
    complete, detail, causes, skipped = table[(mode, leg)]
    if mode == "full":
        pause = {"pause": "partial", "pause_attempts": 6,
                 "pause_confirmed": 5, "pause_partial": 1,
                 "pause_unavailable": 0}
    else:
        pause = {"pause": "sigstop", "pause_attempts": 6,
                 "pause_confirmed": 6, "pause_partial": 0,
                 "pause_unavailable": 0}
    return {
        "completeness": complete,
        "verdict_detail": detail,
        "semantic_capture_failures": 0,
        **pause,
        "gap_classes": {
            name: {"status": "test", "causes": list(values)}
            for name, values in causes.items()
        },
        "skipped": [{"name": name, "reason": reason}
                    for name, reason in skipped],
    }


def function_row(names, calls, rv_counts, in_flight=0, aliased=False,
                   forwarding_layer=False):
    return {"names": list(names), "calls": calls,
            "rv_counts": dict(rv_counts), "in_flight": in_flight,
            "aliased": aliased, "forwarding_layer": forwarding_layer}


def counter_fn(calls, by_rv):
    """A pkcs11-check by_fn entry: by_rv maps INT rv -> count.

    Wire keys are decimal strings; the name is informational.
    """
    return {"calls": calls,
            "by_rv": {str(rv): {"name": "CKR_X", "count": count}
                      for rv, count in by_rv.items()}}


def call_counters_doc(modules):
    """A results.json call_counters block.

    modules maps module -> {bucket -> {fn -> (calls, {rv_int: count})}}.
    Totals are derived, complete is True.
    """
    by_module = {}
    total = 0
    for module, buckets in modules.items():
        block = {"buckets": {}}
        for bucket, fns in buckets.items():
            by_fn = {fn: counter_fn(calls, rv)
                     for fn, (calls, rv) in fns.items()}
            bucket_calls = sum(calls for calls, _ in fns.values())
            total += bucket_calls
            block["buckets"][bucket] = {"calls": bucket_calls,
                                        "by_fn": by_fn}
        by_module[module] = block
    return {"total_calls": total, "complete": True,
            "by_module": {"total_calls": total,
                          "by_module": by_module}}


def write_counter_results(path, units, counters):
    doc = results_doc(units)
    doc["call_counters"] = counters
    Path(path).write_text(json.dumps(doc), encoding="utf-8")


def mirror_counters(functions_b):
    """Counter fixtures mirroring leg-b observed rows exactly."""
    mirror = {}
    for row in functions_b:
        calls = row["calls"]
        if not _COMPARE.is_exact_count(calls):
            calls = 0
        for name in row["names"]:
            total, by_rv = mirror.get(name, (0, {}))
            merged = dict(by_rv)
            for rv_hex, count in row.get("rv_counts", {}).items():
                if not _COMPARE.is_exact_count(count):
                    count = 0
                rv = _COMPARE.normalize_rv_key(
                    rv_hex, f"observed function {name!r}")
                merged[rv] = merged.get(rv, 0) + count
            mirror[name] = (total + calls, merged)
    return call_counters_doc(
        {"/usr/lib64/pkcs11/libsofthsm2.so": {"test": mirror}})


def write_observed(path, rows, evidence):
    doc = {"schema": "p11scope/observed-profile/v3",
           "functions": rows, "evidence": evidence}
    Path(path).write_text(json.dumps(doc), encoding="utf-8")


def teardown_trace_record(nodeid, entries):
    return {"when": "teardown", "nodeid": nodeid,
            "user_properties": [["pkcs11_rv_trace", entries]]}


def suite_args_source():
    """The verbatim suite_args function from the shipped cell script."""
    text = SCRIPT.read_text(encoding="utf-8")
    matches = re.findall(r"(?ms)^suite_args\(\) \{$\n(.*?)\n^\}$", text)
    assert len(matches) == 1, (
        f"expected exactly one suite_args in {SCRIPT}, found {len(matches)}; "
        "the stale-output test cannot run against a refactored script")
    return f"suite_args() {{\n{matches[0]}\n}}"


class CompareHelperTests(unittest.TestCase):
    maxDiff = 2000

    def test_aliased_undercount_is_a_budget_mismatch(self):
        # One shared row (5 calls) cannot satisfy 5 + 5 alias demands:
        # per-name coverage alone double-credits it.
        rv = "0x0000000000000000"
        oracle = {("C_A", rv): 5, ("C_B", rv): 5}
        capture = {("C_A", rv): 5, ("C_B", rv): 5}
        mismatches, recall, _, _ = _COMPARE.subset_check(
            oracle, capture, {rv: 5})
        self.assertTrue(
            any(key[0] == "*" for key, _, _ in mismatches), mismatches)
        self.assertEqual(recall, 0.5)

    def test_sufficient_budget_passes(self):
        rv = "0x0000000000000000"
        oracle = {("C_A", rv): 5, ("C_B", rv): 5}
        capture = {("C_A", rv): 10, ("C_B", rv): 10}
        mismatches, recall, _, _ = _COMPARE.subset_check(
            oracle, capture, {rv: 10})
        self.assertEqual(mismatches, [])
        self.assertEqual(recall, 1.0)

    def test_row_rv_totals_counts_rows_once(self):
        rows = [{"names": ["C_A", "C_B"],
                 "rv_counts": {"0x0": 5, "0x1": 2}},
                {"names": ["C_C"], "rv_counts": {"0x0": 3}},
                "not-a-row"]
        self.assertEqual(_COMPARE.row_rv_totals(rows),
                         {"0x0": 8, "0x1": 2})

    def test_matching_units_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base.json"
            other = Path(tmp) / "other.json"
            write_results(base, base_units())
            write_results(other, base_units())
            ok, detail = _COMPARE.compare_results(base, other, "a-vs-b")
            self.assertTrue(ok, detail)

    def test_returncode_divergence_fails(self):
        # F1: same status and counts, but the unit exited 137 (SIGKILL-like)
        # on the other leg. Must fail, naming the unit and the codes.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base.json"
            other = Path(tmp) / "other.json"
            write_results(base, base_units())
            mutated = base_units()
            mutated[0]["returncode"] = 137
            write_results(other, mutated)
            ok, detail = _COMPARE.compare_results(base, other, "a-vs-b")
            self.assertFalse(ok, "returncode 0 vs 137 passed as identical")
            self.assertIn("test_interface.py", detail)
            self.assertIn("137", detail)

    def test_returncode_divergence_in_the_second_unit_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base.json"
            other = Path(tmp) / "other.json"
            write_results(base, base_units())
            mutated = base_units()
            mutated[1]["returncode"] = 1
            write_results(other, mutated)
            ok, detail = _COMPARE.compare_results(base, other, "a-vs-b")
            self.assertFalse(ok, "returncode 0 vs 1 passed as identical")
            self.assertIn("test_slot.py", detail)

    def test_status_divergence_still_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base.json"
            other = Path(tmp) / "other.json"
            write_results(base, base_units())
            mutated = base_units()
            mutated[0]["status"] = "failed"
            write_results(other, mutated)
            ok, _ = _COMPARE.compare_results(base, other, "a-vs-b")
            self.assertFalse(ok)

    def run_helper_end_to_end(self, tmp, mutate_b=None):
        """Full helper run over matching legs; mutate_b rewrites leg-b units."""
        tmp = Path(tmp)
        units_a = base_units()
        units_b = base_units()
        if mutate_b is not None:
            mutate_b(units_b)
        write_results(tmp / "results-a.json", units_a)
        write_results(tmp / "results-b.json", units_b)
        write_results(tmp / "results-c.json", base_units())
        for name in ("report-a.jsonl", "report-b.jsonl", "report-c.jsonl"):
            (tmp / name).write_text("", encoding="utf-8")
        for name in ("observed-b.json", "observed-c.json"):
            (tmp / name).write_text(json.dumps(observed_doc()), encoding="utf-8")
        out_results = tmp / "results.jsonl"
        out_summary = tmp / "summary.txt"
        result = subprocess.run(
            [sys.executable, "-I", str(HELPER), "--mode", "smoke",
             "--results-a", str(tmp / "results-a.json"),
             "--report-a", str(tmp / "report-a.jsonl"),
             "--exit-a", "0", "--wall-a", "1.0",
             "--results-b", str(tmp / "results-b.json"),
             "--report-b", str(tmp / "report-b.jsonl"),
             "--exit-b", "0", "--wall-b", "1.0",
             "--observed-b", str(tmp / "observed-b.json"),
             "--results-c", str(tmp / "results-c.json"),
             "--report-c", str(tmp / "report-c.jsonl"),
             "--exit-c", "0", "--wall-c", "1.0",
             "--observed-c", str(tmp / "observed-c.json"),
             "--floor", "0.5",
             "--out-results", str(out_results),
             "--out-summary", str(out_summary)],
            capture_output=True, text=True, timeout=60)
        rows = {}
        if out_results.is_file():
            for line in out_results.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    row = json.loads(line)
                    rows[row["cell"]] = row
        return result, rows

    def test_end_to_end_returncode_divergence_fails_identical_results(self):
        # The review's M4 mutation through the real entry point: leg-b unit 0
        # exits 137 with unchanged status/counts.
        def kill_unit_zero(units):
            units[0]["returncode"] = 137
        with tempfile.TemporaryDirectory() as tmp:
            result, rows = self.run_helper_end_to_end(tmp, kill_unit_zero)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("pkcs11-check-identical-results", rows)
            row = rows["pkcs11-check-identical-results"]
            self.assertFalse(row["pass"], row["detail"])
            self.assertIn("test_interface.py", row["detail"])
            self.assertIn("137", row["detail"])

    def test_end_to_end_matching_inputs_pass_the_identical_row(self):
        # The empty reports leave the oracle rows vacuously failing, so the
        # exit stays 1; this test pins only the identical-results row.
        with tempfile.TemporaryDirectory() as tmp:
            _, rows = self.run_helper_end_to_end(tmp)
            self.assertIn("pkcs11-check-identical-results", rows)
            self.assertTrue(rows["pkcs11-check-identical-results"]["pass"],
                            rows["pkcs11-check-identical-results"]["detail"])


class StaleOutputTests(unittest.TestCase):
    def test_each_leg_removes_stale_verdict_files(self):
        function = suite_args_source()
        for leg in ("a", "b", "c"):
            for mode in ("smoke", "full"):
                with self.subTest(leg=leg, mode=mode):
                    with tempfile.TemporaryDirectory() as tmp:
                        out = Path(tmp) / "cells"
                        leg_dir = out / f"leg-{leg}"
                        leg_dir.mkdir(parents=True)
                        for name in STALE:
                            (leg_dir / name).write_text("stale", encoding="utf-8")
                        for name in KEEPERS:
                            keeper = leg_dir / name
                            keeper.parent.mkdir(parents=True, exist_ok=True)
                            keeper.write_text("keep", encoding="utf-8")
                        # OUT/MODE/MODULE are shell variables (not exports):
                        # suite_args reads them the way the cell script sets them.
                        script = (
                            f"OUT={out}\nMODE={mode}\n"
                            "MODULE=/usr/lib/softhsm/libsofthsm2.so\n"
                            f"{function}\nsuite_args {leg}\n"
                        )
                        result = subprocess.run(
                            ["bash", "-c", script],
                            capture_output=True, text=True, timeout=30)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        for name in STALE:
                            self.assertFalse((leg_dir / name).exists(),
                                             f"stale {name} survived on leg {leg}")
                        for name in KEEPERS:
                            self.assertTrue((leg_dir / name).is_file(),
                                            f"keeper {name} deleted on leg {leg}")
                        echo = result.stdout
                        self.assertIn(
                            f"--output-file {leg_dir}/results.json", echo)
                        if mode == "smoke":
                            self.assertIn("--marker smoke", echo)
                        else:
                            self.assertNotIn("--marker", echo)



class OvercountTests(unittest.TestCase):
    maxDiff = 4000
    RV = "0x0000000000000000"
    RV1 = "0x0000000000000001"

    def test_upper_bound_table(self):
        # (name, capture, alias_totals, expected violations). Every
        # captured cell and every per-function total across all rv
        # buckets must stay at or under the matching alias total;
        # missing totals and non-integer counts fail closed.
        rv, rv1 = self.RV, self.RV1
        cases = [
            ("exact cell and total pass",
             {("C_A", rv): 5}, {"C_A": 5}, []),
            ("one over cell reports cell and total",
             {("C_A", rv): 6}, {"C_A": 5},
             [{"kind": "cell", "function": "C_A", "rv": rv,
               "upper": 5, "got": 6},
              {"kind": "function-total", "function": "C_A", "rv": None,
               "upper": 5, "got": 6}]),
            ("doubled single bucket reports both levels",
             {("C_A", rv): 10}, {"C_A": 5},
             [{"kind": "cell", "function": "C_A", "rv": rv,
               "upper": 5, "got": 10},
              {"kind": "function-total", "function": "C_A", "rv": None,
               "upper": 5, "got": 10}]),
            ("split buckets over total only",
             {("C_A", rv): 3, ("C_A", rv1): 3}, {"C_A": 5},
             [{"kind": "function-total", "function": "C_A", "rv": None,
               "upper": 5, "got": 6}]),
            ("split buckets exact total passes",
             {("C_A", rv): 2, ("C_A", rv1): 3}, {"C_A": 5}, []),
            ("split buckets cell and total",
             {("C_A", rv): 6, ("C_A", rv1): 1}, {"C_A": 5},
             [{"kind": "cell", "function": "C_A", "rv": rv,
               "upper": 5, "got": 6},
              {"kind": "function-total", "function": "C_A", "rv": None,
               "upper": 5, "got": 7}]),
            ("shared aliases at total pass",
             {("C_A", rv): 5, ("C_B", rv): 5}, {"C_A": 5, "C_B": 5},
             []),
            ("untraced function overcounts alike",
             {("C_A", rv): 1, ("C_Unrelated", rv): 4},
             {"C_A": 3, "C_Unrelated": 3},
             [{"kind": "cell", "function": "C_Unrelated", "rv": rv,
               "upper": 3, "got": 4},
              {"kind": "function-total", "function": "C_Unrelated",
               "rv": None, "upper": 3, "got": 4}]),
            ("missing alias fails closed",
             {("C_A", rv): 5}, {},
             [{"kind": "missing-alias", "function": "C_A", "rv": None,
               "upper": None, "got": 5}]),
            ("missing alias with zero count fails",
             {("C_A", rv): 0}, {},
             [{"kind": "missing-alias", "function": "C_A", "rv": None,
               "upper": None, "got": 0}]),
            ("non-integer capture string fails",
             {("C_A", rv): "3"}, {"C_A": 5},
             [{"kind": "non-integer-count", "function": "C_A",
               "rv": rv, "upper": None, "got": "3"}]),
            ("non-integer capture bool fails",
             {("C_A", rv): True}, {"C_A": 5},
             [{"kind": "non-integer-count", "function": "C_A",
               "rv": rv, "upper": None, "got": True}]),
            ("non-integer capture negative fails",
             {("C_A", rv): -1}, {"C_A": 5},
             [{"kind": "non-integer-count", "function": "C_A",
               "rv": rv, "upper": None, "got": -1}]),
            ("non-integer capture float fails",
             {("C_A", rv): 2.5}, {"C_A": 5},
             [{"kind": "non-integer-count", "function": "C_A",
               "rv": rv, "upper": None, "got": 2.5}]),
            ("non-integer alias string fails",
             {("C_A", rv): 3}, {"C_A": "5"},
             [{"kind": "non-integer-count", "function": "C_A",
               "rv": None, "upper": None, "got": "5"}]),
            ("non-integer alias bool fails",
             {("C_A", rv): 3}, {"C_A": True},
             [{"kind": "non-integer-count", "function": "C_A",
               "rv": None, "upper": None, "got": True}]),
            ("non-integer alias negative fails",
             {("C_A", rv): 3}, {"C_A": -1},
             [{"kind": "non-integer-count", "function": "C_A",
               "rv": None, "upper": None, "got": -1}]),
            ("non-integer alias float fails",
             {("C_A", rv): 3}, {"C_A": 2.5},
             [{"kind": "non-integer-count", "function": "C_A",
               "rv": None, "upper": None, "got": 2.5}]),
            ("empty capture passes", {}, {"C_A": 5}, []),
            ("clean function untouched by dirty sibling",
             {("C_A", rv): 6, ("C_B", rv): 2}, {"C_A": 5, "C_B": 5},
             [{"kind": "cell", "function": "C_A", "rv": rv,
               "upper": 5, "got": 6},
              {"kind": "function-total", "function": "C_A", "rv": None,
               "upper": 5, "got": 6}]),
        ]
        for name, capture, alias_totals, want in cases:
            with self.subTest(name=name):
                self.assertEqual(
                    _COMPARE.overcount_check(capture, alias_totals),
                    want)

    def test_doubled_returns_pass_subset_but_fail_upper(self):
        # The original miss, both directions on one input: subset sees
        # full recall while the upper bound refuses the impossible
        # accounting at both cell and total level.
        oracle = {("C_A", self.RV): 5}
        capture = {("C_A", self.RV): 10}
        mismatches, recall, _, _ = _COMPARE.subset_check(
            oracle, capture, {self.RV: 10})
        self.assertEqual(mismatches, [])
        self.assertEqual(recall, 1.0)
        over = _COMPARE.overcount_check(capture, {"C_A": 5})
        self.assertEqual(
            [item["kind"] for item in over],
            ["cell", "function-total"])

    def test_format_overcount_renders_every_kind(self):
        violations = [
            {"kind": "cell", "function": "C_A", "rv": self.RV,
             "upper": 5, "got": 6},
            {"kind": "function-total", "function": "C_A", "rv": None,
             "upper": 5, "got": 6},
            {"kind": "missing-alias", "function": "C_B", "rv": None,
             "upper": None, "got": 4},
            {"kind": "non-integer-count", "function": "C_C",
             "rv": self.RV, "upper": None, "got": "3"},
            {"kind": "non-integer-count", "function": "C_D", "rv": None,
             "upper": None, "got": True},
            {"kind": "zzz-bogus", "function": "C_E", "rv": None,
             "upper": None, "got": 1},
        ]
        parts = _COMPARE.format_overcount(violations, limit=10)
        self.assertEqual(parts, [
            f"C_A {self.RV}: alias total 5 < captured 6",
            "C_A (all rv): alias total 5 < captured total 6",
            "C_B: no alias total on record (captured 4)",
            f"C_C {self.RV}: non-integer count '3'",
            "C_D: non-integer count True",
            f"unknown overcount violation {violations[5]!r}",
        ])
        self.assertEqual(
            _COMPARE.format_overcount(violations, limit=2), parts[:2])


class TerminalVerdictTests(unittest.TestCase):
    maxDiff = 3000

    def test_smoke_legs_match_the_pin(self):
        for leg in ("b", "c"):
            with self.subTest(leg=leg):
                observed = {"evidence": pinned_evidence("smoke", leg)}
                ok, detail = _COMPARE.terminal_verdict_check(
                    observed, "smoke", leg)
                self.assertTrue(ok, detail)

    def test_full_legs_match_the_pin(self):
        for leg in ("b", "c"):
            with self.subTest(leg=leg):
                observed = {"evidence": pinned_evidence("full", leg)}
                ok, detail = _COMPARE.terminal_verdict_check(
                    observed, "full", leg)
                self.assertTrue(ok, detail)
                self.assertIn("UNVERIFIED", detail)

    def test_unverified_record_covers_full_legs_only(self):
        # The enforced table pins smoke only; the full-mode record
        # exists solely as UNVERIFIED evidence for a future allowed
        # calibration and must never gain an enforced entry silently.
        self.assertEqual(set(_COMPARE.EXPECTED_TERMINAL),
                         {("smoke", "b"), ("smoke", "c")})
        self.assertEqual(
            set(_COMPARE.EXPECTED_TERMINAL_UNVERIFIED),
            {("full", "b"), ("full", "c")})
        self.assertEqual(_COMPARE.UNVERIFIED_MODES, frozenset({"full"}))

    def test_healed_partial_fails(self):
        # A silently healed PARTIAL (COMPLETE with no causes) fails
        # naming completeness: heals update the pin with evidence,
        # never slip through.
        observed = {"evidence": pinned_evidence("smoke", "c")}
        evidence = observed["evidence"]
        evidence["completeness"] = "COMPLETE"
        evidence["verdict_detail"] = "clean_proven"
        for entry in evidence["gap_classes"].values():
            entry["causes"] = []
        evidence["skipped"] = []
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "c")
        self.assertFalse(ok, detail)
        self.assertIn("completeness", detail)

    def test_new_cause_fails_naming_the_class(self):
        observed = {"evidence": pinned_evidence("smoke", "c")}
        observed["evidence"]["gap_classes"]["observation"][
            "causes"].append("zzz_new_cause")
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "c")
        self.assertFalse(ok, detail)
        self.assertIn("gap_classes.observation.causes", detail)
        self.assertIn("zzz_new_cause", detail)

    def test_dropped_cause_fails(self):
        observed = {"evidence": pinned_evidence("smoke", "b")}
        observed["evidence"]["gap_classes"]["attribution"]["causes"] = []
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "b")
        self.assertFalse(ok, detail)
        self.assertIn("gap_classes.attribution.causes", detail)

    def test_detail_drift_fails(self):
        observed = {"evidence": pinned_evidence("smoke", "c")}
        observed["evidence"]["verdict_detail"] = "attribution_only"
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "c")
        self.assertFalse(ok, detail)
        self.assertIn("verdict_detail", detail)

    def test_smoke_skipped_multiplicity_is_exact(self):
        observed = {"evidence": pinned_evidence("smoke", "c")}
        observed["evidence"]["skipped"].append(
            {"name": "discovery subject",
             "reason": "discovery unavailable"})
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "c")
        self.assertFalse(ok, detail)
        self.assertIn("skipped rows", detail)

    def test_smoke_new_skip_kind_fails(self):
        observed = {"evidence": pinned_evidence("smoke", "c")}
        observed["evidence"]["skipped"].append(
            {"name": "live discovery refresh", "reason": "zzz_exit_row"})
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "c")
        self.assertFalse(ok, detail)
        self.assertIn("skipped rows", detail)

    def test_full_mode_values_are_not_compared(self):
        # UNVERIFIED: drifted completeness, detail, causes and skip
        # kinds all pass in full mode; the detail says so. (No allowed
        # full-mode calibration artifact exists; see the record
        # comment in the compare script.)
        observed = {"evidence": pinned_evidence("full", "c")}
        evidence = observed["evidence"]
        evidence["completeness"] = "COMPLETE"
        evidence["verdict_detail"] = "clean_proven"
        evidence["gap_classes"]["observation"]["causes"].append(
            "zzz_new_cause")
        evidence["skipped"].append(
            {"name": "live discovery refresh", "reason": "zzz_exit_row"})
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "full", "c")
        self.assertTrue(ok, detail)
        self.assertIn("UNVERIFIED", detail)

    def test_full_mode_malformed_shapes_still_refuse(self):
        # Shape enforcement stays on in full mode: only value
        # comparison is unverified.
        observed = {"evidence": pinned_evidence("full", "b")}
        observed["evidence"]["gap_classes"] = []
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "full", "b")
        self.assertFalse(ok, detail)
        self.assertIn("gap_classes is not an object", detail)
        observed = {"evidence": pinned_evidence("full", "b")}
        observed["evidence"]["completeness"] = "MAYBE"
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "full", "b")
        self.assertFalse(ok, detail)
        self.assertIn("completeness is not a verdict", detail)
        observed = {"evidence": pinned_evidence("full", "b")}
        observed["evidence"]["verdict_detail"] = "zzz_bogus"
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "full", "b")
        self.assertFalse(ok, detail)
        self.assertIn("verdict_detail is not a detail", detail)

    def test_malformed_evidence_refuses(self):
        cases = [
            ({"evidence": []}, "evidence is not an object"),
            ({"evidence": dict(pinned_evidence("smoke", "c"),
                               gap_classes=[])},
             "gap_classes is not an object"),
            ({"evidence": dict(pinned_evidence("smoke", "c"),
                               skipped={})},
             "skipped is not an array"),
        ]
        for doc, want in cases:
            with self.subTest(doc=doc):
                ok, detail = _COMPARE.terminal_verdict_check(
                    doc, "smoke", "c")
                self.assertFalse(ok, detail)
                self.assertIn(want, detail)
        broken = {"evidence": pinned_evidence("smoke", "c")}
        broken["evidence"]["gap_classes"]["observation"] = {}
        ok, detail = _COMPARE.terminal_verdict_check(
            broken, "smoke", "c")
        self.assertFalse(ok, detail)
        self.assertIn("gap_classes.observation.causes", detail)
        broken = {"evidence": pinned_evidence("smoke", "c")}
        broken["evidence"]["skipped"] = [{"name": "x"}]
        ok, detail = _COMPARE.terminal_verdict_check(
            broken, "smoke", "c")
        self.assertFalse(ok, detail)
        self.assertIn("skipped row lacks string name/reason", detail)
        for mode, leg in (("smoke", "c"), ("full", "b")):
            with self.subTest(mode=mode, leg=leg):
                broken = {"evidence": pinned_evidence(mode, leg)}
                broken["evidence"]["gap_classes"][
                    "observation"]["causes"].append(7)
                ok, detail = _COMPARE.terminal_verdict_check(
                    broken, mode, leg)
                self.assertFalse(ok, detail)
                self.assertIn("has a non-string cause", detail)


class ExitRescanSkippedTests(unittest.TestCase):
    """Proven exit-rescan rows are allowed 0..N; the rest stays exact."""

    def with_rows(self, *reasons):
        observed = {"evidence": pinned_evidence("smoke", "c")}
        observed["evidence"]["skipped"].extend(
            {"name": "discovery subject", "reason": reason}
            for reason in reasons)
        return observed

    def test_zero_exit_rescan_rows_pass(self):
        observed = {"evidence": pinned_evidence("smoke", "c")}
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "c")
        self.assertTrue(ok, detail)

    def test_one_exit_rescan_row_passes(self):
        observed = self.with_rows(_COMPARE.EXIT_RESCAN_REASON)
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "c")
        self.assertTrue(ok, detail)

    def test_three_exit_rescan_rows_pass(self):
        observed = self.with_rows(*[_COMPARE.EXIT_RESCAN_REASON] * 3)
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "c")
        self.assertTrue(ok, detail)

    def test_unproven_exit_rescan_row_fails(self):
        observed = self.with_rows(_COMPARE.EXIT_RESCAN_UNPROVEN_REASON)
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "c")
        self.assertFalse(ok, detail)
        self.assertIn("unproven exit-rescan row present", detail)

    def test_extra_unrelated_row_still_fails(self):
        observed = self.with_rows(
            _COMPARE.EXIT_RESCAN_REASON, "zzz_unrelated")
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "c")
        self.assertFalse(ok, detail)
        self.assertIn("skipped rows", detail)


class BothDirectionsEndToEndTests(unittest.TestCase):
    """The oracle rows through the real entry point, both directions."""

    @staticmethod
    def write_cell(tmp, functions_b, functions_c, evidence_b=None,
                   evidence_c=None, traced_calls=3):
        tmp = Path(tmp)
        write_results(tmp / "results-a.json", base_units())
        # Leg-b counters mirror the leg-b rows (all-OK returns), so
        # the counter-equality row passes on healthy fixtures and
        # follows cross-side agreement on the intentionally skewed
        # ones; tests that need exact counter fixtures overwrite
        # results-b afterwards (CounterEqualityEndToEndTests).
        mirror = {}
        for row in functions_b:
            calls = row["calls"]
            if not _COMPARE.is_exact_count(calls):
                # Intentionally malformed fixtures (the helper must
                # refuse them): the mirrored counters are unread.
                calls = 0
            for name in row["names"]:
                total = mirror.get(name, (0, {}))[0] + calls
                mirror[name] = (total, {0: total})
        write_counter_results(
            tmp / "results-b.json", base_units(),
            call_counters_doc(
                {"/usr/lib64/pkcs11/libsofthsm2.so": {"test": mirror}}))
        write_results(tmp / "results-c.json", base_units())
        entries = [{"fn": "C_GetSlotList", "rv": 0}] * traced_calls
        for name in ("report-a.jsonl", "report-b.jsonl",
                     "report-c.jsonl"):
            record = teardown_trace_record(
                "testcases/test_slot.py::test_x", entries)
            (tmp / name).write_text(json.dumps(record) + "\n",
                                    encoding="utf-8")
        observed_b = {"schema": "p11scope/observed-profile/v3",
                      "functions": functions_b,
                      "evidence": evidence_b or pinned_evidence(
                          "smoke", "b")}
        observed_c = {"schema": "p11scope/observed-profile/v3",
                      "functions": functions_c,
                      "evidence": evidence_c or pinned_evidence(
                          "smoke", "c")}
        (tmp / "observed-b.json").write_text(json.dumps(observed_b),
                                             encoding="utf-8")
        (tmp / "observed-c.json").write_text(json.dumps(observed_c),
                                             encoding="utf-8")
        return tmp

    @staticmethod
    def run_cell(tmp, mode="smoke", expect_rows=True):
        out_results = tmp / "results.jsonl"
        out_summary = tmp / "summary.txt"
        result = subprocess.run(
            [sys.executable, "-I", str(HELPER), "--mode", mode,
             "--results-a", str(tmp / "results-a.json"),
             "--report-a", str(tmp / "report-a.jsonl"),
             "--exit-a", "0", "--wall-a", "1.0",
             "--results-b", str(tmp / "results-b.json"),
             "--report-b", str(tmp / "report-b.jsonl"),
             "--exit-b", "0", "--wall-b", "1.0",
             "--observed-b", str(tmp / "observed-b.json"),
             "--results-c", str(tmp / "results-c.json"),
             "--report-c", str(tmp / "report-c.jsonl"),
             "--exit-c", "0", "--wall-c", "1.0",
             "--observed-c", str(tmp / "observed-c.json"),
             "--floor", "1.0",
             "--out-results", str(out_results),
             "--out-summary", str(out_summary)],
            capture_output=True, text=True, timeout=60)
        rows = {}
        if expect_rows:
            for line in out_results.read_text(
                    encoding="utf-8").splitlines():
                if line.strip():
                    row = json.loads(line)
                    rows[row["cell"]] = row
        return result, rows

    def _malformed_count_cases(self, field, make_rows):
        bad_values = [("string", "3"), ("bool", True),
                      ("float", 3.5), ("negative", -1)]
        for label, bad in bad_values:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as tmp:
                    cell = self.write_cell(tmp, *make_rows(bad))
                    result, _ = self.run_cell(cell, expect_rows=False)
                self.assertEqual(result.returncode, 2,
                                 result.stdout + result.stderr)
                self.assertIn("not an exact integer", result.stderr)
                if field == "calls":
                    self.assertIn("calls is not", result.stderr)
                else:
                    self.assertIn("rv_counts", result.stderr)

    def test_malformed_calls_refuse_typed_end_to_end(self):
        # String, bool, float and negative calls each refuse as a
        # typed harness error naming the field, never coerce or pass.
        rv = "0x0000000000000000"
        self._malformed_count_cases(
            "calls",
            lambda bad: ([function_row(["C_GetSlotList"], bad, {rv: 3})],
                         [function_row(["C_GetSlotList"], bad, {rv: 3})]))

    def test_malformed_rv_counts_refuse_typed_end_to_end(self):
        # String, bool, float and negative rv counts each refuse as a
        # typed harness error naming the field, never coerce or pass.
        rv = "0x0000000000000000"
        self._malformed_count_cases(
            "rv",
            lambda bad: ([function_row(["C_GetSlotList"], 3, {rv: bad})],
                         [function_row(["C_GetSlotList"], 3, {rv: bad})]))

    def test_exact_cells_pass_all_rows(self):
        rv = "0x0000000000000000"
        rows = [function_row(["C_GetSlotList"], 3, {rv: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows)
            result, rows = self.run_cell(cell)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)
        for name in ("pkcs11-check-identical-results",
                     "pkcs11-check-observer-clean",
                     "pkcs11-check-manifest-exact",
                     "pkcs11-check-default-coverage"):
            self.assertTrue(rows[name]["pass"], rows[name]["detail"])
        self.assertIn("overcount=0",
                      rows["pkcs11-check-manifest-exact"]["detail"])
        self.assertIn("verdict=True",
                      rows["pkcs11-check-manifest-exact"]["detail"])

    def test_manifest_overcount_fails_end_to_end(self):
        rv = "0x0000000000000000"
        rows_b = [function_row(["C_GetSlotList"], 3, {rv: 3})]
        rows_c = [function_row(["C_GetSlotList"], 3, {rv: 6})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows_b, rows_c)
            result, rows = self.run_cell(cell)
        self.assertEqual(result.returncode, 1,
                         result.stdout + result.stderr)
        row = rows["pkcs11-check-manifest-exact"]
        self.assertFalse(row["pass"], row["detail"])
        self.assertIn("overcount=2", row["detail"])
        self.assertIn("alias total 3 < captured 6", row["detail"])
        self.assertIn("captured total 6", row["detail"])

    def test_manifest_non_oracle_overcount_fails_end_to_end(self):
        # The oracle traces only C_GetSlotList; the untraced C_Encrypt
        # row double-counts returns (6 over a 3-call total) and must
        # still fail the manifest row end to end.
        rv = "0x0000000000000000"
        rows_b = [function_row(["C_GetSlotList"], 3, {rv: 3})]
        rows_c = [function_row(["C_GetSlotList"], 3, {rv: 3}),
                  function_row(["C_Encrypt"], 3, {rv: 6})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows_b, rows_c)
            result, rows = self.run_cell(cell)
        self.assertEqual(result.returncode, 1,
                         result.stdout + result.stderr)
        row = rows["pkcs11-check-manifest-exact"]
        self.assertFalse(row["pass"], row["detail"])
        self.assertIn("overcount=2", row["detail"])
        self.assertIn("C_Encrypt", row["detail"])
        self.assertIn("alias total 3 < captured 6", row["detail"])

    def test_manifest_split_bucket_overcount_fails_end_to_end(self):
        # Each rv bucket sits exactly at the alias total, but the
        # function total across buckets exceeds it: the manifest row
        # fails on the aggregate alone.
        rv0 = "0x0000000000000000"
        rv1 = "0x0000000000000001"
        rows_b = [function_row(["C_GetSlotList"], 3, {rv0: 3})]
        rows_c = [function_row(["C_GetSlotList"], 3, {rv0: 3, rv1: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows_b, rows_c)
            result, rows = self.run_cell(cell)
        self.assertEqual(result.returncode, 1,
                         result.stdout + result.stderr)
        row = rows["pkcs11-check-manifest-exact"]
        self.assertFalse(row["pass"], row["detail"])
        self.assertIn("overcount=1", row["detail"])
        self.assertIn("C_GetSlotList (all rv)", row["detail"])
        self.assertIn("captured total 6", row["detail"])

    def test_manifest_verdict_drift_fails_end_to_end(self):
        rv = "0x0000000000000000"
        rows = [function_row(["C_GetSlotList"], 3, {rv: 3})]
        evidence_c = pinned_evidence("smoke", "c")
        evidence_c["gap_classes"]["observation"]["causes"].append(
            "zzz_new_cause")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result, rows = self.run_cell(cell)
        self.assertEqual(result.returncode, 1,
                         result.stdout + result.stderr)
        row = rows["pkcs11-check-manifest-exact"]
        self.assertFalse(row["pass"], row["detail"])
        self.assertIn("verdict=False", row["detail"])
        self.assertIn("terminal:", row["detail"])

    def test_default_overcount_fails_end_to_end(self):
        rv = "0x0000000000000000"
        rows_b = [function_row(["C_GetSlotList"], 3, {rv: 6})]
        rows_c = [function_row(["C_GetSlotList"], 3, {rv: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows_b, rows_c)
            result, rows = self.run_cell(cell)
        self.assertEqual(result.returncode, 1,
                         result.stdout + result.stderr)
        row = rows["pkcs11-check-default-coverage"]
        self.assertFalse(row["pass"], row["detail"])
        self.assertIn("overcount=2", row["detail"])
        self.assertIn("alias total 3 < captured 6", row["detail"])
        manifest = rows["pkcs11-check-manifest-exact"]
        self.assertTrue(manifest["pass"], manifest["detail"])

    def test_default_split_bucket_overcount_fails_end_to_end(self):
        # Same split-bucket aggregate on the default leg: buckets at
        # the alias total, function total above it.
        rv0 = "0x0000000000000000"
        rv1 = "0x0000000000000001"
        rows_b = [function_row(["C_GetSlotList"], 3, {rv0: 3, rv1: 3})]
        rows_c = [function_row(["C_GetSlotList"], 3, {rv0: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows_b, rows_c)
            result, rows = self.run_cell(cell)
        self.assertEqual(result.returncode, 1,
                         result.stdout + result.stderr)
        row = rows["pkcs11-check-default-coverage"]
        self.assertFalse(row["pass"], row["detail"])
        self.assertIn("overcount=1", row["detail"])
        self.assertIn("C_GetSlotList (all rv)", row["detail"])
        self.assertIn("captured total 6", row["detail"])
        manifest = rows["pkcs11-check-manifest-exact"]
        self.assertTrue(manifest["pass"], manifest["detail"])

    def test_default_verdict_drift_fails_end_to_end(self):
        rv = "0x0000000000000000"
        rows = [function_row(["C_GetSlotList"], 3, {rv: 3})]
        evidence_b = pinned_evidence("smoke", "b")
        evidence_b["gap_classes"]["observation"]["causes"].append(
            "zzz_new_cause")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_b=evidence_b)
            result, rows = self.run_cell(cell)
        self.assertEqual(result.returncode, 1,
                         result.stdout + result.stderr)
        row = rows["pkcs11-check-default-coverage"]
        self.assertFalse(row["pass"], row["detail"])
        self.assertIn("verdict=False", row["detail"])
        self.assertIn("terminal:", row["detail"])

    def test_empty_oracle_fails_vacuous_end_to_end(self):
        # No traced calls on either leg is a qualified vacuous
        # failure on both oracle rows, never a pass.
        rv = "0x0000000000000000"
        rows = [function_row(["C_GetSlotList"], 3, {rv: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows, traced_calls=0)
            result, rows = self.run_cell(cell)
        self.assertEqual(result.returncode, 1,
                         result.stdout + result.stderr)
        for name in ("pkcs11-check-manifest-exact",
                     "pkcs11-check-default-coverage"):
            self.assertFalse(rows[name]["pass"], rows[name]["detail"])
            self.assertIn("vacuous", rows[name]["detail"])

    def test_full_mode_does_not_gate_the_verdict_end_to_end(self):
        # UNVERIFIED: even a drifted full-mode verdict passes the
        # gate end to end, with the marker in the row detail.
        rv = "0x0000000000000000"
        rows = [function_row(["C_GetSlotList"], 3, {rv: 3})]
        evidence_c = pinned_evidence("full", "c")
        evidence_c["gap_classes"]["observation"]["causes"].append(
            "zzz_new_cause")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result, rows = self.run_cell(cell, mode="full")
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)
        row = rows["pkcs11-check-manifest-exact"]
        self.assertTrue(row["pass"], row["detail"])
        self.assertIn("UNVERIFIED", row["detail"])


class ExactCoverageTests(unittest.TestCase):
    """Owner ruling 2026-11-15: no percentage floors; leg (b) is exact."""

    def test_the_cell_pins_exact_default_coverage(self):
        text = SCRIPT.read_text(encoding="utf-8")
        floors = re.findall(r"^FLOOR=(\S+)$", text, flags=re.MULTILINE)
        self.assertEqual(floors, ["1.0"], "leg (b) must observe every oracle call")
        self.assertNotIn("FLOOR=0.", text)


class JudgedTerminalRecordsTests(unittest.TestCase):
    """The verdict gate and the failure records judge one extraction."""

    def test_records_carry_the_judged_shapes(self):
        evidence = pinned_evidence("smoke", "c")
        records = _COMPARE.judged_terminal_records({"evidence": evidence})
        self.assertEqual(records, {
            "completeness": "PARTIAL",
            "verdict_detail": "concrete_gap",
            "semantic_capture_failures": 0,
            "pause": "sigstop",
            "pause_attempts": 6,
            "pause_confirmed": 6,
            "pause_partial": 0,
            "pause_unavailable": 0,
            "unprotected_live_windows": None,
            "loader_hits": None,
            "loader_benign_hits": None,
            "gap_causes": {
                "observation": ["loader_discovery", "pid_descendant_gaps",
                                "skipped"],
                "attribution": ["discovery_uncorroborated"],
                "semantics": [],
            },
            "skipped": [{"name": "discovery subject",
                         "reason": "discovery unavailable"},
                        {"name": "discovery subject",
                         "reason": "discovery unavailable"}],
            "malformed": None,
        })

    def test_malformed_evidence_yields_partial_records_plus_refusal(self):
        evidence = pinned_evidence("smoke", "c")
        evidence["gap_classes"]["semantics"]["causes"] = "not-a-list"
        records = _COMPARE.judged_terminal_records({"evidence": evidence})
        self.assertEqual(
            records["malformed"],
            "gap_classes.semantics.causes is not an array")
        self.assertEqual(records["completeness"], "PARTIAL")
        self.assertIsNone(records["gap_causes"]["semantics"])
        ok, detail = _COMPARE.terminal_verdict_check(
            {"evidence": evidence}, "smoke", "c")
        self.assertFalse(ok)
        self.assertEqual(detail, records["malformed"])

    def test_missing_counter_is_malformed(self):
        # The gate consults the counter, so a smoke verdict without
        # one refuses (fail closed); full mode still shape-checks.
        evidence = pinned_evidence("smoke", "c")
        del evidence["semantic_capture_failures"]
        records = _COMPARE.judged_terminal_records({"evidence": evidence})
        self.assertEqual(
            records["malformed"],
            "evidence.semantic_capture_failures is not a count")
        self.assertIsNone(records["semantic_capture_failures"])
        ok, detail = _COMPARE.terminal_verdict_check(
            {"evidence": evidence}, "smoke", "c")
        self.assertFalse(ok)
        self.assertEqual(detail, records["malformed"])


class TransientVerdictTests(unittest.TestCase):
    """The verdict gate judges the real invariant, not absolute absence.

    Measured on this lane: a transient single-detail loss recurs with
    recall exact, every table identical and the counter exactly 1
    (9 of 60 leg-C hunts), while the positive increment path behind
    it is not yet identified. The gate accepts exactly that shape --
    semantics causes ["semantic_capture_failures"] with
    evidence.semantic_capture_failures == 1 and everything else
    pinned -- and refuses every other drift, including a present cause
    with any other count and a nonzero count with no cause. The
    accept is provisional pending an owner-level mechanism.
    """

    maxDiff = 6000
    RV = "0x0000000000000000"

    def write_cell(self, tmp, functions_b, functions_c, evidence_b=None,
                   evidence_c=None, entries=None):
        tmp = Path(tmp)
        write_results(tmp / "results-a.json", base_units())
        write_counter_results(tmp / "results-b.json", base_units(),
                              mirror_counters(functions_b))
        write_results(tmp / "results-c.json", base_units())
        if entries is None:
            entries = [{"fn": "C_GetSlotList", "rv": 0}] * 3
        for name in ("report-a.jsonl", "report-b.jsonl",
                     "report-c.jsonl"):
            record = teardown_trace_record(
                "testcases/test_slot.py::test_x", entries)
            (tmp / name).write_text(json.dumps(record) + "\n",
                                    encoding="utf-8")
        observed_b = {"schema": "p11scope/observed-profile/v3",
                      "functions": functions_b,
                      "evidence": evidence_b or pinned_evidence(
                          "smoke", "b")}
        observed_c = {"schema": "p11scope/observed-profile/v3",
                      "functions": functions_c,
                      "evidence": evidence_c or pinned_evidence(
                          "smoke", "c")}
        (tmp / "observed-b.json").write_text(json.dumps(observed_b),
                                             encoding="utf-8")
        (tmp / "observed-c.json").write_text(json.dumps(observed_c),
                                             encoding="utf-8")
        return tmp

    def run_compare(self, tmp, mode="smoke"):
        result = subprocess.run(
            [sys.executable, "-I", str(HELPER), "--mode", mode,
             "--results-a", str(tmp / "results-a.json"),
             "--report-a", str(tmp / "report-a.jsonl"),
             "--exit-a", "0", "--wall-a", "1.0",
             "--results-b", str(tmp / "results-b.json"),
             "--report-b", str(tmp / "report-b.jsonl"),
             "--exit-b", "0", "--wall-b", "1.0",
             "--observed-b", str(tmp / "observed-b.json"),
             "--results-c", str(tmp / "results-c.json"),
             "--report-c", str(tmp / "report-c.jsonl"),
             "--exit-c", "0", "--wall-c", "1.0",
             "--observed-c", str(tmp / "observed-c.json"),
             "--floor", "1.0",
             "--out-results", str(tmp / "results.jsonl"),
             "--out-summary", str(tmp / "summary.txt")],
            capture_output=True, text=True, timeout=60)
        return result

    def rows(self, tmp):
        return [json.loads(line) for line in
                (tmp / "results.jsonl").read_text(encoding="utf-8").splitlines()]

    def manifest_row(self, tmp):
        return next(row for row in self.rows(tmp)
                    if row["cell"] == "pkcs11-check-manifest-exact")

    def test_single_detail_transient_is_accepted_and_named(self):
        # The 0.8.0 main-push shape, now judged by the real invariant:
        # every call exact, everything pinned, one transient detail
        # loss honestly counted. Passes, and the detail names the
        # accepted transient (it must never pass silently).
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = pinned_evidence("smoke", "c")
        evidence_c["gap_classes"]["semantics"]["causes"] = [
            "semantic_capture_failures"]
        evidence_c["semantic_capture_failures"] = 1
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            detail = self.manifest_row(cell)["detail"]
            self.assertIn("accepted single-detail transient", detail)
            self.assertIn("semantic_capture_failures", detail)
            self.assertFalse((cell / "failure-records.json").exists())

    def test_two_detail_losses_are_refused(self):
        # The allowance bounds the transient to exactly one honestly
        # counted loss: two is uncharacterized and fails.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = pinned_evidence("smoke", "c")
        evidence_c["gap_classes"]["semantics"]["causes"] = [
            "semantic_capture_failures"]
        evidence_c["semantic_capture_failures"] = 2
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            self.assertIn("semantic_capture_failures",
                          self.manifest_row(cell)["detail"])

    def test_cause_without_count_is_refused(self):
        # Cause present but counter 0 contradicts the producer
        # (cause iff counter > 0): refused.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = pinned_evidence("smoke", "c")
        evidence_c["gap_classes"]["semantics"]["causes"] = [
            "semantic_capture_failures"]
        evidence_c["semantic_capture_failures"] = 0
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)

    def test_count_without_cause_is_refused(self):
        # The tightening: a nonzero count with no cause contradicts
        # the producer and fails, even though the pinned causes match.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = pinned_evidence("smoke", "c")
        evidence_c["semantic_capture_failures"] = 1
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)

    def test_transient_plus_observation_drift_is_refused(self):
        # The allowance covers exactly the transient: any second
        # drift still fails.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = pinned_evidence("smoke", "c")
        evidence_c["gap_classes"]["semantics"]["causes"] = [
            "semantic_capture_failures"]
        evidence_c["semantic_capture_failures"] = 1
        evidence_c["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            self.assertIn("pause_partial",
                          self.manifest_row(cell)["detail"])

    def test_transient_plus_skipped_drift_is_refused(self):
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = pinned_evidence("smoke", "c")
        evidence_c["gap_classes"]["semantics"]["causes"] = [
            "semantic_capture_failures"]
        evidence_c["semantic_capture_failures"] = 1
        evidence_c["skipped"].append(
            {"name": "discovery subject", "reason": "zzz"})
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)

    def test_transient_with_missed_call_is_refused(self):
        # Recall still gates: the transient allowance never excuses
        # a missed oracle call.
        rows_b = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        rows_c = [function_row(["C_GetSlotList"], 3, {})]
        evidence_c = pinned_evidence("smoke", "c")
        evidence_c["gap_classes"]["semantics"]["causes"] = [
            "semantic_capture_failures"]
        evidence_c["semantic_capture_failures"] = 1
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows_b, rows_c,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            self.assertIn("mismatches=2",
                          self.manifest_row(cell)["detail"])

    def test_coverage_leg_accepts_the_same_transient(self):
        # Both observed legs judge the same invariant.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_b = pinned_evidence("smoke", "b")
        evidence_b["gap_classes"]["semantics"]["causes"] = [
            "semantic_capture_failures"]
        evidence_b["semantic_capture_failures"] = 1
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_b=evidence_b)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            coverage = next(row for row in self.rows(cell)
                            if row["cell"] ==
                            "pkcs11-check-default-coverage")
            self.assertIn("accepted single-detail transient",
                          coverage["detail"])

    @staticmethod
    def pause_fields(evidence, pause="partial", attempts=6, confirmed=5,
                     partial=1, unavailable=0):
        evidence["pause"] = pause
        evidence["pause_attempts"] = attempts
        evidence["pause_confirmed"] = confirmed
        evidence["pause_partial"] = partial
        evidence["pause_unavailable"] = unavailable
        return evidence

    def test_pause_partial_is_accepted_and_named(self):
        # The integrate-r5 shape: one stop unconfirmed (attempts 6,
        # confirmed 5, partial 1) held by the member-stop backstop,
        # recall exact. Passes, and the detail names the accept.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = self.pause_fields(pinned_evidence("smoke", "c"))
        evidence_c["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            detail = self.manifest_row(cell)["detail"]
            self.assertIn("accepted pause_partial", detail)
            self.assertIn("partial=1", detail)
            self.assertFalse((cell / "failure-records.json").exists())

    def test_pause_and_transient_accept_together(self):
        # The two characterized drifts compose: both named, neither
        # widens the other.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = self.pause_fields(pinned_evidence("smoke", "c"))
        evidence_c["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        evidence_c["gap_classes"]["semantics"]["causes"] = [
            "semantic_capture_failures"]
        evidence_c["semantic_capture_failures"] = 1
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            detail = self.manifest_row(cell)["detail"]
            self.assertIn("accepted pause_partial", detail)
            self.assertIn("accepted single-detail transient", detail)

    def test_pause_partial_with_missed_call_is_refused(self):
        # Recall still gates: the pause allowance never excuses a
        # missed oracle call.
        rows_b = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        rows_c = [function_row(["C_GetSlotList"], 3, {})]
        evidence_c = self.pause_fields(pinned_evidence("smoke", "c"))
        evidence_c["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows_b, rows_c,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            self.assertIn("mismatches=2",
                          self.manifest_row(cell)["detail"])

    def test_pause_partial_cause_without_lattice_is_refused(self):
        # The cause alone proves nothing: without the typed pause
        # record (partial state, counters) the drift refuses.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = pinned_evidence("smoke", "c")
        for name in ("pause", "pause_attempts", "pause_confirmed",
                     "pause_partial", "pause_unavailable"):
            del evidence_c[name]
        evidence_c["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            self.assertIn("pause fields are missing",
                          self.manifest_row(cell)["detail"])

    def test_pause_partial_counter_without_cause_is_refused(self):
        # Cause iff counter: a partial pause honestly counted but
        # naming no cause contradicts the producer and fails.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = self.pause_fields(pinned_evidence("smoke", "c"))
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            self.assertIn("pause_partial",
                          self.manifest_row(cell)["detail"])

    def test_pause_partial_wrong_state_is_refused(self):
        # State sigstop with a partial counter contradicts the
        # producer's lattice and refuses.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = self.pause_fields(pinned_evidence("smoke", "c"),
                                        pause="sigstop")
        evidence_c["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)

    def test_pause_partial_counter_drift_is_refused(self):
        # Counters that do not add up (attempts 7 != 5+1+0) refuse:
        # the accept needs the exact lattice arithmetic.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = self.pause_fields(pinned_evidence("smoke", "c"),
                                        attempts=7)
        evidence_c["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)

    def test_incomplete_pause_record_is_malformed(self):
        # Partial pause evidence (four of five fields) refuses as
        # malformed instead of silently dropping the missing field.
        evidence = pinned_evidence("smoke", "c")
        self.pause_fields(evidence)
        del evidence["pause_unavailable"]
        records = _COMPARE.judged_terminal_records({"evidence": evidence})
        self.assertEqual(records["malformed"],
                         "evidence pause fields are incomplete")
        ok, detail = _COMPARE.terminal_verdict_check(
            {"evidence": evidence}, "smoke", "c")
        self.assertFalse(ok)
        self.assertEqual(detail, records["malformed"])

    def test_missing_all_pause_fields_is_malformed(self):
        # Shipped v3 evidence always carries all five pause fields
        # (render asserts the live-evidence set), so their absence is
        # malformed in every mode, never a tolerated empty record.
        for mode, leg in (("smoke", "c"), ("full", "c")):
            with self.subTest(mode=mode):
                evidence = pinned_evidence(mode, leg)
                for name in ("pause", "pause_attempts", "pause_confirmed",
                             "pause_partial", "pause_unavailable"):
                    del evidence[name]
                records = _COMPARE.judged_terminal_records(
                    {"evidence": evidence})
                self.assertEqual(records["malformed"],
                                 "evidence pause fields are missing")
                ok, detail = _COMPARE.terminal_verdict_check(
                    {"evidence": evidence}, mode, leg)
                self.assertFalse(ok)
                self.assertEqual(detail, records["malformed"])

    def test_unknown_pause_state_is_malformed(self):
        # The state enum is judged at extraction: a bogus state is
        # malformed there, not merely refused later by the lattice.
        evidence = pinned_evidence("smoke", "c")
        self.pause_fields(evidence, pause="bogus", attempts=6,
                          confirmed=6, partial=0, unavailable=0)
        records = _COMPARE.judged_terminal_records({"evidence": evidence})
        self.assertEqual(records["malformed"],
                         "evidence.pause is not a pause state")
        ok, _detail = _COMPARE.terminal_verdict_check(
            {"evidence": evidence}, "smoke", "c")
        self.assertFalse(ok)

    def test_pause_counter_types_are_malformed(self):
        # Each counter must be a genuine count: bools (an int
        # subclass), strings and negatives are malformed per field.
        cases = (("pause_attempts", "6"), ("pause_confirmed", True),
                 ("pause_partial", "1"), ("pause_unavailable", -1))
        for name, bad in cases:
            with self.subTest(field=name):
                evidence = pinned_evidence("smoke", "c")
                self.pause_fields(evidence, pause="sigstop",
                                  attempts=6, confirmed=6,
                                  partial=0, unavailable=0)
                evidence[name] = bad
                records = _COMPARE.judged_terminal_records(
                    {"evidence": evidence})
                self.assertEqual(records["malformed"],
                                 f"evidence.{name} is not a count")

    def test_pause_partial_zero_counter_with_cause_is_refused(self):
        # The surviving-mutant shape: state partial only because one
        # attempt was unavailable (6 == 5+0+1), partial counter 0,
        # yet the pause_partial cause is named. Cause without its
        # counter contradicts the producer and refuses.
        evidence_c = self.pause_fields(
            pinned_evidence("smoke", "c"), attempts=6, confirmed=5,
            partial=0, unavailable=1)
        evidence_c["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        records = _COMPARE.judged_terminal_records(
            {"evidence": evidence_c})
        want_obs = sorted(_COMPARE.EXPECTED_TERMINAL[("smoke", "c")][2]
                          ["observation"])
        self.assertFalse(_COMPARE.accepted_pause_partial(
            want_obs, records["gap_causes"]["observation"], records))
        ok, detail = _COMPARE.terminal_verdict_check(
            {"evidence": evidence_c}, "smoke", "c")
        self.assertFalse(ok)
        self.assertIn("pause_partial", detail)

    def test_pause_unavailable_counter_without_cause_is_refused(self):
        # Cause iff counter holds for pause_unavailable too: an
        # unavailable counter under the exact pinned causes refuses.
        evidence_c = self.pause_fields(
            pinned_evidence("smoke", "c"), attempts=6, confirmed=5,
            partial=0, unavailable=1)
        ok, detail = _COMPARE.terminal_verdict_check(
            {"evidence": evidence_c}, "smoke", "c")
        self.assertFalse(ok)
        self.assertIn("pause_unavailable", detail)

    def test_pause_unavailable_cause_without_counter_is_refused(self):
        # And the other direction: the cause with a zero counter.
        evidence_c = pinned_evidence("smoke", "c")
        evidence_c["gap_classes"]["observation"]["causes"].append(
            "pause_unavailable")
        ok, detail = _COMPARE.terminal_verdict_check(
            {"evidence": evidence_c}, "smoke", "c")
        self.assertFalse(ok)
        self.assertIn("pause_unavailable", detail)

    def test_pause_partial_with_unavailable_is_refused(self):
        # The accepted drift is a partial pause with no unavailable
        # attempt: mixed counters refuse even with both causes named,
        # and with only the partial cause (the unavailable counter
        # then also lacks its cause).
        for extra in (("pause_partial",),
                      ("pause_partial", "pause_unavailable")):
            with self.subTest(extra=extra):
                evidence_c = self.pause_fields(
                    pinned_evidence("smoke", "c"), attempts=6,
                    confirmed=4, partial=1, unavailable=1)
                evidence_c["gap_classes"]["observation"]["causes"].extend(
                    extra)
                ok, _detail = _COMPARE.terminal_verdict_check(
                    {"evidence": evidence_c}, "smoke", "c")
                self.assertFalse(ok)

    def test_pause_partial_count_two_is_accepted(self):
        # Any positive partial count is the invariant (timing-held
        # stops vary under host load; recall gates separately):
        # two held-only-by-backstop stops with exact recall pass.
        evidence_c = self.pause_fields(
            pinned_evidence("smoke", "c"), attempts=7, confirmed=5,
            partial=2, unavailable=0)
        evidence_c["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        ok, detail = _COMPARE.terminal_verdict_check(
            {"evidence": evidence_c}, "smoke", "c")
        self.assertTrue(ok, detail)
        self.assertIn("partial=2", detail)

    def test_pause_lattice_state_mismatch_with_exact_pin_is_refused(self):
        # Unique lattice killer: causes exactly match the pin and
        # both counters are zero (cause-iff holds), but the state
        # label contradicts the derivation (attempts>0 derives
        # sigstop, never none). Only the lattice check refuses.
        evidence_c = self.pause_fields(
            pinned_evidence("smoke", "c"), pause="none", attempts=6,
            confirmed=6, partial=0, unavailable=0)
        ok, detail = _COMPARE.terminal_verdict_check(
            {"evidence": evidence_c}, "smoke", "c")
        self.assertFalse(ok)
        self.assertIn("lattice", detail)

    def test_pause_lattice_sum_mismatch_with_exact_pin_is_refused(self):
        # Unique lattice killer for the arithmetic clause: the
        # state matches the derivation and causes match the pin,
        # but the counters do not add up (5 != 6).
        evidence_c = self.pause_fields(
            pinned_evidence("smoke", "c"), pause="sigstop", attempts=6,
            confirmed=5, partial=0, unavailable=0)
        ok, detail = _COMPARE.terminal_verdict_check(
            {"evidence": evidence_c}, "smoke", "c")
        self.assertFalse(ok)
        self.assertIn("lattice", detail)

    def test_full_mode_bad_pause_lattice_is_refused(self):
        # Full mode compares no values (UNVERIFIED), but an internally
        # contradictory lattice is a malformed shape, not a value:
        # sigstop with a partial counter refuses before the return.
        evidence = pinned_evidence("full", "c")
        self.pause_fields(evidence, pause="sigstop", attempts=6,
                          confirmed=5, partial=1, unavailable=0)
        ok, detail = _COMPARE.terminal_verdict_check(
            {"evidence": evidence}, "full", "c")
        self.assertFalse(ok)
        self.assertIn("lattice", detail)

    def test_accepted_pause_partial_predicate_clauses(self):
        # Each clause of the shared accept predicate, judged at its
        # own seam: the gate's lattice/cause-iff guards dominate
        # some of these on the terminal path, so the predicate is
        # also pinned directly (the leg printers share it).
        want_obs = sorted(_COMPARE.EXPECTED_TERMINAL[("smoke", "c")][2]
                          ["observation"])
        accept_obs = sorted(want_obs + ["pause_partial"])

        def records_for(**kwargs):
            evidence = self.pause_fields(
                pinned_evidence("smoke", "c"), **kwargs)
            return _COMPARE.judged_terminal_records(
                {"evidence": evidence})

        good = records_for(attempts=6, confirmed=5, partial=1,
                           unavailable=0)
        self.assertTrue(_COMPARE.accepted_pause_partial(
            want_obs, accept_obs, good))
        cases = {
            "malformed": dict(good, malformed="evidence pause fields "
                                "are missing"),
            "wrong-state": records_for(pause="sigstop", attempts=6,
                                       confirmed=5, partial=1,
                                       unavailable=0),
            "sum-drift": records_for(attempts=7, confirmed=5,
                                     partial=1, unavailable=0),
            "unavailable-positive": records_for(
                attempts=6, confirmed=4, partial=1, unavailable=1),
            "partial-zero": records_for(attempts=6, confirmed=5,
                                        partial=0, unavailable=1),
            # Isolates the partial>=1 clause alone: every other
            # clause passes (state partial, sum adds up, no
            # unavailable attempt, accept shape exact).
            "partial-zero-only": records_for(pause="partial",
                                             attempts=6, confirmed=6,
                                             partial=0, unavailable=0),
        }
        for name, records in cases.items():
            with self.subTest(case=name):
                self.assertFalse(_COMPARE.accepted_pause_partial(
                    want_obs, accept_obs, records))
        with self.subTest(case="extra-cause"):
            self.assertFalse(_COMPARE.accepted_pause_partial(
                want_obs, sorted(accept_obs + ["pause_unavailable"]),
                good))

    @classmethod
    def derived_window_evidence(cls, leg, hits=60, benign=59, windows=1,
                                loader=True):
        """A partial pause with its derived unprotected-window twin.

        The r14e CI shape (run 50037017809, leg b): pause partial
        18/17/1/0, loader hits 60 with 59 benign, one unprotected
        live window, both causes named.
        """
        evidence = cls.pause_fields(pinned_evidence("smoke", leg))
        evidence["gap_classes"]["observation"]["causes"] += [
            "pause_partial", "unprotected_live_windows"]
        evidence["unprotected_live_windows"] = windows
        if loader:
            evidence["loader_discovery"] = {
                "hits": hits, "benign_hits": benign,
                "state_read_failures": 0}
        return evidence

    def test_partial_pause_with_derived_window_is_accepted(self):
        # Healthy twin: proven pause lattice, a real (non-benign)
        # loader hit, exact recall and no overcount on the leg.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_b = self.derived_window_evidence("b")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_b=evidence_b)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            coverage = next(row for row in self.rows(cell)
                            if row["cell"] ==
                            "pkcs11-check-default-coverage")
            self.assertIn("accepted pause_partial", coverage["detail"])
            self.assertIn("accepted derived unprotected_live_windows",
                          coverage["detail"])

    def test_derived_window_needs_typed_counters(self):
        # The pair without the typed records refuses: no loader
        # counters, no real loader hit, or a zero window counter.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        cases = {
            "no-loader-counters": self.derived_window_evidence(
                "b", loader=False),
            "only-benign-hits": self.derived_window_evidence(
                "b", hits=59, benign=59),
            "zero-window-counter": self.derived_window_evidence(
                "b", windows=0),
        }
        for name, evidence_b in cases.items():
            with self.subTest(case=name), \
                    tempfile.TemporaryDirectory() as tmp:
                cell = self.write_cell(tmp, rows, rows,
                                       evidence_b=evidence_b)
                result = self.run_compare(cell)
                self.assertEqual(result.returncode, 1,
                                 result.stdout + result.stderr)
                coverage = next(row for row in self.rows(cell)
                                if row["cell"] ==
                                "pkcs11-check-default-coverage")
                self.assertIn("gap_classes.observation.causes",
                              coverage["detail"])

    def test_derived_window_needs_exact_coverage(self):
        # The same typed records refuse unless the leg's coverage is
        # exact: call or pair recall below 1.0, an overcount row, or
        # no coverage at all (vacuous oracle).
        evidence = self.derived_window_evidence("b")
        for name, coverage in {
                "exact": (1.0, 1.0, 0),
                "call-recall": (0.99, 1.0, 0),
                "pair-recall": (1.0, 0.9, 0),
                "overcount": (1.0, 1.0, 1),
                "vacuous": None}.items():
            with self.subTest(case=name):
                ok, detail = _COMPARE.terminal_verdict_check(
                    {"evidence": evidence}, "smoke", "b", coverage)
                self.assertEqual(ok, name == "exact", detail)

    def test_derived_window_with_missed_call_is_refused(self):
        # End to end: a missed oracle call on leg (b) drops recall
        # below the floor, and the pair is never excused.
        rows_b = [function_row(["C_GetSlotList"], 3, {})]
        rows_c = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_b = self.derived_window_evidence("b")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows_b, rows_c,
                                   evidence_b=evidence_b)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)

    def test_derived_window_with_unknown_extra_class_is_refused(self):
        # Only the derived twin rides along: any other extra cause
        # fails, even with proven counters and exact coverage.
        evidence = self.derived_window_evidence("b")
        evidence["gap_classes"]["observation"]["causes"].append(
            "discovery_truncated")
        ok, detail = _COMPARE.terminal_verdict_check(
            {"evidence": evidence}, "smoke", "b", (1.0, 1.0, 0))
        self.assertFalse(ok)
        self.assertIn("gap_classes.observation.causes", detail)
        alone = self.pause_fields(pinned_evidence("smoke", "b"))
        alone["gap_classes"]["observation"]["causes"].append(
            "unprotected_live_windows")
        alone["unprotected_live_windows"] = 1
        alone["loader_discovery"] = {"hits": 2, "benign_hits": 1}
        ok, _ = _COMPARE.terminal_verdict_check(
            {"evidence": alone}, "smoke", "b", (1.0, 1.0, 0))
        self.assertFalse(ok, "the window without pause_partial refuses")

    def test_mistyped_window_counters_are_malformed(self):
        for name, (patch, malformed) in {
                "window": ({"unprotected_live_windows": "1"},
                           "evidence.unprotected_live_windows is not "
                           "a count"),
                "hits": ({"loader_discovery": {"hits": True,
                                               "benign_hits": 0}},
                         "evidence.loader_discovery.hits is not a count"),
                "loader": ({"loader_discovery": []},
                           "evidence.loader_discovery is not an "
                           "object")}.items():
            with self.subTest(case=name):
                evidence = self.derived_window_evidence("b")
                evidence.update(patch)
                records = _COMPARE.judged_terminal_records(
                    {"evidence": evidence})
                self.assertEqual(records["malformed"], malformed)
                ok, _ = _COMPARE.terminal_verdict_check(
                    {"evidence": evidence}, "smoke", "b", (1.0, 1.0, 0))
                self.assertFalse(ok)

    def test_coverage_leg_accepts_pause_and_names_it(self):
        # Leg (b) mirror of the leg-(c) accept: its printer shares
        # the predicate and must name the accept in the coverage row.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_b = self.pause_fields(pinned_evidence("smoke", "b"))
        evidence_b["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_b=evidence_b)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            coverage = next(row for row in self.rows(cell)
                            if row["cell"] ==
                            "pkcs11-check-default-coverage")
            self.assertIn("accepted pause_partial", coverage["detail"])

    def test_transient_needs_the_empty_pin(self):
        # The allowance is scoped to the pinned-empty semantics causes
        # every smoke leg carries: against any other pin it refuses
        # (fail closed, forcing a gate update with the pin change).
        evidence_c = pinned_evidence("smoke", "c")
        evidence_c["gap_classes"]["semantics"]["causes"] = [
            "semantic_capture_failures"]
        evidence_c["semantic_capture_failures"] = 1
        pinned = dict(_COMPARE.EXPECTED_TERMINAL[("smoke", "c")][2])
        pinned["semantics"] = ["something_else"]
        table = dict(_COMPARE.EXPECTED_TERMINAL)
        table[("smoke", "c")] = (
            _COMPARE.EXPECTED_TERMINAL[("smoke", "c")][0],
            _COMPARE.EXPECTED_TERMINAL[("smoke", "c")][1],
            pinned,
            _COMPARE.EXPECTED_TERMINAL[("smoke", "c")][3])
        with unittest.mock.patch.dict(_COMPARE.EXPECTED_TERMINAL, table,
                                      clear=True):
            ok, _detail = _COMPARE.terminal_verdict_check(
                {"evidence": evidence_c}, "smoke", "c")
        self.assertFalse(ok)

    def test_full_mode_still_reports_unverified(self):
        # Full-mode values stay UNVERIFIED: the transient rule is a
        # smoke-mode pin judgment and never consults full values.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = dict(pinned_evidence("smoke", "c"))
        evidence_c["gap_classes"]["semantics"]["causes"] = [
            "semantic_capture_failures"]
        evidence_c["semantic_capture_failures"] = 7
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell, mode="full")
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            self.assertIn("UNVERIFIED", result.stdout)


class FailureRecordsTests(unittest.TestCase):
    """A failed cell keeps and prints the typed records it judged."""

    maxDiff = 6000
    RV = "0x0000000000000000"

    def write_cell(self, tmp, functions_b, functions_c, evidence_b=None,
                   evidence_c=None, entries=None):
        tmp = Path(tmp)
        write_results(tmp / "results-a.json", base_units())
        write_counter_results(tmp / "results-b.json", base_units(),
                              mirror_counters(functions_b))
        write_results(tmp / "results-c.json", base_units())
        if entries is None:
            entries = [{"fn": "C_GetSlotList", "rv": 0}] * 3
        for name in ("report-a.jsonl", "report-b.jsonl",
                     "report-c.jsonl"):
            record = teardown_trace_record(
                "testcases/test_slot.py::test_x", entries)
            (tmp / name).write_text(json.dumps(record) + "\n",
                                    encoding="utf-8")
        observed_b = {"schema": "p11scope/observed-profile/v3",
                      "functions": functions_b,
                      "evidence": evidence_b or pinned_evidence(
                          "smoke", "b")}
        observed_c = {"schema": "p11scope/observed-profile/v3",
                      "functions": functions_c,
                      "evidence": evidence_c or pinned_evidence(
                          "smoke", "c")}
        (tmp / "observed-b.json").write_text(json.dumps(observed_b),
                                             encoding="utf-8")
        (tmp / "observed-c.json").write_text(json.dumps(observed_c),
                                             encoding="utf-8")
        return tmp

    def run_compare(self, tmp, mode="smoke"):
        out_results = tmp / "results.jsonl"
        result = subprocess.run(
            [sys.executable, "-I", str(HELPER), "--mode", mode,
             "--results-a", str(tmp / "results-a.json"),
             "--report-a", str(tmp / "report-a.jsonl"),
             "--exit-a", "0", "--wall-a", "1.0",
             "--results-b", str(tmp / "results-b.json"),
             "--report-b", str(tmp / "report-b.jsonl"),
             "--exit-b", "0", "--wall-b", "1.0",
             "--observed-b", str(tmp / "observed-b.json"),
             "--results-c", str(tmp / "results-c.json"),
             "--report-c", str(tmp / "report-c.jsonl"),
             "--exit-c", "0", "--wall-c", "1.0",
             "--observed-c", str(tmp / "observed-c.json"),
             "--floor", "1.0",
             "--out-results", str(out_results),
             "--out-summary", str(tmp / "summary.txt")],
            capture_output=True, text=True, timeout=60)
        return result

    def kept_records(self, tmp):
        path = tmp / "failure-records.json"
        self.assertTrue(path.is_file(), "no failure-records.json kept")
        return json.loads(path.read_text(encoding="utf-8"))

    def printed_records(self, result, tmp):
        lines = result.stdout.splitlines()
        marker = [line for line in lines
                  if line.startswith("failure-records: ")]
        self.assertEqual(len(marker), 1, result.stdout)
        self.assertIn(str(tmp / "failure-records.json"), marker[0])
        printed = "\n".join(
            lines[lines.index(marker[0]) + 1:])
        return json.loads(printed)

    def test_semantic_cause_drift_keeps_full_typed_records(self):
        # The 0.8.0 main-push shape: every oracle call exact, but
        # leg (c) names an extra semantics cause. The kept records
        # carry the whole judged verdict, want and got.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = pinned_evidence("smoke", "c")
        evidence_c["gap_classes"]["semantics"]["causes"].append(
            "semantic_capture_failures")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            records = self.kept_records(cell)
        self.assertEqual(
            records["failed_rows"], ["pkcs11-check-manifest-exact"])
        self.assertIsNone(records["identical_results"])
        self.assertIsNone(records["observer_clean"])
        self.assertIsNone(records["default_coverage"])
        manifest = records["manifest_exact"]
        self.assertEqual(
            (manifest["oracle_calls"], manifest["oracle_pairs"],
             manifest["traced_tests"], manifest["excluded"]),
            (3, 1, 1, 0))
        self.assertEqual(
            (manifest["call_recall"], manifest["pair_recall"]),
            (1.0, 1.0))
        self.assertFalse(manifest["vacuous"])
        self.assertEqual(manifest["mismatches"], [])
        self.assertEqual(manifest["overcount"], [])
        terminal = manifest["terminal"]
        self.assertFalse(terminal["ok"])
        self.assertIn("semantic_capture_failures",
                      terminal["detail"])
        self.assertEqual(terminal["want"]["gap_causes"]["semantics"],
                         [])
        self.assertEqual(terminal["got"]["gap_causes"]["semantics"],
                         ["semantic_capture_failures"])
        self.assertEqual(terminal["got"]["skipped"],
                         terminal["want"]["skipped"])
        self.assertIsNone(terminal["got"]["malformed"])

    def test_failure_stdout_prints_the_kept_records(self):
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_c = pinned_evidence("smoke", "c")
        evidence_c["gap_classes"]["semantics"]["causes"].append(
            "semantic_capture_failures")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows,
                                   evidence_c=evidence_c)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            kept = self.kept_records(cell)
            printed = self.printed_records(result, cell)
        self.assertEqual(printed, kept)

    def test_mismatch_lists_are_complete_not_truncated(self):
        # Eight oracle pairs, all missing from leg (c): the old
        # one-line detail printed five. The records name every pair
        # and every rv-budget row, in print as in file.
        entries = [{"fn": f"C_F{i}", "rv": i} for i in range(8)]
        rows_c = [function_row([f"C_F{i}"], 1, {}) for i in range(8)]
        rows_b = [function_row(
            [f"C_F{i}"], 1, {f"0x{i:016x}": 1}) for i in range(8)]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows_b, rows_c,
                                   entries=entries)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            records = self.kept_records(cell)
            printed = self.printed_records(result, cell)
        self.assertEqual(
            records["failed_rows"], ["pkcs11-check-manifest-exact"])
        mismatches = records["manifest_exact"]["mismatches"]
        self.assertEqual(len(mismatches), 16)
        names = sorted(item["function"] for item in mismatches
                       if item["function"] != "*")
        self.assertEqual(names, [f"C_F{i}" for i in range(8)])
        budgets = sorted(item["rv"] for item in mismatches
                         if item["function"] == "*")
        self.assertEqual(budgets, [f"0x{i:016x}" for i in range(8)])
        for i in range(8):
            self.assertIn(f"C_F{i}", result.stdout)
        self.assertEqual(printed, records)

    def test_identical_row_failure_names_every_divergent_node(self):
        # Same result sets, but leg (b) reports one when=call
        # outcome differently: the records carry the full node
        # lists, not just the counts.
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        call = {"$report_type": "TestReport", "when": "call",
                "nodeid": "testcases/test_slot.py::test_y",
                "outcome": "passed"}
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows)
            for name in ("report-a.jsonl", "report-c.jsonl"):
                with open(cell / name, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(call) + "\n")
            failed = dict(call, outcome="failed")
            with open(cell / "report-b.jsonl", "a",
                      encoding="utf-8") as handle:
                handle.write(json.dumps(failed) + "\n")
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            records = self.kept_records(cell)
            printed = self.printed_records(result, cell)
        self.assertEqual(records["failed_rows"],
                         ["pkcs11-check-identical-results"])
        identical = records["identical_results"]
        self.assertTrue(identical["a_vs_b"]["ok"])
        self.assertTrue(identical["a_vs_c"]["ok"])
        outcomes = identical["outcomes"]
        self.assertEqual(outcomes["diff_b"],
                         ["testcases/test_slot.py::test_y"])
        self.assertEqual(outcomes["diff_c"], [])
        self.assertIn("testcases/test_slot.py::test_y",
                      result.stdout)
        self.assertEqual(printed, records)
        self.assertIsNone(records["manifest_exact"])
        self.assertIsNone(records["default_coverage"])

    def test_vacuous_oracle_records_stay_typed(self):
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows, entries=[])
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            records = self.kept_records(cell)
        self.assertEqual(
            records["failed_rows"],
            ["pkcs11-check-manifest-exact",
             "pkcs11-check-default-coverage"])
        for key in ("manifest_exact", "default_coverage"):
            row = records[key]
            self.assertTrue(row["vacuous"])
            self.assertEqual(row["oracle_calls"], 0)
            self.assertEqual(row["mismatches"], [])
            self.assertEqual(row["overcount"], [])
            self.assertIn("ok", row["terminal"])

    def test_passing_run_keeps_no_failure_records(self):
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            self.assertFalse((cell / "failure-records.json").exists())
            self.assertNotIn("failure-records:", result.stdout)

    def test_stale_failure_records_are_removed(self):
        rows = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows)
            (cell / "failure-records.json").write_text(
                "stale", encoding="utf-8")
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            self.assertFalse((cell / "failure-records.json").exists())

    def test_expected_blind_arm_keeps_no_failure_records(self):
        # The named zero-probe coverage arm is an accepted outcome
        # and records null, but counter-equality has no blind arm:
        # empty observed counters against the oracle still fail
        # qualified, so records are kept for that row alone.
        rows_c = [function_row(["C_GetSlotList"], 3, {self.RV: 3})]
        evidence_b = pinned_evidence("smoke", "b")
        evidence_b["attached_probes"] = 0
        evidence_b["pid_descendant_gaps"] = 4
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, [], rows_c,
                                   evidence_b=evidence_b)
            result = self.run_compare(cell)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            self.assertIn("EXPECTED-FAIL", result.stdout)
            records = self.kept_records(cell)
            self.assertEqual(
                records["failed_rows"],
                ["pkcs11-check-counter-equality"])
            self.assertIsNone(records["default_coverage"])
            self.assertFalse(records["counter_equality"]["ok"])


class CounterEqualityTests(unittest.TestCase):
    """One-run per-function counter equality (T17).

    pkcs11-check's call_counters (results.json) against p11scope's
    functions[] (observed.json) from the SAME leg: per function,
    pkcs11 calls == p11scope calls + in_flight (entered-but-crashed
    calls, as the 0.3.5rc1 reconciliation did); per (function, rv),
    exact. Decimal pkcs11 rv keys and hex observed keys name the
    same CK_RV.
    """
    maxDiff = 3000
    RV0 = "0x0000000000000000"
    RV1 = "0x0000000000000001"
    MOD = "/usr/lib64/pkcs11/libsofthsm2.so"

    def check(self, tmp, counters, rows):
        results = Path(tmp) / "results.json"
        observed = Path(tmp) / "observed.json"
        if counters is None:
            write_results(results, base_units())
        else:
            write_counter_results(results, base_units(), counters)
        write_observed(observed, rows, {})
        return _COMPARE.counter_equality_check(str(results),
                                               str(observed))

    def test_exact_match_with_in_flight_reconciliation_passes(self):
        # C_A: 5 entered, 3 returned CKR_OK, 2 crashed in flight;
        # C_B: exact with no crash. Buckets and modules sum.
        counters = call_counters_doc({
            self.MOD: {
                "test": {"C_A": (3, {0: 2}),
                         "C_B": (4, {0: 4})},
                "setup_teardown": {"C_A": (2, {0: 1})},
            },
            "": {"test": {"C_B": (1, {0: 1})}},
        })
        rows = [function_row(["C_A"], 3, {self.RV0: 3}, in_flight=2),
                function_row(["C_B"], 5, {self.RV0: 5})]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertTrue(ok, detail)
        self.assertIn("pkcs11 10 calls", detail)
        self.assertIn("p11scope 8 calls + 2 in-flight", detail)

    def test_per_function_shortfall_fails_naming_the_function(self):
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5})}}})
        rows = [function_row(["C_A"], 3, {self.RV0: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertIn("C_A", detail)
        self.assertIn("pkcs11 5", detail)
        self.assertIn("p11scope 3+0", detail)

    def test_per_function_overcount_fails(self):
        # Calls p11scope saw that pkcs11-check did not count: the
        # other direction fails too, never a silent surplus.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5})}}})
        rows = [function_row(["C_A"], 7, {self.RV0: 7})]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertIn("C_A", detail)
        self.assertIn("p11scope 7+0", detail)

    def test_rv_split_divergence_fails_naming_the_pair(self):
        # Per-function totals agree (5 == 5+0) but the return split
        # does not: pkcs11 saw an error p11scope missed.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 3, 1: 2})}}})
        rows = [function_row(["C_A"], 5,
                             {self.RV0: 5, self.RV1: 0})]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertIn("C_A", detail)
        self.assertIn("rv=0x1", detail)

    def test_missing_counters_fails_vacuous(self):
        rows = [function_row(["C_A"], 3, {self.RV0: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, None, rows)
        self.assertFalse(ok, detail)
        self.assertIn("no call_counters", detail)

    def test_zero_total_fails_vacuous(self):
        counters = call_counters_doc({self.MOD: {"test": {}}})
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, [])
        self.assertFalse(ok, detail)
        self.assertIn("vacuous", detail)

    def test_malformed_counts_raise_typed(self):
        bad_values = [("string", "5"), ("bool", True),
                      ("float", 5.0), ("negative", -1)]
        for label, bad in bad_values:
            with self.subTest(label=label):
                counters = call_counters_doc(
                    {self.MOD: {"test": {"C_A": (3, {0: 3})}}})
                counters["by_module"]["by_module"][self.MOD][
                    "buckets"]["test"]["by_fn"]["C_A"]["calls"] = bad
                rows = [function_row(["C_A"], 3, {self.RV0: 3})]
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        self.check(tmp, counters, rows)
        for label, bad in bad_values:
            with self.subTest(label=f"in_flight-{label}"):
                counters = call_counters_doc(
                    {self.MOD: {"test": {"C_A": (3, {0: 3})}}})
                rows = [function_row(["C_A"], 3, {self.RV0: 3},
                                     in_flight=bad)]
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        self.check(tmp, counters, rows)

    def test_malformed_shapes_raise_typed(self):
        good_counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (3, {0: 3})}}})
        good_rows = [function_row(["C_A"], 3, {self.RV0: 3})]
        cases = [
            ("counters-not-dict", [],
             good_rows),
            ("by_module-not-dict",
             {"by_module": {"total_calls": 3, "by_module": []}},
             good_rows),
            ("buckets-not-dict",
             {"by_module": {"total_calls": 3,
                            "by_module": {self.MOD: {"buckets": []}}}},
             good_rows),
            ("bucket-not-dict",
             {"by_module": {
                 "total_calls": 3,
                 "by_module": {self.MOD: {"buckets": {"test": []}}}}},
             good_rows),
            ("by_fn-missing",
             {"by_module": {
                 "total_calls": 3,
                 "by_module": {self.MOD: {"buckets": {"test": {
                     "calls": 3}}}}}}, good_rows),
            ("by_fn-not-dict",
             {"by_module": {
                 "total_calls": 3,
                 "by_module": {self.MOD: {"buckets": {"test": {
                     "calls": 3, "by_fn": []}}}}}}, good_rows),
            ("by_rv-not-dict", None, good_rows),
            ("calls-missing", None, good_rows),
            ("count-missing", None, good_rows),
            ("functions-not-list", good_counters, {"C_A": 3}),
            ("row-not-dict", good_counters, [["C_A"]]),
            ("names-not-list", good_counters,
             [{"names": "C_A", "calls": 3, "rv_counts": {},
               "in_flight": 0}]),
            ("names-non-string", good_counters,
             [{"names": ["C_A", 7], "calls": 3, "rv_counts": {},
               "in_flight": 0}]),
            ("rv_counts-not-dict", good_counters,
             [{"names": ["C_A"], "calls": 3, "rv_counts": [],
               "in_flight": 0}]),
            ("bad-hex-rv", good_counters,
             [function_row(["C_A"], 3, {"zzz": 3})]),
            ("bad-decimal-rv", None, good_rows),
        ]
        for name, counters, rows in cases:
            with self.subTest(name=name):
                if name in ("by_rv-not-dict", "calls-missing",
                            "count-missing"):
                    counters = call_counters_doc(
                        {self.MOD: {"test": {"C_A": (3, {0: 3})}}})
                    entry = counters["by_module"]["by_module"][
                        self.MOD]["buckets"]["test"]["by_fn"]["C_A"]
                    if name == "by_rv-not-dict":
                        entry["by_rv"] = [3]
                    elif name == "calls-missing":
                        del entry["calls"]
                    else:
                        del entry["by_rv"]["0"]["count"]
                if name == "bad-decimal-rv":
                    counters = call_counters_doc(
                        {self.MOD: {"test": {"C_A": (3, {0: 3})}}})
                    counters["by_module"]["by_module"][self.MOD][
                        "buckets"]["test"]["by_fn"]["C_A"][
                            "by_rv"] = {"zzz": {"name": "X",
                                               "count": 3}}
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(ValueError):
                        self.check(tmp, counters, rows)

    def test_non_object_documents_raise_typed(self):
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (3, {0: 3})}}})
        rows = [function_row(["C_A"], 3, {self.RV0: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            results = Path(tmp) / "results.json"
            observed = Path(tmp) / "observed.json"
            write_counter_results(results, base_units(), counters)
            write_observed(observed, rows, {})
            observed.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                _COMPARE.counter_equality_check(
                    str(results), str(observed))
            write_observed(observed, rows, {})
            results.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                _COMPARE.counter_equality_check(
                    str(results), str(observed))

    def test_unilateral_functions_fail_on_every_arm(self):
        # A function seen on one side only is a diff whichever map
        # holds it: pkcs11-only, p11scope-calls-only,
        # p11scope-in-flight-only.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_P": (2, {0: 2})}}})
        rows = [function_row(["C_S"], 4, {self.RV0: 4}),
                function_row(["C_F"], 0, {}, in_flight=3)]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        # Each unilateral function is its own per-function diff (a
        # name merely appearing in an rv fragment does not count).
        self.assertIn("fn_diffs=3", detail)
        for fn in ("C_P", "C_S", "C_F"):
            self.assertIn(fn, detail)

    def test_two_digit_rv_pins_the_key_base(self):
        # rv 16: decimal "16" and hex "0x...10" name the same CK_RV;
        # a base confusion (16 read as 0x16) fails here.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (2, {16: 2})}}})
        rows = [function_row(["C_A"], 2,
                             {"0x0000000000000010": 2})]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertTrue(ok, detail)

    def test_absent_rv_maps_mean_no_returns(self):
        # An all-crashed function records no return on either side:
        # absent/null rv maps read as empty, and calls reconcile
        # through in_flight.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (2, {}), "C_B": (3, {})}}})
        by_fn = counters["by_module"]["by_module"][self.MOD][
            "buckets"]["test"]["by_fn"]
        del by_fn["C_A"]["by_rv"]
        by_fn["C_B"]["by_rv"] = None
        rows = [function_row(["C_A"], 0, {}, in_flight=2),
                {"names": ["C_B"], "calls": 1, "rv_counts": None,
                 "in_flight": 2}]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertTrue(ok, detail)

    def test_aliased_row_with_counts_fails_typed(self):
        # F1 (controller tier-1): one 5-call row shared by C_A and C_B
        # against 5 + 5 pkcs11-check entries is an observer undercount
        # the old fan-out passed as "p11scope 10 calls". Exact
        # per-function equality is unknowable for aliased evidence, so
        # the check fails closed with the typed marker — never splits
        # the row into guessed per-name counts (schema: "Aliased slots
        # are never split into guessed per-name counts").
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5}),
                                "C_B": (5, {0: 5})}}})
        rows = [function_row(["C_A", "C_B"], 5, {self.RV0: 5},
                             aliased=True)]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertTrue(
            detail.startswith("aliased-counter-ambiguous"), detail)

    def test_zero_count_alias_row_is_ignored(self):
        # An alias row with all three shapes zero/empty carries no
        # evidence and is ignored (after validation, not before).
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (3, {0: 3})}}})
        rows = [function_row(["C_A"], 3, {self.RV0: 3}),
                function_row(["C_X", "C_Y"], 0, {}, aliased=True)]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertTrue(ok, detail)

    def test_contradictory_aliased_marker_fails(self):
        # Single name but aliased=true is a contradictory marker: fail
        # closed even though the counts alone would match.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5})}}})
        rows = [function_row(["C_A"], 5, {self.RV0: 5}, aliased=True)]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertTrue(
            detail.startswith("aliased-counter-ambiguous"), detail)

    def test_multiname_unflagged_row_fails(self):
        # Two names without the aliased flag (or flagged false) is
        # still alias-shaped: the len arm fires independently of the
        # flag arm.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5}),
                                "C_B": (5, {0: 5})}}})
        rows = [function_row(["C_A", "C_B"], 5, {self.RV0: 5},
                             aliased=False)]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertTrue(
            detail.startswith("aliased-counter-ambiguous"), detail)

    def test_zero_valued_rv_keys_are_ambiguous(self):
        # Strict-empty reading: an alias row is ignored only when
        # rv_counts is EMPTY; a present-but-zero key is a nonsense
        # shape and fails closed.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (3, {0: 3})}}})
        rows = [function_row(["C_A"], 3, {self.RV0: 3}),
                function_row(["C_X", "C_Y"], 0, {self.RV0: 0},
                             aliased=True)]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertTrue(
            detail.startswith("aliased-counter-ambiguous"), detail)

    def test_calls_only_alias_row_fails_typed(self):
        # Fix3 F1: each counted shape independently forces ambiguity.
        # Positive calls with empty rv breakdown (the
        # return-breakdown-unavailable shape) and no in-flight is
        # still counted aliased evidence. No pkcs11-check key names
        # C_X/C_Y, so the typed gate (not an arithmetic mismatch) is
        # what fails: dropping the `calls` clause would pass this.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (3, {0: 3})}}})
        rows = [function_row(["C_A"], 3, {self.RV0: 3}),
                function_row(["C_X", "C_Y"], 4, {}, aliased=True)]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertTrue(
            detail.startswith("aliased-counter-ambiguous"), detail)

    def test_in_flight_only_alias_row_fails_typed(self):
        # Fix3 F1: a crashed call on an aliased target is exactly a
        # counted row with calls=0, empty rv_counts and positive
        # in_flight. No pkcs11-check key names C_X/C_Y, so dropping
        # the `in_flight` clause would pass this.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (3, {0: 3})}}})
        rows = [function_row(["C_A"], 3, {self.RV0: 3}),
                function_row(["C_X", "C_Y"], 0, {}, in_flight=2,
                             aliased=True)]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertTrue(
            detail.startswith("aliased-counter-ambiguous"), detail)

    def test_two_ambiguous_rows_are_both_named(self):
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5}),
                                "C_B": (5, {0: 5}),
                                "C_C": (2, {0: 2}),
                                "C_D": (2, {0: 2})}}})
        rows = [function_row(["C_A", "C_B"], 5, {self.RV0: 5},
                             aliased=True),
                function_row(["C_C", "C_D"], 2, {self.RV0: 2},
                             aliased=True)]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertIn("2 row(s)", detail)
        self.assertIn("C_A", detail)
        self.assertIn("C_D", detail)

    def test_empty_names_refuses(self):
        # F3: names=[] is schema-invalid; counted rows fail closed
        # with a typed refusal (never silently dropped).
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (3, {0: 3})}}})
        rows = [function_row(["C_A"], 3, {self.RV0: 3}),
                function_row([], 5, {self.RV0: 5})]
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                self.check(tmp, counters, rows)

    def test_empty_names_zero_counts_refuses(self):
        # Strict reading: empty names refuses even with zero counts
        # (schema-invalid shape, never silently accepted).
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (3, {0: 3})}}})
        rows = [function_row(["C_A"], 3, {self.RV0: 3}),
                function_row([], 0, {})]
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                self.check(tmp, counters, rows)

    def test_forwarding_rows_are_skipped(self):
        # Schema: consumers that sum calls across rows skip
        # forwarding_layer rows to count logical calls once. The
        # forwarding row's 99 calls must not enter per-function
        # evidence (summing them would mismatch AND could compensate
        # a real provider undercount).
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5})}}})
        rows = [function_row(["C_A"], 5, {self.RV0: 5}),
                function_row(["C_A"], 99, {self.RV0: 99},
                             forwarding_layer=True)]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertTrue(ok, detail)

    def test_forwarding_malformed_counts_refuse(self):
        # Skipped rows are still validated first: malformed counts
        # refuse instead of vanishing silently.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5})}}})
        rows = [function_row(["C_A"], 5, {self.RV0: 5}),
                function_row(["C_A"], "5", {self.RV0: 5},
                             forwarding_layer=True)]
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                self.check(tmp, counters, rows)

    def test_multiname_forwarding_row_is_skipped_not_ambiguous(self):
        # Precedence (controller ruling, fix3 brief item 2):
        # forwarding-layer rows stay skipped for exact equality (they
        # forward to the target that is counted), even when aliased;
        # aliased fail-closed applies to provider rows. Both
        # alias-shape arms (multi-name unflagged, explicit flag) take
        # the skip: PASS with no ambiguity marker.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5})}}})
        for flagged in (False, True):
            with self.subTest(flagged=flagged):
                rows = [function_row(["C_A"], 5, {self.RV0: 5}),
                        function_row(["C_A", "C_B"], 7, {self.RV0: 7},
                                     aliased=flagged,
                                     forwarding_layer=True)]
                with tempfile.TemporaryDirectory() as tmp:
                    ok, detail = self.check(tmp, counters, rows)
                self.assertTrue(ok, detail)
                self.assertNotIn("aliased-counter-ambiguous", detail)

    def test_retirement_duplicate_rows_sum(self):
        # One target attached twice gets two same-name cells counting
        # disjoint windows: summing them is exact (not fan-out).
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5})}}})
        rows = [function_row(["C_A"], 2, {self.RV0: 2}),
                function_row(["C_A"], 3, {self.RV0: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertTrue(ok, detail)

    def test_retirement_duplicates_sum_in_flight(self):
        # Same-name cells sum in_flight too: 2+3 calls and 1+2
        # in-flight reconcile 8 pkcs11-check entries (kills the
        # flying-overwrite mutant; RED demonstrated via M27).
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (8, {0: 5})}}})
        rows = [function_row(["C_A"], 2, {self.RV0: 2}, in_flight=1),
                function_row(["C_A"], 3, {self.RV0: 3}, in_flight=2)]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertTrue(ok, detail)

    def test_unknown_rows_fail_closed_unilateral(self):
        # ["unknown"] rows are single-name but group unnamed targets;
        # pkcs11-check never emits an "unknown" by_fn key, so counted
        # unknown rows always mismatch unilaterally (fail, never
        # silently absorbed or fanned out).
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5})}}})
        rows = [function_row(["C_A"], 5, {self.RV0: 5}),
                function_row(["unknown"], 5, {self.RV0: 5})]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertIn("unknown", detail)

    def test_nonboolean_truthy_aliased_fails(self):
        # The aliased marker is read by truthiness (fail-closed):
        # a non-boolean truthy marker on a counted row is
        # alias-shaped, never silently normal.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5})}}})
        rows = [function_row(["C_A"], 5, {self.RV0: 5},
                             aliased="yes")]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertTrue(
            detail.startswith("aliased-counter-ambiguous"), detail)

    def test_missing_in_flight_defaults_zero_failing(self):
        # A row without the in_flight key reads as 0 (file convention,
        # fail-safe direction: undercount can only fail equality).
        # pkcs11 5 entries vs 3 observed returns with no key fails
        # naming the 3+0 split.
        counters = call_counters_doc(
            {self.MOD: {"test": {"C_A": (5, {0: 5})}}})
        rows = [{"names": ["C_A"], "calls": 3, "rv_counts": {self.RV0: 3}}]
        with tempfile.TemporaryDirectory() as tmp:
            ok, detail = self.check(tmp, counters, rows)
        self.assertFalse(ok, detail)
        self.assertIn("p11scope 3+0", detail)


class CounterEqualityEndToEndTests(unittest.TestCase):
    """The counter-equality row through the real entry point."""

    def write_eq_cell(self, tmp, rows_b, rows_c, counters_b,
                      evidence_b=None, evidence_c=None,
                      traced_calls=3):
        cell = BothDirectionsEndToEndTests.write_cell(
            tmp, rows_b, rows_c, evidence_b, evidence_c,
            traced_calls)
        write_counter_results(cell / "results-b.json", base_units(),
                              counters_b)
        return cell

    def eq_counters(self, calls, rv0=None, in_crash=0):
        rv0 = calls - in_crash if rv0 is None else rv0
        return call_counters_doc({
            CounterEqualityTests.MOD: {
                "test": {"C_GetSlotList": (calls, {0: rv0})}}})

    def test_healthy_twin_passes_end_to_end(self):
        # The failing twin's mirror: 5 entered, 3 returned, 2 crashed
        # in flight; the row reconciles and the cell exits 0.
        rv = CounterEqualityTests.RV0
        rows = [function_row(["C_GetSlotList"], 3, {rv: 3},
                             in_flight=2)]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_eq_cell(tmp, rows, rows,
                                      self.eq_counters(5, in_crash=2),
                                      traced_calls=3)
            result, rows_out = BothDirectionsEndToEndTests.run_cell(cell)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)
        row = rows_out["pkcs11-check-counter-equality"]
        self.assertTrue(row["pass"], row["detail"])
        self.assertEqual(row["qualification"], "qualified")
        self.assertIn("p11scope 3 calls + 2 in-flight", row["detail"])

    def test_failing_twin_fails_end_to_end(self):
        # pkcs11-check counted 5 entries; p11scope completed 3 with
        # nothing in flight: a real miss fails qualified.
        rv = CounterEqualityTests.RV0
        rows_b = [function_row(["C_GetSlotList"], 3, {rv: 3})]
        rows_c = [function_row(["C_GetSlotList"], 3, {rv: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_eq_cell(tmp, rows_b, rows_c,
                                      self.eq_counters(5),
                                      traced_calls=3)
            result, rows_out = BothDirectionsEndToEndTests.run_cell(cell)
        self.assertEqual(result.returncode, 1,
                         result.stdout + result.stderr)
        row = rows_out["pkcs11-check-counter-equality"]
        self.assertFalse(row["pass"], row["detail"])
        self.assertEqual(row["qualification"], "qualified")
        self.assertIn("C_GetSlotList", row["detail"])
        manifest = rows_out["pkcs11-check-manifest-exact"]
        self.assertTrue(manifest["pass"], manifest["detail"])

    def test_blind_default_leg_fails_qualified_end_to_end(self):
        # F4 (controller tier-1): a failed counter-equality row makes
        # the compare exit nonzero in every arm — no blind
        # expected-failure arm. Zero-probe blindness: nothing
        # observed, counters nonzero; equality fails QUALIFIED and the
        # compare exits 1 (default-coverage keeps its own named arm).
        evidence_b = pinned_evidence("smoke", "b")
        evidence_b["attached_probes"] = 0
        evidence_b["pid_descendant_gaps"] = 4
        rows_c = [function_row(["C_GetSlotList"], 3,
                               {CounterEqualityTests.RV0: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_eq_cell(tmp, [], rows_c,
                                      self.eq_counters(5),
                                      evidence_b=evidence_b,
                                      traced_calls=3)
            result, rows_out = BothDirectionsEndToEndTests.run_cell(cell)
        self.assertEqual(result.returncode, 1,
                         result.stdout + result.stderr)
        row = rows_out["pkcs11-check-counter-equality"]
        self.assertFalse(row["pass"], row["detail"])
        self.assertEqual(row["qualification"], "qualified")
        coverage = rows_out["pkcs11-check-default-coverage"]
        self.assertEqual(coverage["qualification"], "expected-failure")

    def test_aliased_row_fails_end_to_end(self):
        # F1 through the real entry point: the aliased 5-call row
        # against 5 + 5 entries fails qualified with the typed marker
        # and exits 1.
        counters = call_counters_doc({
            CounterEqualityTests.MOD: {
                "test": {"C_GetSlotList": (5, {0: 5}),
                         "C_Other": (5, {0: 5})}}})
        rows_b = [function_row(["C_GetSlotList", "C_Other"], 5,
                               {CounterEqualityTests.RV0: 5},
                               aliased=True)]
        rows_c = [function_row(["C_GetSlotList"], 3,
                               {CounterEqualityTests.RV0: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_eq_cell(tmp, rows_b, rows_c, counters,
                                      traced_calls=3)
            result, rows_out = BothDirectionsEndToEndTests.run_cell(cell)
        self.assertEqual(result.returncode, 1,
                         result.stdout + result.stderr)
        row = rows_out["pkcs11-check-counter-equality"]
        self.assertFalse(row["pass"], row["detail"])
        self.assertEqual(row["qualification"], "qualified")
        self.assertTrue(
            row["detail"].startswith("aliased-counter-ambiguous"),
            row["detail"])

    def test_empty_names_refuses_end_to_end(self):
        # F3 through the real entry point: a counted row with empty
        # names refuses as a typed harness error (rc 2), never a row
        # verdict.
        rows_b = [function_row(["C_GetSlotList"], 3,
                               {CounterEqualityTests.RV0: 3}),
                  function_row([], 5, {CounterEqualityTests.RV0: 5})]
        rows_c = [function_row(["C_GetSlotList"], 3,
                               {CounterEqualityTests.RV0: 3})]
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_eq_cell(tmp, rows_b, rows_c,
                                      self.eq_counters(5),
                                      traced_calls=3)
            result, _ = BothDirectionsEndToEndTests.run_cell(
                cell, expect_rows=False)
        self.assertEqual(result.returncode, 2,
                         result.stdout + result.stderr)
        self.assertIn("names is empty", result.stderr)


if __name__ == "__main__":
    unittest.main()
