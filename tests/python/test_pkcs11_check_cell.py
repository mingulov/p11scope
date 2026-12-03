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
    return {"provenance": {"framework": {"version": "0.3.1"}},
            "summary": dict(SUMMARY), "units": units}


def base_units():
    return [make_unit("/venv/lib/python3.14/site-packages/pkcs11_check/testcases/test_interface.py"),
            make_unit("/venv/lib/python3.14/site-packages/pkcs11_check/testcases/test_slot.py",
                      passed=106, skipped=4)]


def write_results(path, units):
    Path(path).write_text(json.dumps(results_doc(units)), encoding="utf-8")


def observed_doc():
    return {"schema": "p11scope/observed-profile/v3",
            "functions": [], "evidence": {}}


def pinned_evidence(mode, leg):
    """Evidence carrying exactly the recorded terminal shape for (mode, leg).

    Smoke shapes come from the enforced pin table; full shapes from the
    UNVERIFIED record (single out-of-window sample, never consulted by
    the gate).
    """
    table = dict(_COMPARE.EXPECTED_TERMINAL)
    table.update(_COMPARE.EXPECTED_TERMINAL_UNVERIFIED)
    complete, detail, causes, skipped = table[(mode, leg)]
    return {
        "completeness": complete,
        "verdict_detail": detail,
        "gap_classes": {
            name: {"status": "test", "causes": list(values)}
            for name, values in causes.items()
        },
        "skipped": [{"name": name, "reason": reason}
                    for name, reason in skipped],
    }


def function_row(names, calls, rv_counts):
    return {"names": list(names), "calls": calls, "rv_counts": dict(rv_counts)}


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
    maxDiff = 2000
    RV = "0x0000000000000000"

    def test_captured_at_alias_total_passes(self):
        oracle = {("C_A", self.RV): 5}
        capture = {("C_A", self.RV): 5}
        self.assertEqual(
            _COMPARE.overcount_check(oracle, capture, {"C_A": 5}), [])

    def test_captured_one_over_alias_total_fails(self):
        oracle = {("C_A", self.RV): 5}
        capture = {("C_A", self.RV): 6}
        over = _COMPARE.overcount_check(oracle, capture, {"C_A": 5})
        self.assertEqual(over, [(("C_A", self.RV), 5, 6)])

    def test_doubled_returns_fail(self):
        # The G7 miss: a 2x double-count passes subset_check (got >=
        # want) but exceeds the row alias total.
        oracle = {("C_A", self.RV): 5}
        capture = {("C_A", self.RV): 10}
        mismatches, recall, _, _ = _COMPARE.subset_check(
            oracle, capture, {self.RV: 10})
        self.assertEqual(mismatches, [])
        self.assertEqual(recall, 1.0)
        over = _COMPARE.overcount_check(oracle, capture, {"C_A": 5})
        self.assertEqual(over, [(("C_A", self.RV), 5, 10)])

    def test_shared_row_at_total_passes(self):
        # One row [C_A, C_B] with 5 calls fans 5 under each alias:
        # aliasing reaches the total, never exceeds it.
        oracle = {("C_A", self.RV): 5, ("C_B", self.RV): 5}
        capture = {("C_A", self.RV): 5, ("C_B", self.RV): 5}
        self.assertEqual(
            _COMPARE.overcount_check(
                oracle, capture, {"C_A": 5, "C_B": 5}), [])

    def test_unobserved_names_contribute_nothing(self):
        oracle = {("C_A", self.RV): 2, ("C_MISSING", self.RV): 1}
        capture = {("C_A", self.RV): 2}
        self.assertEqual(
            _COMPARE.overcount_check(oracle, capture, {"C_A": 2}), [])

    def test_missing_alias_total_fails_closed(self):
        # Defensive default: a captured cell with no alias total on
        # record (inconsistent inputs, no honest caller produces this)
        # overcounts against 0 rather than passing silently.
        oracle = {("C_A", self.RV): 5}
        capture = {("C_A", self.RV): 5}
        self.assertEqual(
            _COMPARE.overcount_check(oracle, capture, {}),
            [(("C_A", self.RV), 0, 5)])

    def test_non_oracle_overcount_fails(self):
        # The bound covers every captured cell, not just oracle keys:
        # an untraced function double-counting returns fails alike.
        oracle = {("C_A", self.RV): 1}
        capture = {("C_A", self.RV): 1, ("C_Unrelated", self.RV): 4}
        over = _COMPARE.overcount_check(
            oracle, capture, {"C_A": 3, "C_Unrelated": 3})
        self.assertEqual(over, [(("C_Unrelated", self.RV), 3, 4)])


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


class BothDirectionsEndToEndTests(unittest.TestCase):
    """The oracle rows through the real entry point, both directions."""

    def write_cell(self, tmp, functions_b, functions_c, evidence_b=None,
                   evidence_c=None, traced_calls=3):
        tmp = Path(tmp)
        write_results(tmp / "results-a.json", base_units())
        write_results(tmp / "results-b.json", base_units())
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

    def run_cell(self, tmp, mode="smoke"):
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
        for line in out_results.read_text(
                encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                rows[row["cell"]] = row
        return result, rows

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
        self.assertIn("overcount=1", row["detail"])
        self.assertIn("alias total 3 < captured 6", row["detail"])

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
        self.assertIn("overcount=1", row["detail"])
        self.assertIn("C_Encrypt", row["detail"])
        self.assertIn("alias total 3 < captured 6", row["detail"])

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
        self.assertIn("overcount=1", row["detail"])
        self.assertIn("alias total 3 < captured 6", row["detail"])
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


if __name__ == "__main__":
    unittest.main()
