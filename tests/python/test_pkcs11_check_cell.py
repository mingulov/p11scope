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


def _counter_template():
    """Neutral typed counters: the recompute fires no cause on these.

    Every gate sits at its quiet value (0/False/empty, discovery True,
    slots nonzero, loader and interface selection complete-shaped), so
    `expected_gap_classes` recomputes empty cause lists and the per-leg
    deltas in `pinned_evidence` back exactly the required causes.
    """
    return {
        "discovery": True,
        "slots": 2,
        "scan_unavailable": None,
        "modules_skipped": [],
        "attach_failures": [],
        "in_flight_at_end": 0,
        "surfaces": [],
        "vendor_interfaces": 0,
        "interface_list": "ok",
        "event_loss": 0,
        "coverage_retired_slots": 0,
        "start_insert_failures": 0,
        "unmatched_returns": 0,
        "rv_update_failures": 0,
        "cgroup_scope_failures": 0,
        "abi_refusals": 0,
        "malformed_records": 0,
        "provider_changed": False,
        "pid_namespace": {"observer": "initial", "proc_pids": "observer"},
        "unprotected_live_windows": 0,
        "discovery_ring_loss": 0,
        "discovery_state_failures": 0,
        "discovery_read_failures": 0,
        "discovery_truncated": 0,
        "task_uprobe_link_losses": 0,
        "pause_partial": 0,
        "pause_unavailable": 0,
        "loader_discovery": {
            "strategies": {"dlopen_return": 0, "unavailable": 0},
            "hits": 0,
            "benign_hits": 0,
            "dlopen_timing": {"known_pre_relocation": 0, "unproven": 0,
                             "none": 0},
            "initial_set_timing": {"known_pre_relocation": 0, "unproven": 0,
                                  "none": 0},
            "initial_set_capture": {"none": 0},
            "state_read_failures": 0,
        },
        "scheduling": {"terminal_drain_truncated": False,
                       "sink_dropped_bytes": 0},
        "drain_proven": True,
        "pid_descendant_gaps": 0,
        "semantic_unverified_slots": 0,
        "aliased": [],
        "module_ambiguous": 0,
        "module_unresolved_slots": 0,
        "unregistered_mechanisms": 0,
        "unpublished_mechanisms": 0,
        "discovery_conflicts": 0,
        "discovery_uncorroborated": 0,
        "semantic_capture_failures": 0,
        "template_tail_failures": 0,
        "process_tracking_failures": 0,
        "process_tracking_evictions": 0,
        "state_reconciliations": 0,
        "session_cancel_ambiguities": 0,
        "session_cancel_unknown_flags": 0,
        "operation_state_imports": 0,
        "auth_state_ambiguities": 0,
        "async_target_failures": 0,
        "async_orphans": 0,
        "async_duplicates": 0,
        "async_evictions": 0,
        "fork_state_ambiguities": 0,
        "semantic_state_drops": 0,
        "mechanism_id_overflow": 0,
        "semantic_history_drops": 0,
        "pending_at_end": 0,
        "templates_truncated": False,
        "shape_decode_total_failures": 0,
        "interface_selection": {
            "selection_truncated": False,
            "providers": [{"coverage": "observed"}],
            "standard_exports": [{"status": "present"}],
            "tuples": [{"rv": 0, "result": None, "inventory_matches": True,
                        "authority": "none"}],
        },
        "multi_rebuild_gaps": 0,
    }


def pinned_evidence(mode, leg):
    """Evidence carrying the recorded terminal shape for (mode, leg).

    Smoke shapes come from the enforced pin table; full shapes from the
    UNVERIFIED record (single out-of-window sample, never consulted by
    the gate). Smoke evidence is counter-coherent: the typed counters
    back exactly the required causes (an incomplete loader record, live
    descendant gaps, the skipped rows, and the leg's attribution
    counter), so the cause recompute agrees with the reported causes.
    Full evidence stays shape-only: the gate never recomputes it.
    """
    table = dict(_COMPARE.REQUIRED_TERMINAL)
    table.update(_COMPARE.EXPECTED_TERMINAL_UNVERIFIED)
    complete, detail, causes, skipped = table[(mode, leg)]
    if mode == "smoke":
        # Schema-valid statuses matching the counter recompute below
        # (lossy/withheld/non-empty semantics rule; leg (b) verifies
        # no slot so its empty semantics read not_applicable).
        statuses = {
            "observation": "lossy",
            "attribution": "withheld",
            "semantics": "not_applicable" if leg == "b" else "complete",
        }
    else:
        # Shape-only full fixtures (never value-compared): valid
        # vocabulary by cause presence.
        statuses = {
            name: (
                "lossy" if name == "observation" and values
                else "exact" if name == "observation"
                else "withheld" if name == "attribution" and values
                else "attested" if name == "attribution"
                else "degraded" if values
                else "complete"
            )
            for name, values in causes.items()
        }
    evidence = {
        "completeness": complete,
        "verdict_detail": detail,
        "gap_classes": {
            name: {"status": statuses[name], "causes": list(values)}
            for name, values in causes.items()
        },
        "skipped": [{"name": name, "reason": reason}
                    for name, reason in skipped],
    }
    if mode == "smoke":
        evidence["gap_classes"]["stdout_data_sink"] = False
        evidence["gap_classes"]["open_calls"] = 0
        evidence["gap_classes"]["settlement"] = "proven"
        evidence.update(_counter_template())
        # One hit still unaccounted: the loader record is incomplete.
        evidence["loader_discovery"] = {
            "strategies": {"dlopen_return": 0, "unavailable": 0},
            "hits": 2,
            "benign_hits": 1,
            "dlopen_timing": {"known_pre_relocation": 0, "unproven": 1,
                             "none": 0},
            "initial_set_timing": {"known_pre_relocation": 0, "unproven": 0,
                                  "none": 0},
            "initial_set_capture": {"none": 0},
            "state_read_failures": 0,
        }
        evidence["pid_descendant_gaps"] = 7
        if leg == "b":
            evidence["semantic_unverified_slots"] = 2
        else:
            evidence["discovery_uncorroborated"] = 2
    return evidence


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
        self.assertEqual(set(_COMPARE.REQUIRED_TERMINAL),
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
            if isinstance(entry, dict):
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

    def test_smoke_skipped_multiplicity_floats_with_timing(self):
        # One row per dropped inventory pass: identical suite behavior
        # filed 2 rows in release and 4 in a slower debug observer, so
        # the pin requires the rows over a closed shape set instead of
        # pinning the count. An extra identical row passes.
        observed = {"evidence": pinned_evidence("smoke", "c")}
        observed["evidence"]["skipped"].append(
            {"name": "discovery subject",
             "reason": "discovery unavailable"})
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "c")
        self.assertTrue(ok, detail)

    def test_smoke_missing_required_skip_fails(self):
        observed = {"evidence": pinned_evidence("smoke", "c")}
        observed["evidence"]["skipped"].pop()
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "c")
        self.assertFalse(ok, detail)
        self.assertIn("skipped rows", detail)
        self.assertIn("missing required", detail)

    def test_backed_extra_cause_passes(self):
        # Run 47249033240 regression: leg (b) honestly reported one
        # extra `pause_partial` (counter-backed, required causes
        # present) while the product was unchanged. The exact-set pin
        # failed it; the counter-backed oracle passes it.
        observed = {"evidence": pinned_evidence("smoke", "b")}
        evidence = observed["evidence"]
        evidence["pause_partial"] = 1
        evidence["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "b")
        self.assertTrue(ok, detail)

    def test_phantom_reported_cause_fails(self):
        # The other direction: a reported cause its counter does not
        # back is a phantom and fails naming it.
        observed = {"evidence": pinned_evidence("smoke", "b")}
        evidence = observed["evidence"]
        evidence["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "b")
        self.assertFalse(ok, detail)
        self.assertIn("gap_classes.observation.causes", detail)
        self.assertIn("pause_partial", detail)
        self.assertIn("phantom", detail)

    def test_backed_cause_missing_from_report_fails(self):
        # A counter-backed cause dropped from the report fails naming
        # the dropped cause: the product cannot silently shed a gap.
        observed = {"evidence": pinned_evidence("smoke", "b")}
        observed["evidence"]["pause_partial"] = 1
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "b")
        self.assertFalse(ok, detail)
        self.assertIn("gap_classes.observation.causes", detail)
        self.assertIn("pause_partial", detail)
        self.assertIn("dropped", detail)

    def test_inconsistent_status_open_calls_settlement_fail(self):
        # The terminal record beyond the cause lists is recomputed
        # too: a wrong per-class status, open_calls, or settlement
        # each fail naming the field, even with coherent causes.
        cases = [
            ("status",
             lambda ev: ev["gap_classes"]["observation"].update(
                 status="exact"),
             "gap_classes.observation.status"),
            ("open_calls",
             lambda ev: ev["gap_classes"].update(open_calls=99),
             "gap_classes.open_calls"),
            ("settlement",
             lambda ev: ev["gap_classes"].update(settlement="unproven"),
             "gap_classes.settlement"),
        ]
        for label, mutate, want in cases:
            with self.subTest(field=label):
                observed = {"evidence": pinned_evidence("smoke", "b")}
                mutate(observed["evidence"])
                ok, detail = _COMPARE.terminal_verdict_check(
                    observed, "smoke", "b")
                self.assertFalse(ok, detail)
                self.assertIn(want, detail)

    def test_missing_checker_fails_closed(self):
        # Fail-closed import: when the canonical checker cannot load,
        # the terminal verdict refuses naming the outage instead of
        # passing blind.
        saved, saved_err = _COMPARE._EVIDENCE, _COMPARE._EVIDENCE_LOAD_ERROR
        self.addCleanup(setattr, _COMPARE, "_EVIDENCE", saved)
        self.addCleanup(setattr, _COMPARE, "_EVIDENCE_LOAD_ERROR", saved_err)
        _COMPARE._EVIDENCE = None
        _COMPARE._EVIDENCE_LOAD_ERROR = AssertionError("broken for test")
        observed = {"evidence": pinned_evidence("smoke", "b")}
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "b")
        self.assertFalse(ok, detail)
        self.assertIn("cause recompute unavailable", detail)

    def test_malformed_counters_refuse_recompute(self):
        # Fail-closed recompute: a malformed typed counter refuses
        # naming the refusal instead of passing blind. One case per
        # exception shape the mirror raises (TypeError, KeyError,
        # AssertionError from require).
        cases = [
            ("non-integer counter",
             lambda ev: ev.update(pause_partial="x")),
            ("missing counter block",
             lambda ev: ev.pop("scheduling")),
            ("non-bool sink flag",
             lambda ev: ev["gap_classes"].update(
                 stdout_data_sink="yes")),
        ]
        for label, mutate in cases:
            with self.subTest(shape=label):
                observed = {"evidence": pinned_evidence("smoke", "b")}
                mutate(observed["evidence"])
                ok, detail = _COMPARE.terminal_verdict_check(
                    observed, "smoke", "b")
                self.assertFalse(ok, detail)
                self.assertIn("cause recompute refused", detail)

    def test_broken_checker_install_fails_closed_end_to_end(self):
        # The loader chain through the real entry point: a compare
        # script whose sibling check-capture-evidence.py is missing
        # fails its terminal rows naming the outage (rc 1, not a
        # traceback rc 2).
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp) / "pkcs11_check_cell_compare.py"
            staged.write_text(HELPER.read_text(encoding="utf-8"),
                              encoding="utf-8")
            tmp = Path(tmp)
            write_results(tmp / "results-a.json", base_units())
            write_results(tmp / "results-b.json", base_units())
            write_results(tmp / "results-c.json", base_units())
            entries = [{"fn": "C_GetSlotList", "rv": 0}] * 3
            for name in ("report-a.jsonl", "report-b.jsonl",
                         "report-c.jsonl"):
                record = teardown_trace_record(
                    "testcases/test_slot.py::test_x", entries)
                (tmp / name).write_text(json.dumps(record) + "\n",
                                        encoding="utf-8")
            rv = "0x0000000000000000"
            rows = [function_row(["C_GetSlotList"], 3, {rv: 3})]
            for leg, name in (("b", "observed-b.json"),
                              ("c", "observed-c.json")):
                observed = {
                    "schema": "p11scope/observed-profile/v3",
                    "functions": rows,
                    "evidence": pinned_evidence("smoke", leg),
                }
                (tmp / name).write_text(json.dumps(observed),
                                        encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(staged), "--mode", "smoke",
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
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            details = (tmp / "results.jsonl").read_text(encoding="utf-8")
            self.assertIn("cause recompute unavailable", details)

    def test_silently_healed_counter_fails(self):
        # A required cause healed at the counter level (counter quiet
        # AND cause gone, completeness still PARTIAL) fails naming the
        # missing required cause: heals update the pin with evidence,
        # never slip through.
        observed = {"evidence": pinned_evidence("smoke", "b")}
        evidence = observed["evidence"]
        evidence["pid_descendant_gaps"] = 0
        evidence["gap_classes"]["observation"]["causes"].remove(
            "pid_descendant_gaps")
        ok, detail = _COMPARE.terminal_verdict_check(
            observed, "smoke", "b")
        self.assertFalse(ok, detail)
        self.assertIn("gap_classes.observation.causes", detail)
        self.assertIn("pid_descendant_gaps", detail)
        self.assertIn("missing required", detail)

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
        broken = {"evidence": pinned_evidence("smoke", "c")}
        broken["evidence"]["gap_classes"]["observation"]["status"] = 7
        ok, detail = _COMPARE.terminal_verdict_check(
            broken, "smoke", "c")
        self.assertFalse(ok, detail)
        self.assertIn("gap_classes.observation.status", detail)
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

    def run_cell(self, tmp, mode="smoke", expect_rows=True):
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

    def test_backed_pause_partial_passes_all_rows_end_to_end(self):
        # Run 47249033240 through the real entry point: leg (b) with a
        # counter-backed extra `pause_partial` passes every row.
        rv = "0x0000000000000000"
        rows = [function_row(["C_GetSlotList"], 3, {rv: 3})]
        evidence_b = pinned_evidence("smoke", "b")
        evidence_b["pause_partial"] = 1
        evidence_b["gap_classes"]["observation"]["causes"].append(
            "pause_partial")
        with tempfile.TemporaryDirectory() as tmp:
            cell = self.write_cell(tmp, rows, rows, evidence_b=evidence_b)
            result, rows = self.run_cell(cell)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)
        for name in ("pkcs11-check-identical-results",
                     "pkcs11-check-observer-clean",
                     "pkcs11-check-manifest-exact",
                     "pkcs11-check-default-coverage"):
            self.assertTrue(rows[name]["pass"], rows[name]["detail"])
        self.assertIn("verdict=True",
                      rows["pkcs11-check-default-coverage"]["detail"])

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


if __name__ == "__main__":
    unittest.main()
