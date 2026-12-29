#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""The comparer of the same-numbers cell, on small made-up reports."""

import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "ci"))
import same_numbers_compare as compare  # noqa: E402
import same_numbers_run as run  # noqa: E402
from same_numbers_cells import MATRIX, SETS  # noqa: E402

MODULE = "/usr/lib/softhsm/libsofthsm2.so"
CELL = ("softhsm", "plain", "profile-pid")
TRUTH = """\
pre 7 7 call C_GetFunctionList 0x0
run 7 7 call C_Initialize 0x0
run 7 7 call C_OpenSession 0x0
run 7 7 session open
run 7 7 call C_Login 0xa0
run 7 7 call C_SignInit 0x0
run 7 7 use 0x40 0x0
run 7 7 key sign RSA 2048 0x40
run 7 7 call C_CloseSession 0x0
run 7 7 session close
run 7 7 end plain
"""
CALLS = {"C_Initialize": 1, "C_OpenSession": 1, "C_Login": 1,
         "C_SignInit": 1, "C_CloseSession": 1}


def function(name, calls, rv=None):
    return {"names": [name], "calls": calls,
            "rv_counts": {rv: calls} if rv else {"0x0": calls},
            "module": {"sha256": "a", "dev": [0, 1], "ino": 2}}


def profile(calls=None, login_rv="0xa0"):
    calls = CALLS if calls is None else calls
    return {
        "schema": "p11scope/observed-profile/v3",
        "capture": {"modules": [{"sha256": "a", "dev": [0, 1], "ino": 2,
                                 "path": MODULE}]},
        "functions": [function(name, n, login_rv if name == "C_Login"
                               else None) for name, n in calls.items()],
        "evidence": {"completeness": "COMPLETE"},
        "sessions": {"opened": 1, "closed": 1},
        "mechanisms": [{"mechanism": 0x40, "calls": 1, "errors": 0}],
    }


def trace_report(extra=""):
    lines = ["CAPTURE privacy=allowlisted",
             "Trace - completed call events in arrival order"]
    for name in CALLS:
        rv = "CKR_PIN_INCORRECT" if name == "C_Login" else "CKR_OK"
        lines.append(f'12:00:00.000001 "drv" (PID 7, TID 7) sess#1 {name}'
                     f" -> {rv} 9.5us")
    lines.append("5 completed calls; 1 returned errors; 0 entries without "
                 "an observed return.")
    lines.append("coverage: complete since the probes attached")
    lines.append('COUNT_EVIDENCE {"raw_calls":5}')
    lines.append('EVIDENCE {"completeness":"COMPLETE"}')
    return "\n".join(lines) + "\n" + extra


def inventory(entries=5, unbound=0, departed=0):
    return {
        "schema": "p11scope/inventory/v1",
        "gaps": [],
        "modules": [{
            "id": "m0", "paths": [MODULE],
            "departed_use": {"entries": {"count": departed}, "callers": 0,
                             "mechanisms": None} if departed else None,
            "unbound_use": {"entries": unbound} if unbound else None}],
        "edges": [{"module": "m0", "caller": "c0",
                   "entries": {"count": entries}}],
        "semantic_edges": [{"module": "m0", "mechanisms": [
            {"mechanism": 0x40, "calls": 1, "errors": 0}]}],
        "object_observations": {
            "status": "complete",
            "sessions": [{"status": "closed"}],
            "key_operations": [{"category": "sign", "started": 1,
                                "inferred_family": {"value": "rsa"}}]},
    }


class CompareCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.out = Path(temporary.name).resolve()

    def cell(self, report, cell=CELL, truth=TRUTH, **meta):
        folder = self.out / "cells" / ".".join(cell)
        (folder / "work").mkdir(parents=True)
        (folder / "work" / "truth.txt").write_text(truth)
        record = dict(provider=cell[0], scene=cell[1], command=cell[2],
                      module=MODULE, error=None, driver_rc=0, observer_rc=0)
        record.update(meta)
        (folder / "cell.json").write_text(json.dumps(record))
        name = "report.txt" if cell[2].startswith("trace") else "report.json"
        if report is not None:
            (folder / name).write_text(
                report if isinstance(report, str) else json.dumps(report))

    def known(self, numbers=None, cell=CELL):
        rows = [] if numbers is None else [dict(
            zip(("provider", "scene", "command"), cell),
            issue="R10", reason="made up", numbers=numbers)]
        path = self.out / "known.json"
        path.write_text(json.dumps({"schema": compare.SCHEMA, "rows": rows}))
        return path

    def judge(self, numbers=None, cell=CELL, matrix=None):
        known = compare.load_known(self.known(numbers, cell))
        rows, found = compare.compare(self.out, known, matrix or (cell,))
        return rows[0], found.get(cell)

    def failed(self, numbers=None, cell=CELL):
        row, _ = self.judge(numbers, cell)
        self.assertFalse(row["pass"], row)
        self.assertEqual(row["qualification"], "failed")
        return row["detail"]

    def test_equal_numbers_pass(self):
        self.cell(profile())
        row, found = self.judge()
        self.assertTrue(row["pass"], row)
        self.assertEqual(found, {})

    def test_one_call_too_many(self):
        self.cell(profile({**CALLS, "C_SignInit": 2}))
        detail = self.failed()
        self.assertIn("calls C_SignInit is 2", detail)

    def test_one_call_missing(self):
        calls = dict(CALLS)
        del calls["C_CloseSession"]
        self.cell(profile(calls))
        self.assertIn("calls C_CloseSession is 0", self.failed())

    def test_wrong_error_code(self):
        self.cell(profile(login_rv="0x100"))
        detail = self.failed()
        self.assertIn("error C_Login 0x100 is 1", detail)
        self.assertIn("error C_Login 0xa0 is 0", detail)

    def test_listed_difference_passes_only_with_its_number(self):
        self.cell(profile({**CALLS, "C_SignInit": 2}))
        listed = {"calls": 6, "calls C_SignInit": 2}
        self.assertTrue(self.judge(listed)[0]["pass"])
        self.assertIn("listed 3", self.failed({**listed,
                                                "calls C_SignInit": 3}))

    def test_listed_difference_that_is_gone(self):
        self.cell(profile())
        detail = self.failed({"calls": 6})
        self.assertIn("no longer differs", detail)

    def test_damaged_and_missing_reports(self):
        self.cell(json.dumps(profile())[:-20])
        self.assertIn("JSONDecodeError", self.failed())

    def test_missing_report(self):
        self.cell(None)
        self.assertIn("FileNotFoundError", self.failed())

    def test_report_of_another_schema(self):
        self.cell({**profile(), "schema": "p11scope/observed-profile/v9"})
        self.assertIn("schema", self.failed())

    def test_report_without_a_field(self):
        report = profile()
        del report["sessions"]
        self.cell(report)
        self.assertIn("KeyError", self.failed())

    def test_cell_that_did_not_run(self):
        self.cell(profile(), error="RuntimeError: observer not ready")
        self.assertIn("observer not ready", self.failed())

    def test_driver_that_stopped_early(self):
        self.cell(profile(), truth=TRUTH.replace("run 7 7 end plain\n", ""))
        self.assertIn("did not reach the end", self.failed())

    def test_missing_cell_of_the_matrix(self):
        rows, _ = compare.compare(self.out, {}, MATRIX[:1])
        self.assertFalse(rows[0]["pass"])

    def test_trace_equal_and_unknown_line(self):
        cell = ("softhsm", "plain", "trace-pid")
        self.cell(trace_report(), cell)
        self.assertTrue(self.judge(cell=cell)[0]["pass"])

    def test_trace_line_not_understood_is_damage(self):
        cell = ("softhsm", "plain", "trace-pid")
        self.cell(trace_report("something else\n"), cell)
        self.assertIn("not understood", self.failed(cell=cell))

    def early_calls(self, path=MODULE, reason="late_discovery"):
        line = ("A program could use this library before all its functions "
                f"were hooked, calls until then are not counted: {path}.\n")
        evidence = {"completeness": "COMPLETE", "discovery": [
            {"path": MODULE, "unobserved_windows": [{"reason": reason}]}]}
        return trace_report(line).replace(
            'EVIDENCE {"completeness":"COMPLETE"}\nA',
            f"EVIDENCE {json.dumps(evidence)}\nA")

    def test_trace_early_calls_line_with_its_window(self):
        cell = ("softhsm", "plain", "trace-pid")
        self.cell(self.early_calls(), cell)
        self.assertTrue(self.judge(cell=cell)[0]["pass"])

    def test_trace_early_calls_line_excuses_no_missing_call(self):
        cell = ("softhsm", "plain", "trace-pid")
        report = "".join(
            line for line in self.early_calls().splitlines(True)
            if "C_SignInit" not in line)
        self.cell(report, cell)
        self.assertIn("calls", self.failed(cell=cell))

    def test_trace_early_calls_line_for_another_library(self):
        cell = ("softhsm", "plain", "trace-pid")
        self.cell(self.early_calls("/other.so"), cell)
        self.assertIn("without a window", self.failed(cell=cell))

    def test_trace_early_calls_line_without_a_late_window(self):
        cell = ("softhsm", "plain", "trace-pid")
        self.cell(self.early_calls(reason="pre_attach"), cell)
        self.assertIn("without a window", self.failed(cell=cell))

    def test_inventory_equal(self):
        cell = ("softhsm", "plain", "inventory-pid")
        self.cell(inventory(), cell)
        row, found = self.judge(cell=cell)
        self.assertTrue(row["pass"], row)

    def test_inventory_calls_at_no_program_are_their_own_number(self):
        cell = ("softhsm", "plain", "inventory-pid")
        self.cell(inventory(entries=3, unbound=2), cell)
        self.assertEqual(self.judge(cell=cell)[1],
                         {"calls at no program": 2})

    def test_inventory_without_key_tables_is_one_difference(self):
        cell = ("softhsm", "plain", "inventory-pid")
        report = inventory()
        report["object_observations"] = {"status": "unavailable"}
        self.cell(report, cell)
        self.assertEqual(self.judge(cell=cell)[1],
                         {"key and session tables": "unavailable"})

    def test_no_call_at_the_library_is_not_one_difference_per_function(self):
        self.cell(profile({}))
        found = self.judge()[1]
        self.assertEqual(found["calls"], 0)
        self.assertFalse([n for n in found if n.startswith("calls C_")
                          or n.startswith("error ")])

    FORK = ("softhsm", "fork", "inventory-cgroup")
    # A child (pid 8) that ends while its parent goes on.
    FORKED = TRUTH.replace("run 7 7 end plain\n", """\
run 8 8 call C_SignInit 0x0
run 8 8 use 0x40 0x0
run 8 8 key sign RSA 2048 0x40
run 7 7 end fork
""")

    def forked(self, started=2, uses=2, cell=FORK):
        report = inventory(entries=5)
        report["edges"].append({"module": "m0", "caller": "c1",
                                "entries": {"count": 1}})
        operations = report["object_observations"]["key_operations"]
        operations[0]["started"] = started
        report["semantic_edges"][0]["mechanisms"][0]["calls"] = uses
        if not started:
            operations.clear()
        if not uses:
            report["semantic_edges"].clear()
        self.cell(report, cell, truth=self.FORKED)
        row, found = self.judge(cell=cell)
        return row, found

    def test_all_rows_there_pass_without_a_name(self):
        row, found = self.forked()
        self.assertTrue(row["pass"], row)
        self.assertNotIn("R3", row["detail"])

    def test_a_row_of_the_ended_image_may_be_missing_one_by_one(self):
        for started, uses, names in (
                (1, 1, "key sign rsa, mechanism 0x40"),
                (1, 2, "key sign rsa"), (2, 1, "mechanism 0x40")):
            with self.subTest(names=names):
                shutil.rmtree(self.out / "cells", ignore_errors=True)
                row, found = self.forked(started, uses)
                self.assertTrue(row["pass"], row)
                self.assertTrue(row["detail"].endswith(f"R3: missing {names}"),
                                row)

    def test_a_row_of_the_ended_image_alone_may_be_missing_altogether(self):
        report = inventory(entries=5)
        report["edges"].append({"module": "m0", "caller": "c1",
                                "entries": {"count": 1}})
        truth = self.FORKED.replace("8 8 key sign RSA 2048",
                                    "8 8 key sign EC 256")
        self.cell(report, self.FORK, truth=truth)
        report["semantic_edges"][0]["mechanisms"][0]["calls"] = 2
        row, _ = self.judge(cell=self.FORK)
        self.assertIn("key sign ec", row["detail"])

    def test_any_other_number_in_those_rows_is_red(self):
        for started, uses, name, printed in (
                (3, 2, "key sign rsa", 3),
                (2, 3, "mechanism 0x40 calls", 3),
                (0, 2, "key sign rsa", 0),
                (2, 0, "mechanism tables", "unavailable")):
            with self.subTest(name=name, printed=printed):
                shutil.rmtree(self.out / "cells", ignore_errors=True)
                row, found = self.forked(started, uses)
                self.assertFalse(row["pass"], row)
                self.assertEqual(found[name], printed)

    def test_a_row_too_many_is_red(self):
        report = inventory(entries=5)
        report["object_observations"]["key_operations"].append(
            {"category": "verify", "started": 1,
             "inferred_family": {"value": None}})
        self.cell(report, self.FORK, truth=self.FORKED)
        self.assertEqual(self.judge(cell=self.FORK)[1]["key verify unknown"],
                         1)

    # The child verifies twice and fails once more; the parent once.
    SHORT = TRUTH.replace("run 7 7 end plain\n", """\
run 7 7 key verify RSA 2048 0x40
run 8 8 call C_SignInit 0x0
run 8 8 use 0x40 0x0
run 8 8 use 0x40 0x0
run 8 8 key sign RSA 2048 0x40
run 8 8 key sign RSA 2048 0x40
run 8 8 key verify RSA 2048 0x40
run 8 8 key verify RSA 2048 0x40
run 7 7 end fork
""")

    def short(self, sign=3, verify=3, uses=3, unknown=0, gap=True):
        report = inventory(entries=5)
        report["edges"].append({"module": "m0", "caller": "c1",
                                "entries": {"count": 1}})
        report["gaps"] = [{"subject": compare.UNBOUND_GAP, "module": "m0"}
                          ] if gap else []
        report["semantic_edges"][0]["mechanisms"][0]["calls"] = uses
        operations = report["object_observations"]["key_operations"]
        operations[0]["started"] = sign
        operations.append({"category": "verify", "started": verify,
                           "inferred_family": {"value": "rsa"}})
        if unknown:
            operations.append({"category": "verify", "started": unknown,
                               "inferred_family": {"value": None},
                               "metadata_at_use": "rsa_2048"})
        shutil.rmtree(self.out / "cells", ignore_errors=True)
        self.cell(report, self.FORK, truth=self.SHORT)
        return self.judge(cell=self.FORK)

    def test_a_lower_number_passes_only_with_the_gap(self):
        short = {"sign": 2, "verify": 2, "uses": 2}
        row, _ = self.short(**short)
        self.assertTrue(row["pass"], row)
        self.assertIn("R17: short key sign rsa 2 of 3; key verify rsa 2 of 3; "
                      "mechanism 0x40 calls 2 of 3", row["detail"])
        row, found = self.short(**short, gap=False)
        self.assertFalse(row["pass"], row)
        self.assertEqual(found, {"key sign rsa": 2, "key verify rsa": 2,
                                 "mechanism 0x40 calls": 2})

    def test_a_number_above_or_below_what_can_be_is_red_with_the_gap(self):
        for numbers, name in (({"sign": 4}, "key sign rsa"),
                              ({"uses": 4}, "mechanism 0x40 calls"),
                              ({"sign": 0}, "key sign rsa"),
                              ({"uses": 0}, "mechanism 0x40 calls")):
            with self.subTest(numbers=numbers):
                row, found = self.short(**numbers)
                self.assertFalse(row["pass"], row)
                self.assertIn(name, found)

    def test_a_call_that_lost_its_key_type_must_be_lacking_in_its_row(self):
        row, _ = self.short(verify=2, unknown=1)
        self.assertTrue(row["pass"], row)
        self.assertIn("R17: short key verify unknown 1, a call of key verify "
                      "rsa", row["detail"])
        for numbers in ({"verify": 3}, {"verify": 2, "gap": False}):
            with self.subTest(numbers=numbers):
                row, found = self.short(unknown=1, **numbers)
                self.assertFalse(row["pass"], row)
                self.assertEqual(found["key verify unknown"], 1)

    def test_rows_of_a_live_image_may_not_be_missing(self):
        row, found = self.forked(1, 1, ("softhsm", "plain", "inventory-pid"))
        self.assertFalse(row["pass"], row)

    def test_missing_tables_are_counted_and_an_unseen_entry_is_printed(self):
        report = inventory(entries=6)
        self.cell(report, self.FORK, truth=self.FORKED)
        known = self.known({"sessions closed": 9}, self.FORK)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), \
                mock.patch.dict(compare.SETS, {"full": (self.FORK,)}):
            self.assertEqual(compare.main(
                [str(self.out), "--known", str(known),
                 "--require", "full"]), 1)
        self.assertIn("R3: of 1 cells where they may be: key rows missing "
                      "in 1, mechanism rows missing in 1", output.getvalue())
        self.assertIn("not seen: softhsm.fork.inventory-cgroup R10 sessions "
                      "closed (listed as 9)", output.getvalue())

    def test_damaged_list(self):
        for numbers in ({}, {"calls": 1.5}):
            with self.subTest(numbers=numbers), \
                    self.assertRaises(compare.Damaged):
                compare.load_known(self.known(numbers))

    def test_main_exit_codes(self):
        self.cell(profile())
        known = self.known()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(compare.main([str(self.out), "--known",
                                           str(known)]), 0)
            self.assertEqual(compare.main(
                [str(self.out), "--known", str(known),
                 "--require", "quick"]), 1)

    def test_the_required_cells_are_the_sets(self):
        self.assertEqual(set(SETS["full"]), set(MATRIX))
        self.assertLess(set(SETS["quick"]), set(MATRIX))
        for name, file in (("quick", "cells-quick.txt"),
                           ("full", "cells-full.txt")):
            required = (ROOT / "tests/fixtures/same-numbers" / file)
            self.assertEqual(
                required.read_text().split(),
                ["same-numbers-" + "-".join(c) for c in SETS[name]])

    def test_the_tracked_list_is_readable(self):
        compare.load_known(
            ROOT / "tests/fixtures/same-numbers/known-differences.json")


class ProxyModulesCase(unittest.TestCase):
    def test_only_the_cells_module_is_accepted(self):
        ours = f"module: {run.P11KIT_MODULE}\n    path: /x/libsofthsm2.so\n"
        run.check_proxy_modules(ours)
        for listing in ("", "module: kryoptic\n", ours + "module: kryoptic\n"):
            with self.assertRaisesRegex(SystemExit, "exactly the module"):
                run.check_proxy_modules(listing)


if __name__ == "__main__":
    unittest.main()
