#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""The comparer of the same-numbers cell, on small made-up reports."""

import contextlib
import io
import json
import re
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
import same_numbers_screen as screen  # noqa: E402
from same_numbers_truth import Damaged  # noqa: E402

MODULE = "/usr/lib/softhsm/libsofthsm2.so"
CELL = ("softhsm", "plain", "profile-pid")
# One program: a wrong PIN, a signature, a failed verification, a generated
# key and a digest.
WORK = """\
run 7 7 call C_Initialize 0x0
run 7 7 call C_OpenSession 0x0
run 7 7 session open
run 7 7 call C_Login 0xa0
run 7 7 call C_Login 0x0
run 7 7 call C_GenerateKey 0x0
run 7 7 use 0x350 0x0
run 7 7 call C_SignInit 0x0
run 7 7 use 0x251 0x0
run 7 7 key sign GENERIC 256 0x251
run 7 7 call C_Sign 0x0
run 7 7 use 0x251 0x0
run 7 7 call C_VerifyInit 0x0
run 7 7 use 0x251 0x0
run 7 7 key verify GENERIC 256 0x251
run 7 7 call C_Verify 0xc0
run 7 7 use 0x251 0xc0
run 7 7 call C_DigestInit 0x0
run 7 7 use 0x250 0x0
run 7 7 call C_CloseSession 0x0
run 7 7 session close
run 7 7 library 3.120
"""
TRUTH = "pre 7 7 call C_GetFunctionList 0x0\n" + WORK + "run 7 7 end plain\n"
CALLS = {"C_Initialize": (1, 0), "C_OpenSession": (1, 0),
         "C_Login": (2, 0xa0), "C_GenerateKey": (1, 0),
         "C_SignInit": (1, 0), "C_Sign": (1, 0), "C_VerifyInit": (1, 0),
         "C_Verify": (1, 0xc0), "C_DigestInit": (1, 0),
         "C_CloseSession": (1, 0)}
RV_NAMES = {0: "CKR_OK", 0xa0: "CKR_PIN_INCORRECT",
            0xc0: "CKR_SIGNATURE_INVALID"}
# mechanism: (name, calls, errors)
MECHANISMS = {0x350: ("CKM_GENERIC_SECRET_KEY_GEN", 1, 0),
              0x251: ("CKM_SHA256_HMAC", 4, 1),
              0x250: ("CKM_SHA256", 1, 0)}


def functions(times=1):
    """Each call of CALLS `times` times; one of C_Login fails."""
    out = []
    for name, (n, rv) in CALLS.items():
        n *= times
        failed = (times if name == "C_Login" else n) if rv else 0
        counts = {}
        if n - failed:
            counts["0x0"] = n - failed
        if failed:
            counts[f"{rv:#x}"] = failed
        out.append((name, n, failed, counts))
    return out


def profile(metrics=False, times=1):
    library = {"sha256": "a", "dev": [0, 1], "ino": 2}
    rows = functions(times)
    total = sum(n for _, n, _, _ in rows)
    bad = sum(n for _, _, n, _ in rows)
    report = {
        "schema": "p11scope/observed-profile/v3"
        + ("-metrics" if metrics else ""),
        "capture": {"modules": [{**library, "path": MODULE}]},
        "functions": [{
            "names": [name], "calls": n, "errors": failed,
            "rv_counts": counts,
            "rv_names": {rv: RV_NAMES[int(rv, 16)] for rv in counts},
            "in_flight": 0, "pending_returns": 0, "module": library}
            for name, n, failed, counts in rows],
        "evidence": {"completeness": "COMPLETE"},
        "layer_totals": {"logical": {"calls": total, "errors": bad}},
    }
    if not metrics:
        mechanisms = [{"mechanism": m, "name": name, "calls": n * times,
                       "errors": e * times}
                      for m, (name, n, e) in MECHANISMS.items()]
        report.update(
            sessions={"opened": times, "closed": times, "balance": 0},
            logins={"1": times},
            mechanisms=[{**row, "by_module": [
                {"calls": row["calls"], "errors": row["errors"]}]}
                for row in mechanisms],
            cgroups=[{"calls": total, "errors": bad, "mechanisms": [
                {k: row[k] for k in ("mechanism", "calls", "errors")}
                for row in mechanisms]}])
    return report


def table_screen(report):
    """The screen of run, metrics and profile, of a report."""
    rows = report["functions"]
    total = report["layer_totals"]["logical"]
    lines = [
        f"{total['calls']} completed calls; {total['errors']} returned "
        "errors; 0 entries without an observed return.",
        "coverage: " + report["evidence"]["completeness"].lower(),
        "FUNCTION PROVIDER CALLS ERR p50~ p95~ p99~ IN-FLIGHT"]
    lines += [f"{row['names'][0]} lib.so {row['calls']} {row['errors']} "
              "- - - 0" for row in rows]
    lines.append("ERROR REASONS:")
    for row in rows:
        lines += [f"{row['names'][0]}: {row['rv_names'][rv]} x{n}"
                  for rv, n in row["rv_counts"].items() if rv != "0x0"]
    if "mechanisms" in report:
        lines.append("MECHANISM CALLS ERR")
        lines += [f"{m['name']} {m['calls']} {m['errors']}"
                  for m in report["mechanisms"]]
        sessions = report["sessions"]
        lines.append(
            f"sessions: {sessions['opened']} opened, peak 1 at once, "
            f"{sessions['balance']} still open; logins: user "
            f"x{sum(report['logins'].values())}")
    return "\n".join(lines) + "\n"


def trace_report(times=1):
    lines = ["CAPTURE privacy=allowlisted",
             "Trace - completed call events in arrival order"]
    total = bad = 0
    reasons = []
    for name, n, failed, _ in functions(times):
        rv = CALLS[name][1]
        for i in range(n):
            code = RV_NAMES[rv if i < failed else 0]
            lines.append(f'12:00:00.000001 "drv" (PID 7, TID 7) sess#1 {name}'
                         f" -> {code} 9.5us")
        total += n
        bad += failed
        if failed:
            reasons.append(f"  {name}: {RV_NAMES[rv]} x{failed}")
    lines.append(f"{total} completed calls; {bad} returned errors; 0 entries "
                 "without an observed return.")
    lines.append("coverage: complete since the probes attached")
    lines.append(f'COUNT_EVIDENCE {{"raw_calls":{total}}}')
    lines.append('EVIDENCE {"completeness":"COMPLETE"}')
    lines.append("CALLER ERROR REASONS:")
    return "\n".join(lines + reasons) + "\n"


def operation(category, family, started=1, failed=0, at_use="generic_256"):
    return {"category": category, "started": started,
            "completed": started - failed, "failed": failed, "active": 0,
            "cancelled": 0, "unknown": 0, "metadata_at_use": at_use,
            "inferred_family": {"value": family}, "inferred_size": {}}


def keyless(category, mechanism, n=1, reason="not_applicable"):
    return {"category": category, "completed": n, "failed": 0, "active": 0,
            "cancelled": 0, "unknown": 0, "reason": reason,
            "mechanisms": [{"mechanism": mechanism, "terminals": n}]}


def generated_key():
    return {"creation": "generate", "established": {
        "key_type": {"value": 16}, "value_len": {"value": 32},
        "modulus_bits": {"value": None}, "ec_params": {"value": None}}}


def inventory(times=1):
    """What `times` programs doing WORK give: the first is a live caller, the
    others ended."""
    rows = functions()
    calls = sum(n for _, n, _, _ in rows)
    mechanisms = [{"mechanism": m, "calls": n * times, "errors": e * times}
                  for m, (_, n, e) in MECHANISMS.items()]
    return {
        "schema": "p11scope/inventory/v1",
        "gaps": [],
        "layer_totals": {"logical_entries": calls * times},
        "modules": [{"id": "m0", "paths": [MODULE], "departed_use": None,
                     "unbound_use": None}],
        "edges": [{"module": "m0", "caller": f"c{i}",
                   "entries": {"count": calls}} for i in range(times)],
        "semantic_edges": [{"module": "m0", "mechanisms": mechanisms}],
        "object_observations": {
            "status": "populated",
            "sessions": [{"status": "closed"} for _ in range(times)],
            "key_operations": [
                operation("sign", "generic_secret", times),
                operation("verify", "generic_secret", times, times)],
            "unknown_key_operations": [
                keyless("generate_key", 0x350, times),
                keyless("digest", 0x250, times)],
            "revision": 1,
            "objects": [generated_key() for _ in range(times)],
            "unattributed": []},
    }


def inventory_screen(report, word="complete"):
    observations = report["object_observations"]
    lines = [f"coverage: {word}",
             f"Entries at all providers: "
             f"{report['layer_totals']['logical_entries']}. More."]
    ended = sum(m["departed_use"]["entries"]["count"]
                for m in report["modules"] if m["departed_use"])
    if ended:
        lines.append(f"application a (ended) -> module x.so [m0]: At least "
                     f"{ended} entries observed")
    unbound = sum(m["unbound_use"]["entries"]
                  for m in report["modules"] if m["unbound_use"])
    if unbound:
        lines.append(f"unidentified callers: at least {unbound} calls from 1 "
                     "caller process")
    if observations["status"] == "unavailable":
        return "\n".join(lines) + "\n"
    lines.append(
        f"key operations: {len(observations['objects'])} keys on 1 provider; "
        f"rev 1 populated; {len(observations['sessions'])} sessions")
    every = (observations["key_operations"]
             + observations["unknown_key_operations"])
    for category in sorted({row["category"] for row in every}):
        mine = [row for row in every if row["category"] == category]
        lines.append(
            f"  x.so: {category} {sum(r['completed'] for r in mine)} "
            f"completed, {sum(r['failed'] for r in mine)} returned errors, 0 "
            "active operations")
    return "\n".join(lines) + "\n"


class CompareCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.out = Path(temporary.name).resolve()

    def cell(self, report, cell=CELL, truth=TRUTH, screen=None, **meta):
        folder = self.out / "cells" / ".".join(cell)
        shutil.rmtree(folder, ignore_errors=True)
        (folder / "work").mkdir(parents=True)
        (folder / "work" / "truth.txt").write_text(truth)
        record = dict(provider=cell[0], scene=cell[1], command=cell[2],
                      module=MODULE, error=None, driver_rc=0, observer_rc=0)
        record.update(meta)
        (folder / "cell.json").write_text(json.dumps(record))
        command = cell[2].split("-")[0]
        name = "report.txt" if command == "trace" else "report.json"
        if report is not None:
            (folder / name).write_text(
                report if isinstance(report, str) else json.dumps(report))
        if screen is None and isinstance(report, dict):
            if command == "inventory":
                screen = inventory_screen(report)
            elif "functions" in report and "capture" in report:
                screen = table_screen(report)
        if screen is not None:
            (folder / "observer.out").write_text(screen)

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

    def passed(self, cell=CELL):
        row, found = self.judge(cell=cell)
        self.assertTrue(row["pass"], row)
        self.assertEqual(found, {})
        return row


def changes(value):
    """Every report that differs from value in one place: a number one up
    or down, another word, a row or a field taken away."""
    if isinstance(value, dict):
        for key, inner in value.items():
            # A field that says nothing may as well be absent.
            if inner not in (None, {}, {"value": None}):
                yield f"-{key}", {k: v for k, v in value.items() if k != key}
            for what, changed in changes(inner):
                yield f"{key}.{what}", {**value, key: changed}
    elif isinstance(value, list):
        for i, inner in enumerate(value):
            yield f"-[{i}]", value[:i] + value[i + 1:]
            for what, changed in changes(inner):
                yield f"[{i}].{what}", value[:i] + [changed] + value[i + 1:]
    elif isinstance(value, str):
        yield "word", "x" + value
    elif type(value) is int:
        yield "+1", value + 1
        if value:
            yield "-1", value - 1


def screen_changes(text):
    """Every screen with one line taken away or one number or word changed."""
    lines = text.splitlines(True)
    for i, line in enumerate(lines):
        yield f"-line {line.strip()}", "".join(lines[:i] + lines[i + 1:])
        for match in re.finditer(r"(?<![\w.#])\d+(?![\w.])|complete", line):
            old = match[0]
            new = "partial" if old == "complete" else str(int(old) + 1)
            yield (f"{old} to {new} in {line.strip()}", "".join(
                lines[:i] + [line[:match.start()] + new + line[match.end():]]
                + lines[i + 1:]))


# What may change without a second place to hold it to: table heads; in
# trace's events the time of day; names that only join rows (the caller's
# number); the words of gaps; and what the comparer's header leaves out (the
# highest number of sessions open at once, the number of providers on the line
# about keys, the number of programs of an unidentified caller, a total that
# is only printed with several providers).
NOT_HELD = re.compile(
    r"-line (FUNCTION|MECHANISM|ERROR REASONS|CALLER ERROR|CAPTURE|Trace -)"
    r"|1 to 2 in sessions: "
    r"|1 to 2 in key operations: "
    r"|12 to 13 in 12:00:00"
    r"|caller\.word"
    r"|-gaps$|-unattributed$"
    r"|-inferred_family$|inferred_family\.-value$"
    r"|-line Entries at all providers")


class EveryValueCase(CompareCase):
    """One call, one row, one word taken away from a green cell: red."""

    def sweep(self, cell, report, screen, truth=TRUTH):
        self.cell(report, cell, truth, screen)
        self.passed(cell)
        green = []
        for what, changed in changes(report) if isinstance(report, dict) \
                else screen_changes(report):
            self.cell(changed, cell, truth, screen)
            if self.judge(cell=cell)[0]["pass"]:
                green.append("report " + what)
        if screen is not None:
            for what, changed in screen_changes(screen):
                self.cell(report, cell, truth, changed)
                if self.judge(cell=cell)[0]["pass"]:
                    green.append("screen " + what)
        return [g for g in green if not NOT_HELD.search(g)]

    def test_run_metrics_and_profile(self):
        for command, truth in (("run", TRUTH), ("metrics", TRUTH),
                               ("profile-pid", TRUTH),
                               ("profile-system", TRUTH)):
            with self.subTest(command=command):
                report = profile(command == "metrics")
                if command in ("run", "metrics"):
                    report = self.with_getter(report)
                self.assertEqual(self.sweep(
                    ("softhsm", "plain", command), report,
                    table_screen(report), truth), [])

    def with_getter(self, report):
        getter = {**report["functions"][0], "names": ["C_GetFunctionList"]}
        report["functions"].append(getter)
        for part in [report["layer_totals"]["logical"]] + \
                report.get("cgroups", []):
            part["calls"] += 1
        return report

    def test_trace(self):
        self.assertEqual(self.sweep(("softhsm", "plain", "trace-pid"),
                                    trace_report(), None), [])

    def test_inventory(self):
        report = inventory()
        self.assertEqual(self.sweep(("softhsm", "plain", "inventory-pid"),
                                    report, inventory_screen(report)), [])


class RuleCase(CompareCase):
    def test_one_call_too_many(self):
        report = profile()
        report["functions"][0]["calls"] += 1
        self.cell(report)
        self.assertIn("calls C_Initialize is 2", self.failed())

    def test_listed_difference_passes_only_with_its_number(self):
        report = profile()
        report["sessions"]["closed"] = 2
        self.cell(report)
        self.assertTrue(self.judge({"sessions closed": 2})[0]["pass"])
        self.assertIn("listed 3", self.failed({"sessions closed": 3}))

    def test_listed_difference_that_is_gone(self):
        self.cell(profile())
        self.assertIn("no longer differs", self.failed({"calls": 6}))

    def test_a_number_listed_by_library_version(self):
        report = profile()
        report["sessions"]["closed"] = 2
        self.cell(report)
        listed = {"sessions closed": {"3.120": 2, "3.133": 3}}
        self.assertTrue(self.judge(listed)[0]["pass"])
        self.cell(report, truth=TRUTH.replace("3.120", "3.133"))
        self.assertIn("listed 3", self.failed(listed))
        self.cell(report, truth=TRUTH.replace("3.120", "3.98"))
        self.assertIn("no number for library version 3.98",
                      self.failed(listed))

    def test_damaged_and_missing_reports(self):
        self.cell(json.dumps(profile())[:-20], screen=table_screen(profile()))
        self.assertIn("JSONDecodeError", self.failed())
        self.cell(None)
        self.assertIn("FileNotFoundError", self.failed())
        self.cell({**profile(), "schema": "p11scope/observed-profile/v9"})
        self.assertIn("schema", self.failed())
        self.cell(profile(), screen="nothing\n")
        self.assertIn("coverage lines", self.failed())
        self.cell(profile(), error="RuntimeError: observer not ready")
        self.assertIn("observer not ready", self.failed())
        self.cell(profile(), truth=TRUTH.replace("run 7 7 end plain\n", ""))
        self.assertIn("did not reach the end", self.failed())

    def test_missing_cell_of_the_matrix(self):
        rows, _ = compare.compare(self.out, {}, MATRIX[:1])
        self.assertFalse(rows[0]["pass"])

    TRACE = ("softhsm", "plain", "trace-pid")

    def test_trace_attribution_line(self):
        line = ("Attribution: 2 of 2 mapped provider files have no manifest "
                "(/s/a.so, /s/b.so); names are unconfirmed.\n")
        self.cell(trace_report() + line, self.TRACE)
        self.passed(self.TRACE)

    def test_trace_line_not_understood_is_damage(self):
        self.cell(trace_report().replace(
            "CALLER", "something else\nCALLER"), self.TRACE)
        self.assertIn("not understood", self.failed(cell=self.TRACE))

    def early_calls(self, path=MODULE, reason="late_discovery"):
        line = ("A program could use this library before all its functions "
                f"were hooked, calls until then are not counted: {path}.\n")
        evidence = {"completeness": "COMPLETE", "discovery": [
            {"path": MODULE, "unobserved_windows": [{"reason": reason}]}]}
        return trace_report().replace(
            'EVIDENCE {"completeness":"COMPLETE"}\n',
            f"EVIDENCE {json.dumps(evidence)}\n{line}")

    def test_trace_early_calls_line(self):
        self.cell(self.early_calls(), self.TRACE)
        self.passed(self.TRACE)
        self.cell(self.early_calls(reason="pre_attach"), self.TRACE)
        self.passed(self.TRACE)
        for report in (self.early_calls("/other.so"),
                       self.early_calls(reason="other")):
            self.cell(report, self.TRACE)
            self.assertIn("without a window", self.failed(cell=self.TRACE))

    ASKED = ("softhsm", "asked", "trace-pid")

    def test_the_asked_scene_wants_asked_so_named(self):
        asked = "/x/asked.so"
        report = self.early_calls(asked).replace(
            json.dumps(MODULE), json.dumps(asked)).replace(
            '"completeness": "COMPLETE"', '"completeness": "PARTIAL"').replace(
            "coverage: complete", "coverage: partial")
        self.cell(report, self.ASKED)
        row, _ = self.judge(cell=self.ASKED)
        self.assertNotIn("Damaged", row["detail"])
        for other in (self.early_calls(), trace_report()):
            self.cell(other, self.ASKED)
            self.assertIn("does not name asked.so",
                          self.failed(cell=self.ASKED))

    NOTE = ("note: child programs of the observed process are not included; "
            "`run` or `--cgroup` includes them.")

    def test_the_note_about_child_programs(self):
        cell = ("softhsm", "fork", "trace-pid")
        truth = TRUTH.replace("run 7 7 end plain",
                              "run 8 8 call C_Finalize 0x0\nrun 7 7 end fork")
        noted = trace_report().replace(
            "CALLER", self.NOTE + "\nCALLER").replace(
            '"COMPLETE"}', '"COMPLETE","child_programs_not_included":null}')
        self.cell(noted, cell, truth)
        self.passed(cell)
        self.cell(trace_report(), cell, truth)
        self.assertIn("child programs left out is no", self.failed(cell=cell))
        # A note where there was no child is as wrong.
        self.cell(noted, self.TRACE)
        self.assertIn("child programs left out is yes",
                      self.failed(cell=self.TRACE))

    INVENTORY = ("softhsm", "plain", "inventory-pid")

    def test_the_word_inventory_printed(self):
        report = inventory()
        report["gaps"] = []
        self.cell(report, self.INVENTORY,
                  screen=inventory_screen(report, "partial - 1 gap"))
        self.assertIn("complete is PARTIAL", self.failed(cell=self.INVENTORY))

    def test_inventory_without_key_tables_is_one_difference(self):
        report = inventory()
        report["object_observations"] = {"status": "unavailable"}
        self.cell(report, self.INVENTORY)
        self.assertEqual(self.judge(cell=self.INVENTORY)[1],
                         {"key and session tables": "unavailable"})

    def test_no_call_at_the_library_is_not_one_difference_per_function(self):
        report = profile()
        report["functions"] = []
        report["layer_totals"]["logical"] = {"calls": 0, "errors": 0}
        report["cgroups"][0].update(calls=0, errors=0)
        self.cell(report)
        found = self.judge()[1]
        self.assertEqual(found["calls"], 0)
        self.assertFalse([n for n in found if " C_" in n])


class RealScreenCase(unittest.TestCase):
    """Lines as p11scope printed them (the paths shortened)."""

    LINES = (
        "coverage: partial - 4 gaps, programs ended",
        "key operations: 8 keys on 1 provider; rev 15 populated; 2 sessions",
        "  /s/libsofthsm2.so: verify 11 completed, 1 returned an error, "
        "0 active operations (probably EC 256-bit class: 3) (i0)",
        "  unknown keys: generate_key_pair 2 completed, 0 returned errors, "
        "0 active operations (not_appli...)",
        "application driver [c0 pid 7 incarnation 0] -> module "
        "/s/libsofthsm2.so [m0]: At least 1393 entries observed (capture "
        "incomplete); mapped before the watch started",
        "application driver (ended) -> module /s/libsofthsm2.so [m0]: At "
        "least 128 entries observed; 1 of 1 mappings predate the watch, "
        "earlier calls are not counted",
        "  unidentified use: at least 129 entries observed",
    )

    def read(self, *lines):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "observer.out"
            path.write_text("\n".join(lines) + "\n")
            return screen.inventory_screen(path)

    def test_inventory_lines(self):
        got = self.read(*self.LINES)
        self.assertEqual(got["ended entries"], 128)
        self.assertEqual(got["tallies"][("verify", "failed")], 1)
        self.assertEqual(got["tallies"][("verify", "completed")], 11)
        self.assertEqual(got["tallies"][("generate_key_pair", "completed")], 2)

    def test_a_line_that_is_not_understood_is_damage(self):
        for line in (
                "  /s/a.so: verify 11 completed, one failed, 0 active x",
                "application driver (ended) -> module /s/a.so [m0]: some "
                "entries observed"):
            with self.assertRaises(Damaged):
                self.read(*self.LINES, line)

    def test_no_line_about_sessions_means_none(self):
        lines = ["coverage: partial - calls may be missing",
                 "0 completed calls; 0 returned errors; 0 entries without "
                 "an observed return."]
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "observer.out"
            path.write_text("\n".join(lines) + "\n")
            self.assertEqual(screen.table_screen(path)["sessions"], (0, 0))
            path.write_text("\n".join([*lines, "sessions: many"]) + "\n")
            with self.assertRaises(Damaged):
                screen.table_screen(path)


class EndedProgramCase(CompareCase):
    """A child (pid 8) does the same work and ends while its parent goes on."""

    CELL = ("softhsm", "fork", "inventory-cgroup")
    FORKED = "".join(
        [TRUTH.replace("run 7 7 end plain\n", "")]
        + [line.replace(" 7 7 ", " 8 8 ") for line in WORK.splitlines(True)]
        + ["run 7 7 end fork\n"])

    def report(self, ended=False, lacking=None):
        """Both programs, or (ended=True) only the parent's tables. lacking:
        the number of calls the report gives as missing from them."""
        report = inventory(times=1 if ended else 2)
        # The calls are counted either way.
        report["edges"] = inventory(times=2)["edges"]
        report["layer_totals"] = inventory(times=2)["layer_totals"]
        if ended:
            report["object_observations"]["sessions"] *= 2
        if lacking is not None:
            report["gaps"] = [{
                "module": None, "subject": "semantic calls unrouted",
                "reason": f"{lacking} calls shed without a route "
                          "(unobserved) with 0 bindings"}]
        return report

    def judged(self, report):
        self.cell(report, self.CELL, self.FORKED)
        return self.judge(cell=self.CELL)

    def test_all_rows_there(self):
        row, found = self.judged(self.report())
        self.assertTrue(row["pass"], row)

    def test_the_ended_programs_rows_only_up_to_the_stated_number(self):
        # Six calls are lacking from the mechanism table.
        row, _ = self.judged(self.report(ended=True, lacking=6))
        self.assertTrue(row["pass"], row)
        self.assertIn("R3: missing", row["detail"])
        for lacking in (None, 5):
            with self.subTest(lacking=lacking):
                row, found = self.judged(
                    self.report(ended=True, lacking=lacking))
                self.assertFalse(row["pass"], row)
                self.assertIn("mechanism rows lack 6", row["detail"])
                self.assertEqual(found["mechanism 0x251 calls"], 4)

    def test_one_call_taken_from_a_whole_report_is_red(self):
        # The gap every fork and exec report has: calls of the ended program
        # at no program. It says nothing about the tables.
        report = self.report()
        report["gaps"] = [{"module": "m0", "reason": "native witness rows 1",
                           "subject": "used by an unidentified caller image"}]
        for what, row_of in (
                ("key", lambda r: r["object_observations"]["key_operations"]),
                ("mechanism",
                 lambda r: r["semantic_edges"][0]["mechanisms"])):
            for i in range(len(row_of(report))):
                changed = json.loads(json.dumps(report))
                row = row_of(changed)[i]
                row["started" if what == "key" else "calls"] -= 1
                with self.subTest(what=what, i=i):
                    row, _ = self.judged(changed)
                    self.assertFalse(row["pass"], row)

    def test_the_parents_rows_may_never_be_short(self):
        report = self.report(ended=True, lacking=100)
        report["object_observations"]["key_operations"].pop(0)
        row, found = self.judged(report)
        self.assertFalse(row["pass"], row)
        self.assertIn("key sign generic_secret is 0", row["detail"])

    def test_more_than_the_driver_did_is_red(self):
        report = self.report(lacking=100)
        report["semantic_edges"][0]["mechanisms"][0]["calls"] += 1
        self.assertFalse(self.judged(report)[0]["pass"])

    def test_operations_without_a_key_are_part_of_what_is_lacking(self):
        report = self.report(ended=True, lacking=6)
        unbound = keyless("sign", 0x251, reason="unbound")
        report["object_observations"]["unknown_key_operations"].append(
            unbound)
        row, _ = self.judged(report)
        self.assertTrue(row["pass"], row)
        self.assertIn("key sign without a key 1", row["detail"])
        unbound["completed"] = 2
        self.assertFalse(self.judged(report)[0]["pass"])

    def test_rows_of_a_live_image_may_not_be_missing(self):
        report = self.report(ended=True, lacking=100)
        cell = ("softhsm", "plain", "inventory-pid")
        self.cell(report, cell, self.FORKED)
        self.assertFalse(self.judge(cell=cell)[0]["pass"])

    def test_rows_missing_in_every_cell_where_they_may_be_are_red(self):
        cells = (self.CELL, ("softhsm", "exec", "inventory-pid"))
        short = self.report(ended=True, lacking=100)
        exec_truth = self.FORKED.replace("run 8 8", "run 7 7", ).replace(
            "run 7 7 end fork", "run 7 7 end exec")
        lines = exec_truth.splitlines(True)
        cut = next(i for i, l in enumerate(lines) if "3.120" in l) + 1
        exec_truth = "".join(lines[:cut] + ["run 7 7 exec\n"] + lines[cut:])

        def judged(second):
            self.cell(short, cells[0], self.FORKED)
            self.cell(second, cells[1], exec_truth)
            missed = {}
            rows, _ = compare.compare(
                self.out, compare.Known(), cells, missed)
            return [row for row in rows
                    if row["cell"] == "same-numbers-missing-rows"]

        self.assertEqual(judged(self.report()), [])
        self.assertEqual(len(judged(short)), 1)

    def test_an_unseen_entry_is_printed(self):
        self.cell(self.report(), self.CELL, self.FORKED)
        known = self.known({"sessions closed": 9}, self.CELL)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), \
                mock.patch.dict(compare.SETS, {"full": (self.CELL,)}):
            self.assertEqual(compare.main(
                [str(self.out), "--known", str(known),
                 "--require", "full"]), 1)
        self.assertIn("not seen: softhsm.fork.inventory-cgroup R10 sessions "
                      "closed (listed as 9)", output.getvalue())


class WordSceneCase(CompareCase):
    """Calls can come before the hooks: every command must say partial."""

    CELL = ("softhsm", "asked", "profile-pid")

    def report(self, word):
        report = profile()
        report["evidence"]["completeness"] = word
        return report

    def test_only_partial_passes_whatever_is_missed(self):
        short = self.report("PARTIAL")
        del short["functions"][0]
        short["layer_totals"]["logical"]["calls"] -= 1
        short["cgroups"][0]["calls"] -= 1
        self.cell(short, self.CELL)
        self.passed(self.CELL)
        self.cell(self.report("COMPLETE"), self.CELL)
        self.assertIn("complete is COMPLETE", self.failed(cell=self.CELL))

    def test_more_than_the_driver_did_is_red(self):
        report = self.report("PARTIAL")
        report["functions"][0]["calls"] += 3
        self.cell(report, self.CELL)
        self.assertIn("calls above what the driver did",
                      self.failed(cell=self.CELL))


class ListCase(CompareCase):
    def judged(self, rows, found, version=None):
        path = self.out / "known.json"
        path.write_text(json.dumps({"schema": compare.SCHEMA, "rows": [
            dict(zip(("provider", "scene", "command"), CELL), issue="R9",
                 reason="made up", **row) for row in rows]}))
        known = compare.load_known(path)
        return compare.judge(found, known.get(CELL, {}), version,
                             known.may.get(CELL, ()))

    def test_a_second_set_counts_as_a_whole(self):
        rows = [{"numbers": {"sessions closed": 1}},
                {"may": True, "numbers": {"complete": "PARTIAL",
                                          "sessions closed": None}}]
        for found in ({"sessions closed": 1}, {"complete": "PARTIAL"}):
            self.assertEqual(self.judged(rows, found), [])
        for found in ({}, {"sessions closed": 1, "complete": "PARTIAL"},
                      {"complete": "COMPLETE"},
                      {"complete": "PARTIAL", "calls": 1}):
            self.assertTrue(self.judged(rows, found), found)

    def test_a_range_of_calls(self):
        rows = [{"numbers": {"calls": {"between": [0, 7]}, "errors": 2,
                             "calls C_Login": 1}}]
        for found in ({"calls": 0}, {"calls": 3, "errors": 9},
                      {"calls": 7, "errors": 2, "calls C_Login": 1}):
            self.assertEqual(self.judged(rows, found), [], found)
        for found in ({}, {"calls": 8}, {"calls": 7},
                      {"calls": 0, "programs": 0}):
            self.assertTrue(self.judged(rows, found), found)

    def test_a_sentence_that_must_be_printed(self):
        folder = self.out / "cells" / ".".join(CELL)
        self.cell("Hooked late: " + MODULE + ".\n", CELL)
        (folder / "report.txt").write_text(f"Hooked late: {MODULE}.\n")
        self.assertEqual(compare.unsaid(folder, ["Hooked late"]), [])
        (folder / "report.txt").write_text("Hooked late: /other.so.\n")
        self.assertEqual(len(compare.unsaid(folder, ["Hooked late"])), 1)

    def test_damaged_list(self):
        for numbers in ({}, {"calls": 1.5}, {"calls": {}},
                        {"calls": {"3.1": 1.5}}):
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
