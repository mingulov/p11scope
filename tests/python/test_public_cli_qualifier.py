# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Public CLI qualifier harness: expected-failure, summary, startup, ia32, cgroup.

Tests the shell qualifier's handling of known product gaps (expected-failure
with named reasons, unexpected-pass fails), the summary contract, the startup
bound default, ia32 split modes and cgroup force cleanup. Functions are
extracted from scripts/qualify-public-cli.sh (not copied) so the tests track
the real code.
"""

import ast
import json
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_public_cli_breadth as breadth
QUAL = ROOT / "scripts/qualify-public-cli.sh"


def verdict(text):
    """Keep only the lines a check emits: a failure is matched on its
    final exception line, never on traceback frames (a frame's source
    line would show a check's message text even when another error
    raised there)."""
    return "\n".join(line for line in text.splitlines()
                     if line and not line[0].isspace()
                     and not line.startswith("Traceback (most recent call last)"))


def extract_functions(*names):
    """Extract named shell functions plus REASON_* lines from the qualifier."""
    parts = []
    for name in names:
        proc = subprocess.run(
            ["sed", "-n", f"/^{name}()/,/^}}/p", str(QUAL)],
            capture_output=True, text=True, timeout=5)
        parts.append(proc.stdout)
    proc = subprocess.run(
        ["grep", "^REASON_", str(QUAL)],
        capture_output=True, text=True, timeout=5)
    parts.append(proc.stdout)
    return "\n".join(parts)


def run_shell(body, *, cwd):
    """Run body with extracted qualifier functions sourced, return CompletedProcess."""
    funcs = extract_functions("result", "summary", "emit_judged")
    script = funcs + "\n" + body
    return subprocess.run(
        ["bash", "-u", "-c", script],
        capture_output=True, text=True, timeout=10, cwd=str(cwd))


def write_results(tmp, rows):
    path = tmp / "results.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    return path


RECORDS = ROOT / "scripts" / "qualify_records.py"
RUN_ID = "test-run"


def stamp(tmp, cell):
    """The shell's run stamp for one leg (written before its inputs)."""
    subprocess.run(["python3", "-I", str(RECORDS), "stamp", str(Path(tmp) / (cell + ".stamp")),
                    RUN_ID, cell], check=True)


MODPATH = "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"
UNPROVEN = "original_file_unproven: kernel witness unavailable"
UNPROVEN_DIAGNOSED = UNPROVEN + ": kernel identity self-test failed at stage 'scope-write'"
NATIVE = ("the kernel did not confirm which program this is, so only calls matched to "
          "it are counted")


PUBLISHED_PIN = {"dev": [8, 1], "ino": 42, "sha256": "ab" * 32}
# cgroup-fork's LEDGER totals parent plus child; each member drives
# 250 x six calls plus seven setup/teardown entries.
INSIDE_LEDGER = "LEDGER " + json.dumps({
    "schema": "p11scope/public-cli-ledger/v1", "pid": 100, "complete": True,
    "functions": [{"name": n, "attempts": 500, "successful": 500}
                  for n in ("C_GenerateRandom", "C_DigestInit", "C_Digest",
                            "C_FindObjectsInit", "C_FindObjects",
                            "C_FindObjectsFinal")]})


OUTSIDE_LEDGER = "LEDGER " + json.dumps({
    "schema": "p11scope/public-cli-ledger/v1", "pid": 102, "complete": True,
    "functions": [{"name": n, "attempts": 500, "successful": 500}
                  for n in ("C_GenerateRandom", "C_DigestInit", "C_Digest",
                            "C_FindObjectsInit", "C_FindObjects",
                            "C_FindObjectsFinal")]})


GENERATIONS = {100: 5000, 101: 5001}


def workload_callers():
    """One live incarnation per workload process, activated."""
    return [{"id": cid, "pid": pid, "start_time": GENERATIONS[pid],
             "start_time_unit": "clock_ticks_since_boot", "retired": False,
             "image": {"authority": "native_exact"}}
            for cid, pid in (("c0", 100), ("c1", 101))]


def counted_edge(caller, module="m0", count=1507):
    return {"caller": caller, "module": module,
            "entries": {"count": count, "observation": "observed",
                        "saturated": False,
                        "coverage": {"state": "counted", "lossy": False}}}


def producer_counters(*, notes=False):
    """The coverage inputs every producer report carries
    (src/inventory/mod.rs: budgets.<resource>.refused and gaps_suppressed;
    notes_suppressed beside notes), at their healthy zero values."""
    counters = {"budgets": {resource: {"limit": 4096, "occupied": 0, "refused": 0}
                            for resource in ("callers", "modules", "edges", "endpoints")},
                "gaps_suppressed": 0}
    if notes:
        counters["notes_suppressed"] = 0
    return counters


def overlay_report():
    """The regressed 0-module overlay shape: the scan-pinned fallback
    dropped the found module. This must fail loudly (never
    expected-failure, never a pass): an empty view never qualifies.
    """
    return {
        "schema": "p11scope/inventory/v1",
        "scope": "cgroup",
        "modules": [],
        "callers": workload_callers(),
        "edges": [],
        "gaps": [
            {"caller": "c0", "module": None, "pid": 100,
             "reason": UNPROVEN_DIAGNOSED, "subject": MODPATH, "repeats": 12},
            {"caller": "c0", "module": None, "pid": 100,
             "reason": NATIVE, "subject": "program not confirmed by the kernel",
             "repeats": 11},
            {"caller": "c1", "module": None, "pid": 101,
             "reason": UNPROVEN, "subject": MODPATH, "repeats": 10},
            {"caller": "c1", "module": None, "pid": 101,
             "reason": NATIVE, "subject": "program not confirmed by the kernel",
             "repeats": 9},
        ],
        **producer_counters(),
    }


def overlay_published_report():
    """The qualified overlay shape: the owned module is published with
    inside edges and keeps the named unproven gap per inside caller
    (PARTIAL coverage via the gaps).
    """
    return {
        "schema": "p11scope/inventory/v1",
        "scope": "cgroup",
        "modules": [{"id": "m0",
                     "identity": {"device": {"major": 8, "minor": 1},
                                  "inode": 42, "sha256": "ab" * 32},
                     "admission": {"state": "admitted"}}],
        # Each refused caller recovers to an activated native owner
        # (recover and continue); a resting refusal fails the cell.
        "callers": workload_callers(),
        "edges": [counted_edge("c0"), counted_edge("c1")],
        "gaps": [
            {"caller": "c0", "module": None, "pid": 100,
             "reason": UNPROVEN_DIAGNOSED, "subject": MODPATH, "repeats": 12},
            {"caller": "c1", "module": None, "pid": 101,
             "reason": UNPROVEN, "subject": MODPATH, "repeats": 10},
        ],
        # The recovered settle refusals are typed notes (v0.7.2 I1).
        "notes": [
            {"kind": "activation_unsettled", "caller": "c0", "module": None,
             "pid": 100, "reason": NATIVE,
             "subject": "program not confirmed by the kernel", "repeats": 11},
            {"kind": "activation_unsettled", "caller": "c1", "module": None,
             "pid": 101, "reason": NATIVE,
             "subject": "program not confirmed by the kernel", "repeats": 9},
        ],
        **producer_counters(notes=True),
    }


def run_oracle(report, *, modfs="overlayfs", pin=None):
    """Run the loader's cgroup-inventory judge against a fixture report."""
    if pin is None:
        pin = {"dev": [0, 0], "ino": 0, "sha256": "00"}
    inside_wl = "READY pid=100\nCHILD pid=101\n%s\n" % INSIDE_LEDGER
    outside_wl = "READY pid=102\n%s\n" % OUTSIDE_LEDGER
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        stamp(tmp, "inventory-cgroup")
        # The product report: only from the run's private output directory.
        (tmp / ("run-" + RUN_ID)).mkdir()
        (tmp / ("run-" + RUN_ID) / "r.json").write_text(json.dumps(report))
        (tmp / "in.wl").write_text(inside_wl)
        (tmp / "out.wl").write_text(outside_wl)
        proc = subprocess.run(
            ["python3", "-I", str(RECORDS), "cgroup-inventory", "--stamp", "inventory-cgroup.stamp",
             "--run-id", RUN_ID, "--cell", "inventory-cgroup", "--report", "run-%s/r.json" % RUN_ID,
             "--inside-wl", "in.wl", "--outside-wl", "out.wl", "--pin", json.dumps(pin),
             "--inside-iters", "250", "--outside-iters", "500", "--module", MODPATH,
             "--module-fs", modfs, "--inside-pid", "100", "--inside-gen", str(GENERATIONS[100]),
             "--child-pid", "101", "--child-gen", str(GENERATIONS[101]), "--outside-pid", "102"],
            capture_output=True, text=True, timeout=30, cwd=str(tmp))
    return proc.returncode, verdict(proc.stdout + proc.stderr)


class SummaryTests(unittest.TestCase):
    def test_expected_failures_do_not_fail_summary(self):
        rows = [
            {"cell": "doctor", "pass": True, "detail": "rc=0",
             "qualification": "command-contract"},
            {"cell": "trace-pid", "pass": False, "detail": "smoke",
             "qualification": "nonqualifying"},
            {"cell": "run-short", "pass": False,
             "detail": "run exact loss; product fix lane: [failed] loss or unknown discovery_truncated",
             "qualification": "expected-failure"},
            {"cell": "profile-cgroup", "pass": False,
             "detail": "cgroup fork gaps; product fix lane: [failed] lossy",
             "qualification": "expected-failure"},
        ]
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            write_results(tmp, rows)
            proc = run_shell(
                "summary doctor trace-pid run-short profile-cgroup; echo EXIT=$?",
                cwd=tmp)
        self.assertIn("EXIT=2", proc.stdout,
                      f"summary must exit 2 (valid with smoke/expected), got: {proc.stdout}\n{proc.stderr}")
        # tmp is cleaned with its summary.txt; check via stdout (tee prints too).
        self.assertIn("terminal_rows_valid=True", proc.stdout)

    def test_unexpected_pass_fails_summary(self):
        rows = [
            {"cell": "doctor", "pass": True, "detail": "rc=0",
             "qualification": "command-contract"},
            {"cell": "run-short", "pass": True,
             "detail": "UNEXPECTED PASS (reason may have landed)",
             "qualification": "expected-failure"},
        ]
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            write_results(tmp, rows)
            proc = run_shell("summary doctor run-short; echo EXIT=$?", cwd=tmp)
        self.assertIn("EXIT=1", proc.stdout,
                      f"unexpected pass must fail summary with exit 1, got: {proc.stdout}\n{proc.stderr}")

    def test_qualified_failure_still_fails_summary(self):
        rows = [
            {"cell": "doctor", "pass": True, "detail": "rc=0",
             "qualification": "command-contract"},
            {"cell": "system", "pass": False, "detail": "loss",
             "qualification": "failed"},
        ]
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            write_results(tmp, rows)
            proc = run_shell("summary doctor system; echo EXIT=$?", cwd=tmp)
        self.assertIn("EXIT=1", proc.stdout,
                      f"qualified fail must exit 1, got: {proc.stdout}\n{proc.stderr}")


class EmitJudgedTests(unittest.TestCase):
    def test_gap_text_without_typed_record_stays_failed(self):
        # The wrapper files profile-cgroup expected-failure only from
        # the oracle's typed known-failure record (exact qualification
        # equality), never from a detail substring: a failed gap
        # verdict stays failed even when it names the gap class.
        oracle_row = json.dumps({
            "cell": "profile-cgroup", "pass": False,
            "detail": "lossy or unknown observation gap class",
            "qualification": "failed"})
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "results.jsonl").write_text("")
            body = f"emit_judged profile-cgroup 1 '{oracle_row}'; echo EMIT_RC=$?; cat results.jsonl"
            proc = run_shell(body, cwd=tmp)
        self.assertIn("EMIT_RC=1", proc.stdout,
                      f"untyped gap must stay failed with rc 1, got: {proc.stdout}\n{proc.stderr}")
        lines = [line for line in proc.stdout.splitlines() if line.startswith("{")]
        self.assertTrue(lines, f"no emitted row in: {proc.stdout}")
        row = json.loads(lines[-1])
        self.assertEqual(row["cell"], "profile-cgroup")
        self.assertFalse(row["pass"])
        self.assertEqual(row["qualification"], "failed")

    def test_typed_known_record_becomes_expected_failure(self):
        oracle_row = json.dumps({
            "cell": "profile-cgroup", "pass": False,
            "detail": "KNOWN-FAILING (KI-33): owned counts match; disclosed fork gap",
            "qualification": "expected-failure", "run_id": "emit-run-1"})
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "results.jsonl").write_text("")
            body = f"emit_judged profile-cgroup 1 '{oracle_row}'; echo EMIT_RC=$?; cat results.jsonl"
            proc = run_shell(body, cwd=tmp)
        self.assertIn("EMIT_RC=0", proc.stdout,
                      f"typed record must emit expected with rc 0, got: {proc.stdout}\n{proc.stderr}")
        # Last line should be the emitted row.
        lines = [line for line in proc.stdout.splitlines() if line.startswith("{")]
        self.assertTrue(lines, f"no emitted row in: {proc.stdout}")
        row = json.loads(lines[-1])
        self.assertEqual(row["cell"], "profile-cgroup")
        self.assertFalse(row["pass"])
        self.assertEqual(row["qualification"], "expected-failure")
        self.assertIn("product fix lane", row["detail"])
        self.assertEqual(row.get("run_id"), "emit-run-1")

    def test_nonqualifying_profile_cgroup_stays_failed(self):
        # Uncertain evidence on profile-cgroup is not the typed
        # record and is not a pass: it stays failed, never filed as
        # expected and never reported as an unexpected pass.
        oracle_row = json.dumps({
            "cell": "profile-cgroup", "pass": False,
            "detail": "shared, unresolved or unpinned module count domain",
            "qualification": "nonqualifying"})
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "results.jsonl").write_text("")
            body = f"emit_judged profile-cgroup 2 '{oracle_row}'; echo EMIT_RC=$?; cat results.jsonl"
            proc = run_shell(body, cwd=tmp)
        self.assertIn("EMIT_RC=1", proc.stdout,
                      f"nonqualifying must stay failed with rc 1, got: {proc.stdout}\n{proc.stderr}")
        lines = [line for line in proc.stdout.splitlines() if line.startswith("{")]
        self.assertTrue(lines, f"no emitted row in: {proc.stdout}")
        row = json.loads(lines[-1])
        self.assertEqual(row["cell"], "profile-cgroup")
        self.assertFalse(row["pass"])
        self.assertEqual(row["qualification"], "failed")
        self.assertNotIn("UNEXPECTED PASS", row["detail"])

    def test_qualified_pass_becomes_unexpected_pass(self):
        oracle_row = json.dumps({
            "cell": "profile-cgroup", "pass": True,
            "detail": "owned physical-provider counts match",
            "qualification": "owned-provider-counts"})
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "results.jsonl").write_text("")
            body = f"emit_judged profile-cgroup 0 '{oracle_row}'; echo EMIT_RC=$?; cat results.jsonl"
            proc = run_shell(body, cwd=tmp)
        lines = [line for line in proc.stdout.splitlines() if line.startswith("{")]
        self.assertTrue(lines, f"no emitted row in: {proc.stdout}\n{proc.stderr}")
        row = json.loads(lines[-1])
        self.assertEqual(row["qualification"], "expected-failure")
        self.assertTrue(row["pass"])
        self.assertIn("UNEXPECTED PASS", row["detail"])

    def test_unknown_failure_sig_stays_failed(self):
        oracle_row = json.dumps({
            "cell": "profile-cgroup", "pass": False,
            "detail": "some brand new failure mode never seen before",
            "qualification": "failed"})
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "results.jsonl").write_text("")
            body = f"emit_judged profile-cgroup 1 '{oracle_row}'; echo EMIT_RC=$?; cat results.jsonl"
            proc = run_shell(body, cwd=tmp)
        lines = [line for line in proc.stdout.splitlines() if line.startswith("{")]
        self.assertTrue(lines, f"no emitted row in: {proc.stdout}\n{proc.stderr}")
        row = json.loads(lines[-1])
        self.assertEqual(row["qualification"], "failed")
        self.assertFalse(row["pass"])

    def test_trace_cgroup_smoke_becomes_unexpected_pass(self):
        oracle_row = json.dumps({
            "cell": "trace-cgroup", "pass": False,
            "detail": "trace delivery/count checked with loss identity",
            "qualification": "nonqualifying"})
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "results.jsonl").write_text("")
            body = f"emit_judged trace-cgroup 2 '{oracle_row}'; echo EMIT_RC=$?; cat results.jsonl"
            proc = run_shell(body, cwd=tmp)
        lines = [line for line in proc.stdout.splitlines() if line.startswith("{")]
        self.assertTrue(lines, f"no emitted row in: {proc.stdout}\n{proc.stderr}")
        row = json.loads(lines[-1])
        self.assertEqual(row["qualification"], "expected-failure")
        self.assertTrue(row["pass"])
        self.assertIn("UNEXPECTED PASS", row["detail"])

    def test_promoted_cells_pass_oracle_lines_through(self):
        # run-short, run-cover and metrics-cgroup are qualified now:
        # the oracle line passes through untouched, never wrapped as
        # expected-failure.
        for cell in ("run-short", "run-cover", "metrics-cgroup"):
            oracle_row = json.dumps({
                "cell": cell, "pass": True,
                "detail": "owned physical-provider counts match",
                "qualification": "owned-provider-counts"})
            with tempfile.TemporaryDirectory() as raw:
                tmp = Path(raw)
                (tmp / "results.jsonl").write_text("")
                body = f"emit_judged {cell} 0 '{oracle_row}'; echo EMIT_RC=$?; cat results.jsonl"
                proc = run_shell(body, cwd=tmp)
            lines = [line for line in proc.stdout.splitlines() if line.startswith("{")]
            self.assertTrue(lines, f"no emitted row for {cell} in: {proc.stdout}\n{proc.stderr}")
            row = json.loads(lines[-1])
            self.assertEqual(row["qualification"], "owned-provider-counts", cell)
            self.assertTrue(row["pass"], cell)
            self.assertIn("EMIT_RC=0", proc.stdout, cell)

    def test_trace_gap_text_without_typed_record_stays_failed(self):
        # Like profile-cgroup: trace-cgroup files only from the
        # typed known-failure record, never from a detail substring.
        oracle_row = json.dumps({
            "cell": "trace-cgroup", "pass": False,
            "detail": "trace lossy or unknown observation gap class",
            "qualification": "failed"})
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "results.jsonl").write_text("")
            body = f"emit_judged trace-cgroup 1 '{oracle_row}'; echo EMIT_RC=$?; cat results.jsonl"
            proc = run_shell(body, cwd=tmp)
        self.assertIn("EMIT_RC=1", proc.stdout,
                      f"untyped gap must stay failed with rc 1, got: {proc.stdout}\n{proc.stderr}")
        lines = [line for line in proc.stdout.splitlines() if line.startswith("{")]
        self.assertTrue(lines, f"no emitted row in: {proc.stdout}\n{proc.stderr}")
        row = json.loads(lines[-1])
        self.assertEqual(row["qualification"], "failed")
        self.assertFalse(row["pass"])

    def test_trace_typed_known_record_becomes_expected_failure(self):
        oracle_row = json.dumps({
            "cell": "trace-cgroup", "pass": False,
            "detail": "KNOWN-FAILING (KI-33): trace lines match; disclosed fork gap",
            "qualification": "expected-failure", "run_id": "emit-run-1"})
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "results.jsonl").write_text("")
            body = f"emit_judged trace-cgroup 1 '{oracle_row}'; echo EMIT_RC=$?; cat results.jsonl"
            proc = run_shell(body, cwd=tmp)
        self.assertIn("EMIT_RC=0", proc.stdout,
                      f"typed record must emit expected with rc 0, got: {proc.stdout}\n{proc.stderr}")
        lines = [line for line in proc.stdout.splitlines() if line.startswith("{")]
        self.assertTrue(lines, f"no emitted row in: {proc.stdout}\n{proc.stderr}")
        row = json.loads(lines[-1])
        self.assertEqual(row["qualification"], "expected-failure")
        self.assertFalse(row["pass"])
        self.assertIn("product fix lane", row["detail"])
        self.assertEqual(row.get("run_id"), "emit-run-1")


class ForkQualificationContractTests(unittest.TestCase):
    """An ordinary fork disclosure and a count deficit must not look alike.

    The profile-cgroup fork shape (one admitted child gap, PARTIAL)
    qualifies as the known cgroup-fork failure only with exact owned
    counts; a shortfall against the independent ledger stays failed.
    The oracle and the extracted shell wrapper both run for real.
    """

    def judge(self, count, mutate=None):
        fixture = breadth.MetricsCgroupForkPinTests()

        def disclose(report, ledger, receipt):
            fixture.disclose_fork(report, ledger, report_calls=count,
                                  ledger_calls=500)
            if mutate is not None:
                mutate(report, ledger, receipt)

        result = fixture.run_case(disclose, cell="profile-cgroup", want=1,
                                    run_id="contract-run-1")
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            command = ("emit_judged profile-cgroup 1 "
                       + shlex.quote(json.dumps(result)))
            proc = run_shell(command, cwd=tmp)
            outcome = json.loads((tmp / "results.jsonl").read_text())
        self.assertFalse(outcome["pass"])
        return result, proc.returncode, outcome["qualification"]

    def test_equal_totals_keep_the_known_disclosure(self):
        result, rc, qual = self.judge(500)
        # The typed record, not a text match: the oracle itself
        # reports the known failure.
        self.assertEqual(result["qualification"], "expected-failure")
        self.assertEqual((rc, qual), (0, "expected-failure"))

    def test_disclosure_must_not_qualify_an_owned_count_deficit(self):
        for count in (499, 250):
            with self.subTest(observed_per_target=count):
                result, rc, qual = self.judge(count)
                self.assertEqual(result["qualification"], "failed")
                self.assertEqual((rc, qual), (1, "failed"))

    def test_exact_counts_with_unresolved_owner_stay_failed(self):
        # Devin repro 1: every count exact, but one target's
        # publishing module is unresolved, so the total is
        # unattributable and the typed record must not issue.
        def mutate(report, ledger, receipt):
            target = report["functions"][0]
            target["module"] = None
            target["module_unresolved"] = True

        result, rc, qual = self.judge(500, mutate)
        self.assertEqual(result["qualification"], "failed")
        self.assertNotIn("lossy or unknown observation gap class",
                         result["detail"])
        self.assertEqual((rc, qual), (1, "failed"))

    def test_exact_counts_with_digestless_owner_stay_failed(self):
        # Devin repro 2: every count exact, but one target's module
        # lacks its digest, so ownership is unpinned.
        def mutate(report, ledger, receipt):
            report["functions"][0]["module"]["sha256"] = None

        result, rc, qual = self.judge(500, mutate)
        self.assertEqual(result["qualification"], "failed")
        self.assertNotIn("lossy or unknown observation gap class",
                         result["detail"])
        self.assertEqual((rc, qual), (1, "failed"))

    def test_exact_counts_with_halted_kernel_stay_failed(self):
        # Devin repro 3: every count exact, but the kernel capture
        # halted, so the run's authority checks cannot pass.
        def mutate(report, ledger, receipt):
            report["evidence"]["kernel_control"]["capture_halted"] = True

        result, rc, qual = self.judge(500, mutate)
        self.assertEqual(result["qualification"], "failed")
        self.assertNotIn("lossy or unknown observation gap class",
                         result["detail"])
        self.assertEqual((rc, qual), (1, "failed"))


class TraceForkQualificationContractTests(unittest.TestCase):
    """The trace-cgroup fork disclosure files only by typed record.

    The honest shape (exact per-function lines, lone admitted
    descendant gap, PARTIAL) reports the known failure after every
    hard check passes; any contradiction stays failed. The oracle
    and the extracted shell wrapper both run for real.
    """

    GAP = "trace lossy or unknown observation gap class"

    @staticmethod
    def fork_stream(evidence_mut=None, **counts):
        text = breadth.trace_stream(calls_per_function=500)
        lines = text.splitlines(keepends=True)
        for i, line in enumerate(lines):
            if line.startswith("COUNT_EVIDENCE ") and counts:
                payload = json.loads(line[len("COUNT_EVIDENCE "):])
                payload.update(counts)
                lines[i] = "COUNT_EVIDENCE " + json.dumps(payload) + "\n"
            if line.startswith("EVIDENCE "):
                ev = json.loads(line[len("EVIDENCE "):])
                ev["gap_classes"]["observation"] = {
                    "status": "lossy", "causes": ["pid_descendant_gaps"]}
                ev["skipped"] = []
                ev["modules_skipped"] = []
                ev.update(completeness="PARTIAL",
                          verdict_detail="concrete_gap",
                          pid_descendant_gaps=1,
                          pid_descendant_gaps_admitted=1)
                if evidence_mut is not None:
                    evidence_mut(ev)
                lines[i] = "EVIDENCE " + json.dumps(ev) + "\n"
        return "".join(lines)

    def judge(self, stream):
        fixture = breadth.MetricsCgroupForkPinTests()

        def disclose(report, ledger, receipt):
            # 500 attempts per function plus the fork child line (the
            # JSON report mutations are ignored: the stream replaces
            # the report text).
            fixture.disclose_fork(report, ledger)

        result = fixture.run_case(disclose, cell="trace-cgroup", want=1,
                                  report_text=stream,
                                  run_id="contract-run-1")
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            command = ("emit_judged trace-cgroup 1 "
                       + shlex.quote(json.dumps(result)))
            proc = run_shell(command, cwd=tmp)
            outcome = json.loads((tmp / "results.jsonl").read_text())
        self.assertFalse(outcome["pass"])
        return result, proc.returncode, outcome["qualification"]

    def test_honest_fork_disclosure_files_typed(self):
        result, rc, qual = self.judge(self.fork_stream())
        self.assertEqual(result["qualification"], "expected-failure")
        self.assertIn("KNOWN-FAILING (KI-33)", result["detail"])
        self.assertEqual((rc, qual), (0, "expected-failure"))

    def test_fork_with_unproven_drain_stays_failed(self):
        # Devin repro: every line exact, but the drain proof is
        # missing, so the record must not issue.
        stream = self.fork_stream(lambda ev: ev.update(drain_proven=False))
        result, rc, qual = self.judge(stream)
        self.assertEqual(result["qualification"], "failed")
        self.assertNotIn(self.GAP, result["detail"])
        self.assertEqual((rc, qual), (1, "failed"))

    def test_fork_with_short_kernel_aggregate_stays_failed(self):
        # Devin repro: every line exact, but the kernel aggregate
        # disagrees with the delivered lines.
        stream = self.fork_stream(stats_returned=999)
        result, rc, qual = self.judge(stream)
        self.assertEqual(result["qualification"], "failed")
        self.assertNotIn(self.GAP, result["detail"])
        self.assertEqual((rc, qual), (1, "failed"))


class SingleFilingPathTests(unittest.TestCase):
    """One known-failure filing path: emit_judged files green
    expected-failure from exactly one site, guarded by the oracle's
    typed record (exact rc and qualification equality plus the run
    binding the sidecar authenticates). No detail-substring filing
    may exist: this test parses the wrapper, so reintroducing the
    mechanism fails even when behavior twins still pass."""

    REASONED_CELLS = ("profile-cgroup", "trace-cgroup")

    @staticmethod
    def body():
        return extract_functions("emit_judged")

    def test_no_detail_substring_filing(self):
        body = self.body()
        self.assertNotIn('case "$detail"', body)
        self.assertNotIn("known=1", body)

    def test_single_typed_filing_site(self):
        body = self.body()
        green = [line for line in body.splitlines()
                 if 'result "$cell" 0' in line
                 and "expected-failure" in line]
        self.assertEqual(len(green), 1,
                         f"exactly one green filing site, found: {green}")
        self.assertIn('[ "$qual" = "expected-failure" ]', body)
        self.assertIn('[ "$rc" = 1 ]', body)

    def test_green_filing_carries_the_run_binding(self):
        # The green site files the oracle row's run id for the
        # sidecar to authenticate, and refuses a record without
        # one instead of filing green.
        body = self.body()
        self.assertIn('expected-failure "$run_id"', body)
        self.assertIn('[ -z "$run_id" ]', body)
        self.assertIn("without run binding", body)

    def test_typed_only_matrix(self):
        # Behavior twin of the parse: gap texts never file on any
        # reasoned cell; the typed record always files, whatever its
        # detail says.
        gap_details = ("lossy or unknown observation gap class",
                       "trace lossy or unknown observation gap class",
                       "trace lossy or unknown observation (anything)")
        for cell in self.REASONED_CELLS:
            for detail in gap_details:
                with self.subTest(cell=cell, detail=detail):
                    row = json.dumps({"cell": cell, "pass": False,
                                      "detail": detail,
                                      "qualification": "failed"})
                    with tempfile.TemporaryDirectory() as raw:
                        tmp = Path(raw)
                        proc = run_shell(
                            f"emit_judged {cell} 1 '{row}'", cwd=tmp)
                        outcome = json.loads(
                            (tmp / "results.jsonl").read_text())
                    self.assertEqual(proc.returncode, 1)
                    self.assertEqual(outcome["qualification"], "failed")
            with self.subTest(cell=cell, typed=True):
                row = json.dumps({"cell": cell, "pass": False,
                                  "detail": "typed record, plain detail",
                                  "qualification": "expected-failure",
                                  "run_id": "matrix-run-1"})
                with tempfile.TemporaryDirectory() as raw:
                    tmp = Path(raw)
                    proc = run_shell(f"emit_judged {cell} 1 '{row}'", cwd=tmp)
                    outcome = json.loads(
                        (tmp / "results.jsonl").read_text())
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(outcome["qualification"], "expected-failure")
                self.assertEqual(outcome.get("run_id"), "matrix-run-1")
            with self.subTest(cell=cell, typed=True, run_binding=False):
                # A typed record without a run binding files failed:
                # no sidecar could authenticate the row downstream.
                row = json.dumps({"cell": cell, "pass": False,
                                  "detail": "typed record, plain detail",
                                  "qualification": "expected-failure"})
                with tempfile.TemporaryDirectory() as raw:
                    tmp = Path(raw)
                    proc = run_shell(f"emit_judged {cell} 1 '{row}'", cwd=tmp)
                    outcome = json.loads(
                        (tmp / "results.jsonl").read_text())
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(outcome["qualification"], "failed")
                self.assertIn("without run binding", outcome["detail"])


class ScriptTextTests(unittest.TestCase):
    def test_startup_bound_default_is_45(self):
        text = QUAL.read_text()
        self.assertIn("STARTUP_BOUND_S:-45", text,
                      "startup bound default must be 45s (7.2 measured 22-24s, 30s gives <20% margin)")
        self.assertNotIn("STARTUP_BOUND_S:-30", text,
                         "old 30s default must be gone")

    def test_expected_reasons_present(self):
        text = QUAL.read_text()
        for name in ("REASON_CGROUP", "REASON_TRACE_CGROUP",
                     "REASON_IA32"):
            self.assertIn(name, text, f"missing {name} with named product-gap reason")
        self.assertNotIn("REASON_RUN", text,
                         "run exact loss is fixed and qualified; its reason must be gone")
        self.assertNotIn("REASON_INVENTORY_OVERLAY", text,
                         "overlay empty view is fixed and qualified; its reason must be gone")
        self.assertNotIn("REASON_INVENTORY_7X", text,
                         "the decided no-witness shape qualifies; its reason must be gone")
        self.assertIn("product fix lane", text)

    def test_ia32_prereq_missing_is_expected(self):
        text = QUAL.read_text()
        # Default-mode prereq-missing branch must emit expected-failure, not failed.
        self.assertIn("REASON_IA32", text)
        # The old failed prereq message must be gone from the default branch
        # (ONLY mode still uses failed for missing prereq as a harness error).
        self.assertIn("P11SCOPE_PUBLIC_CLI_ONLY_IA32", text,
                      "ia32-only job mode must exist")
        self.assertIn("summary profile-pid-ia32 run-ia32", text,
                      "ia32-only mode must summarize exactly the two ia32 cells")

    def test_ia32_module_override_allowed(self):
        text = QUAL.read_text()
        self.assertIn("IA32_MODULE=${IA32_MODULE:-", text,
                      "IA32_MODULE must allow override for unpacked i386 copies")

    def test_ia32_only_mode_skips_the_amd64_probe(self):
        # The ia32-only job carries no amd64 provider (libsofthsm2:i386
        # cannot coexist with it), so ONLY_IA32 must select the i386
        # module before the amd64 --select-module probe runs.
        text = QUAL.read_text()
        use = text.index("MODULE=$IA32_MODULE")
        probe = text.index("--select-module")
        self.assertLess(use, probe,
                        "ONLY_IA32 must select IA32_MODULE before the amd64 probe")

    def test_cgroup_force_cleanup_present(self):
        text = QUAL.read_text()
        self.assertIn("cgroup.procs", text)
        self.assertIn("kill -KILL", text,
                      "cgroup cleanup must KILL leftover procs before retrying rmdir")
        self.assertIn("CGROUPS", text,
                      "owned cgroups must be tracked for EXIT cleanup")

    def test_inventory_gaps_fail_loudly(self):
        # The decided no-witness shape qualifies, so the inventory
        # branch maps every failure to failed: no expected-failure arm
        # may remain. The oracle still fails loudly on unnamed
        # owned-module gaps.
        text = QUAL.read_text()
        self.assertIn("inventory gaps about owned module", RECORDS.read_text(),
                      "the oracle must still fail loudly on unnamed owned-module gaps")
        anchor = 'detail="$detail observer_rc=$observer_rc"'
        start = text.index(anchor)
        branch = text[start:text.index("    return 0", start)]
        self.assertIn('result "$cell" 0 "$detail" failed', branch,
                      "inventory failures must stay failed")
        self.assertNotIn("expected-failure", branch,
                         "no inventory expected-failure arm may remain")
        self.assertNotIn("REASON_INVENTORY_7X", text,
                         "the inventory 7.x expected-failure reason must be gone")

    def test_inventory_overlay_published_shape_present(self):
        # The judge lives in the loader; the shell keeps the fs gate.
        text = QUAL.read_text() + RECORDS.read_text()
        self.assertNotIn("REASON_INVENTORY_OVERLAY", text,
                         "the overlay empty view is fixed; its reason must be gone")
        self.assertNotIn("inventory overlay unproven signature", text,
                         "the empty-view signature must be gone: it never qualifies")
        self.assertIn('module_fs=$(stat -f -c %T "$MODULE"', text,
                      "the overlay branch must be gated on the module fs")
        self.assertIn('modfs == "overlayfs"', text,
                      "the gate must use stat(1)'s spelling: GNU stat "
                      "prints 'overlayfs', never 'overlay'")
        self.assertIn("empty view never qualifies", text,
                      "the oracle must refuse an empty view on every filesystem")
        self.assertIn("overlay unproven caller cover", text,
                      "the published overlay shape must keep the named unproven gaps")
        self.assertIn("overlay published extra gap", text,
                      "unknown overlay gaps must fail loudly")


class ObserverGateTests(unittest.TestCase):
    """The inventory cell opens its workload gates only after the
    observer published pass 0 (its endpoints attached); a fixed sleep
    let a loaded host run the whole workload before attach."""

    def run_gate(self, stub, kind="inventory"):
        funcs = extract_functions("observer_gate")
        body = (
            ". '" + str(QUAL.parent / "owned-children.sh") + "'; READY_TICKS=60\n"
            "( %s ) 2> obs.err & pp=$!; register \"$pp\"\n"
            "sleep 30 & other=$!; register \"$other\"\n"
            "start=$(date +%%s%%N)\n"
            "if observer_gate %s obs.err \"$pp\" \"$other\"; then rc=0; else rc=1; fi\n"
            "end=$(date +%%s%%N)\n"
            "seen=$(grep -c '^p11scope: pass 0: ' obs.err || true)\n"
            "kill \"$pp\" \"$other\" 2>/dev/null; wait 2>/dev/null\n"
            "echo \"RC=$rc MS=$(( (end-start)/1000000 )) SEEN=$seen\"\n"
            % (stub, kind))
        with tempfile.TemporaryDirectory() as raw:
            proc = subprocess.run(["bash", "-u", "-c", funcs + "\n" + body],
                                  capture_output=True, text=True,
                                  timeout=30, cwd=raw)
        m = re.search(r"RC=(\d) MS=(\d+) SEEN=(\d+)", proc.stdout)
        self.assertIsNotNone(m, proc.stdout + proc.stderr)
        return int(m.group(1)), int(m.group(2)), int(m.group(3))

    def test_gate_waits_for_a_delayed_first_pass(self):
        rc, ms, seen = self.run_gate(
            "sleep 1.5; echo 'p11scope: capturing: x' >&2; sleep 1; "
            "echo 'p11scope: pass 0: committed' >&2; sleep 20")
        self.assertEqual(rc, 0)
        self.assertEqual(seen, 1, "the gate opened before pass 0")
        self.assertGreaterEqual(ms, 2400)

    def test_gate_stays_shut_when_the_observer_dies_before_pass_0(self):
        rc, _, seen = self.run_gate(
            "echo 'p11scope: capturing: x' >&2; sleep 1; exit 1")
        self.assertEqual(rc, 1)
        self.assertEqual(seen, 0)

    def test_other_kinds_open_on_capturing(self):
        rc, ms, _ = self.run_gate(
            "sleep 1; echo 'p11scope: capturing: x' >&2; sleep 20",
            kind="profile")
        self.assertEqual(rc, 0)
        self.assertGreaterEqual(ms, 900)

    def test_cgroup_capture_uses_the_gate(self):
        text = QUAL.read_text()
        body = text[text.index("cgroup_capture() {"):]
        body = body[:body.index("\n}\n")]
        self.assertTrue('observer_gate "$kind" "$cell.stderr" "$pp" '
                        '"$inside" "$outside"' in body,
                        "cgroup_capture must open its gates through observer_gate")
        self.assertFalse("sleep 2" in body,
                         "a fixed sleep must not stand in for the pass-0 gate")


def extract_inventory_invocation():
    """The cgroup cell's real judge invocation: the loader call line with
    its shell arguments, exactly as the qualifier runs it."""
    lines = QUAL.read_text().splitlines(keepends=True)
    found = [line for line in lines if 'python3 -I "$RECORDS" cgroup-inventory ' in line]
    if len(found) != 1:
        raise AssertionError("%d cgroup-inventory invocations" % len(found))
    return found[0]


class SignalChildTests(unittest.TestCase):
    """await_signal_child of owned-children.sh: only the named parent's own
    child is taken into custody."""

    def await_child(self, pidfile_value):
        body = (
            ". '" + str(QUAL.parent / "owned-children.sh") + "'; READY_TICKS=20\n"
            "sleep 30 & stranger=$!; register \"$stranger\"\n"
            "bash -c 'sleep 30 & echo $! > child.pid; wait' & parent=$!; register \"$parent\"\n"
            "until [ -s child.pid ]; do sleep 0.05; done\n"
            "printf '%%s' \"%s\" > named.pid\n"
            "if await_signal_child named.pid \"$parent\"; then rc=0; else rc=1; fi\n"
            "echo \"RC=$rc OWN=$([ \"$CUSTODY_CHILD\" = \"$(cat child.pid)\" ] && echo 1 || echo 0)\"\n"
            "kill \"$(cat child.pid)\" \"$parent\" \"$stranger\" 2>/dev/null; wait 2>/dev/null\n"
            % pidfile_value)
        with tempfile.TemporaryDirectory() as raw:
            proc = subprocess.run(["bash", "-u", "-c", body], capture_output=True,
                                  text=True, timeout=30, cwd=raw)
        return proc.stdout.strip()

    def test_the_parents_child_is_registered(self):
        self.assertEqual(self.await_child("$(cat child.pid)"), "RC=0 OWN=1")

    def test_a_process_of_another_parent_is_refused(self):
        self.assertEqual(self.await_child("$stranger"), "RC=1 OWN=0")


class GenerationHandoffTests(unittest.TestCase):
    """The shell hands each registered workload generation to the
    oracle in its own position; a swap fails the healthy cell."""

    def run_invocation(self, gen, childgen, report=None, optimize=False):
        body = (
            "cell=inventory-cgroup; ext=json; module_fs=overlayfs\n"
            "RECORDS=%s; RUN_ID=%s; output=run-$RUN_ID/$cell.$ext\n"
            "inside=100; child_owned=101; outside=102\n"
            "%sMODULE=%s\nbefore='%s'\ngen=%s; childgen=%s\n"
            "inside_iters=250; outside_iters=500\n%s"
            "echo RC=$?\ncat \"$cell.detail\"\n"
            % (RECORDS, RUN_ID, "export PYTHONOPTIMIZE=1\n" if optimize else "",
               MODPATH, json.dumps(PUBLISHED_PIN), gen, childgen,
               extract_inventory_invocation()))
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            stamp(tmp, "inventory-cgroup")
            (tmp / ("run-" + RUN_ID)).mkdir()
            (tmp / ("run-" + RUN_ID) / "inventory-cgroup.json").write_text(
                json.dumps(report or overlay_published_report()))
            (tmp / "inventory-cgroup-inside.wl").write_text(
                "READY pid=100\nCHILD pid=101\n%s\n" % INSIDE_LEDGER)
            (tmp / "inventory-cgroup-outside.wl").write_text(
                "READY pid=102\n%s\n" % OUTSIDE_LEDGER)
            proc = subprocess.run(["bash", "-u", "-c", body],
                                  capture_output=True, text=True,
                                  timeout=30, cwd=raw)
        return verdict(proc.stdout + proc.stderr)

    def test_registered_generations_qualify_in_order(self):
        out = self.run_invocation(GENERATIONS[100], GENERATIONS[101])
        self.assertIn("RC=0", out)
        self.assertIn("inventory cgroup: inside=100 child=101", out)

    def test_swapped_generations_fail_the_cell(self):
        out = self.run_invocation(GENERATIONS[101], GENERATIONS[100])
        self.assertIn("RC=1", out)
        self.assertIn("inside parent start time 5000 is not the "
                      "workload generation 5001", out)

    def test_live_line_fails_a_never_recovered_child_when_optimized(self):
        # Codex r6 F1: an inherited PYTHONOPTIMIZE must not strip the
        # checks on the real invocation.
        report = overlay_published_report()
        report["callers"][1]["image"]["authority"] = "scan_pinned"
        report["edges"][1]["entries"]["count"] = 0
        out = self.run_invocation(GENERATIONS[100], GENERATIONS[101],
                                  report=report, optimize=True)
        self.assertIn("RC=1", out)
        self.assertIn("native activation never recovered", out)

    def test_live_line_qualifies_a_healthy_report_when_optimized(self):
        out = self.run_invocation(GENERATIONS[100], GENERATIONS[101],
                                  optimize=True)
        self.assertIn("RC=0", out)

    def test_invocation_passes_parent_then_child(self):
        line = extract_inventory_invocation()
        self.assertIn('--inside-pid "$inside" --inside-gen "$gen" --child-pid "${child_owned}" '
                      '--child-gen "$childgen" --outside-pid "$outside"', line)


def qualifier_heredocs():
    """(invocation line, body) for every python heredoc in the qualifier."""
    lines = QUAL.read_text().splitlines()
    out = []
    for i, line in enumerate(lines):
        if "<<'PY'" in line:
            end = next(j for j in range(i + 1, len(lines)) if lines[j] == "PY")
            out.append((line, "\n".join(lines[i + 1:end])))
    return out


class OptimizationProofTests(unittest.TestCase):
    """No qualifier check depends on assert statements, and every python
    run (the remaining heredocs and every loader judge) is isolated from
    inherited PYTHON* settings."""

    def test_heredocs_found(self):
        # The record judges moved into the loader; four heredocs only
        # format rows, receipts and the summary, the fifth judges the
        # metrics short-lived twin reports, the sixth counts the calls of
        # the overlay cell, and two make the btrfs subvolumes and record the
        # facts of the one-file-identity cell (all isolated, assert-free).
        self.assertEqual(len(qualifier_heredocs()), 8)

    def test_no_heredoc_uses_assert_statements(self):
        bodies = [(line, body) for line, body in qualifier_heredocs()]
        bodies.append(("scripts/qualify_records.py", RECORDS.read_text()))
        for line, body in bodies:
            with self.subTest(invocation=line.strip()[:60]):
                tree = ast.parse(body)
                asserts = [node.lineno for node in ast.walk(tree)
                           if isinstance(node, ast.Assert)]
                self.assertEqual(asserts, [], "assert statements are stripped by -O")

    def test_every_heredoc_runs_isolated(self):
        for line, _ in qualifier_heredocs():
            with self.subTest(invocation=line.strip()[:60]):
                self.assertIn("python3 -I - ", line + " ")

    def test_every_loader_call_runs_isolated(self):
        text = QUAL.read_text()
        calls = [line for line in text.splitlines() if '"$RECORDS"' in line]
        self.assertGreaterEqual(len(calls), 8)
        for line in calls:
            with self.subTest(call=line.strip()[:80]):
                self.assertIn('python3 -I "$RECORDS" ', line)


class InventoryOverlayTests(unittest.TestCase):
    def test_overlay_published_shape_passes(self):
        rc, out = run_oracle(overlay_published_report(), pin=PUBLISHED_PIN)
        self.assertEqual(rc, 0, out)
        self.assertIn("inventory cgroup: inside=100 child=101 "
                      "outside=102 excluded module=m0 admission=admitted "
                      "unproven=2 gaps=2 notes=2", out)

    def test_overlay_published_shape_passes_unresolved(self):
        report = overlay_published_report()
        report["modules"][0]["admission"] = {"state": "unresolved"}
        rc, out = run_oracle(report, pin=PUBLISHED_PIN)
        self.assertEqual(rc, 0, out)
        self.assertIn("admission=unresolved unproven=2 gaps=2 notes=2", out)

    def test_overlay_empty_view_fails_loudly(self):
        # The regressed 0-module shape: no signature, no
        # expected-failure — an empty view never qualifies.
        rc, out = run_oracle(overlay_report())
        self.assertNotEqual(rc, 0, out)
        self.assertIn("empty view never qualifies", out)
        self.assertNotIn("inventory overlay unproven signature", out)

    def test_overlay_accepts_designed_collection_deadline_gap(self):
        # A pass that starts just before the run deadline is cancelled
        # mid-flight by the designed collection bound and honestly
        # records 'cgroup collection deadline reached' (once per gap
        # site, as the sibling transaction reasons). The published
        # shape must survive that reason and still qualify.
        report = overlay_published_report()
        report["gaps"].append(
            {"caller": None, "module": None, "pid": None, "budget": None,
             "reason": "cgroup collection deadline reached",
             "subject": "cgroup scope transaction incomplete",
             "repeats": 2})
        rc, out = run_oracle(report, pin=PUBLISHED_PIN)
        self.assertEqual(rc, 0, out)
        self.assertIn("unproven=2 gaps=3 notes=2", out)

    def test_overlay_branch_rejects(self):
        cases = []
        empty = overlay_report()
        cases.append(("empty-view", empty, "overlayfs",
                      "empty view never qualifies"))
        ext4 = overlay_report()
        cases.append(("ext4-empty", ext4, "ext4",
                      "empty view never qualifies"))
        dropped = overlay_published_report()
        dropped["gaps"] = [g for g in dropped["gaps"]
                           if g.get("caller") != "c1"
                           or g.get("reason") != UNPROVEN]
        cases.append(("dropped-unproven", dropped, "overlayfs",
                      "overlay unproven caller cover"))
        leaked = overlay_published_report()
        leaked["callers"].append(dict(workload_callers()[1], id="c2", pid=102))
        cases.append(("outside-leak", leaked, "overlayfs",
                      "outside workload leaked into cgroup inventory"))
        edgeless = overlay_published_report()
        edgeless["edges"] = []
        cases.append(("no-edge", edgeless, "overlayfs",
                      "no inside edge to owned module"))
        extra = overlay_published_report()
        extra["gaps"].append({"caller": None, "module": None, "pid": None,
                             "reason": "something new",
                             "subject": "novel gap", "repeats": 1})
        cases.append(("extra-gap", extra, "overlayfs",
                      "overlay published extra gap"))
        # Unproven member gaps degrade per caller without incompleting
        # the shared transaction, so this reason must fail loudly here
        # (a regression signal for the cgroup-scan lane), never hide.
        trunc = overlay_published_report()
        trunc["gaps"].append({"caller": None, "module": None, "pid": None,
                             "reason": "cgroup member scan was incomplete",
                             "subject": "cgroup scope transaction incomplete",
                             "repeats": 24})
        cases.append(("truncated-transaction", trunc, "overlayfs",
                      "overlay published extra gap"))
        subject = overlay_published_report()
        subject["gaps"][0]["subject"] = "/some/other/path.so"
        cases.append(("wrong-subject", subject, "overlayfs",
                      "overlay unproven subject"))
        refused = overlay_published_report()
        refused["modules"][0]["admission"] = {"state": "refused"}
        cases.append(("refused-admission", refused, "overlayfs",
                      "overlay owned provider admission"))
        for name, report, modfs, marker in cases:
            with self.subTest(name=name):
                rc, out = run_oracle(report, modfs=modfs, pin=PUBLISHED_PIN)
                self.assertNotEqual(rc, 0, out)
                self.assertIn(marker, out)
                self.assertNotIn("inventory overlay unproven signature",
                                 out)

    def test_bare_overlay_spelling_does_not_match(self):
        # stat(1) never emits the bare 'overlay' spelling (coreutils
        # S_MAGIC_OVERLAYFS prints 'overlayfs'); the gate must not
        # accept it, so a reintroduced misspelling fails loudly here
        # instead of misclassifying CI guests. The unresolved
        # admission qualifies only through the overlay gate.
        report = overlay_published_report()
        report["modules"][0]["admission"] = {"state": "unresolved"}
        rc, out = run_oracle(report, modfs="overlay", pin=PUBLISHED_PIN)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("owned provider not admitted", out)
        self.assertNotIn("inventory overlay unproven signature",
                         out)

    def test_owned_pass_path_still_passes(self):
        pin = {"dev": [8, 1], "ino": 42, "sha256": "ab" * 32}
        report = {
            "schema": "p11scope/inventory/v1",
            "scope": "cgroup",
            "modules": [{"id": "m0",
                         "identity": {"device": {"major": 8, "minor": 1},
                                      "inode": 42, "sha256": "ab" * 32},
                         "admission": {"state": "admitted"}}],
            "callers": workload_callers(),
            "edges": [counted_edge("c0"), counted_edge("c1")],
            "gaps": [],
            **producer_counters(),
        }
        rc, out = run_oracle(report, modfs="ext4", pin=pin)
        self.assertEqual(rc, 0, out)
        self.assertIn("inventory cgroup: inside=100 child=101 "
                      "outside=102 excluded module=m0 admission=admitted "
                      "unproven=0 gaps=0", out)


# Optimization level for the AST-compiled oracle pieces: -1 follows the
# interpreter, and the Optimized* classes below force 2 (asserts and
# docstrings stripped, as under python3 -OO).
COMPILE_OPTIMIZE = -1


def compile_oracle(module, label, mode):
    return compile(module, label, mode, optimize=COMPILE_OPTIMIZE)


def extract_handoff_oracle():
    """The run-prearm judge's source: the typed loader module."""
    return RECORDS.read_text()


def load_records():
    """Compile the whole loader module at COMPILE_OPTIMIZE (the module,
    not a copy; its __main__ guard keeps the command line from running)."""
    namespace = {"__name__": "qualify_records", "__file__": str(RECORDS)}
    exec(compile_oracle(ast.parse(RECORDS.read_text()), str(RECORDS), "exec"), namespace)
    return namespace


def load_handoff_pair():
    """assert_handoff_pair from the real loader."""
    return load_records()["assert_handoff_pair"]


def load_pre68_held():
    """assert_pre68_held from the real loader."""
    return load_records()["assert_pre68_held"]


def load_pre68_passive():
    """assert_pre68_passive from the real loader."""
    return load_records()["assert_pre68_passive"]


def load_prearm_counter():
    """completed_calls from the real loader."""
    return load_records()["completed_calls"]


def load_prearm_gate():
    """The loader's (3, 3, 1) trace-count gate: healthy (3, 3, 1)
    passes, any other count raises (an AssertionError subclass)."""
    return load_records()["check_trace_counts"]


def prearm_trace_lines(*, separator=" -> ", counts=(3, 3, 1)):
    """Synthetic held-twin trace text in the product's completed-call shape."""
    names = ("C_Initialize", "C_Finalize", "C_GetFunctionList")
    lines = []
    for name, want in zip(names, counts):
        for index in range(want):
            lines.append(f"00:00:0{index} loader (PID 100, TID 10{index}) "
                         f"{name}{separator}CKR_OK 10ns")
    return "\n".join(lines) + "\n"


def handoff_module(late, unattached, attached):
    """A pre-armed module record with the exact handoff window pair."""
    return {"attached_at_ns": attached,
            "unobserved_windows": [
                {"reason": "late_discovery",
                 "start_ns": late[0], "end_ns": late[1]},
                {"reason": "mapped_unattached",
                 "start_ns": unattached[0], "end_ns": unattached[1]},
            ]}


class HandoffPairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = staticmethod(load_handoff_pair())

    def test_strictly_earlier_undeclared_end_passes(self):
        # Today's real guest shape (review evidence: unattached end
        # strictly before the declared attach).
        self.check(handoff_module((100, 200), (100, 150), 200))

    def test_equal_undeclared_end_passes(self):
        # Same monotonic tick: the producer takes the undeclared
        # maximum independently of the declared maximum, so equality
        # is a correct disclosure (the old strict < failed it).
        self.check(handoff_module((100, 200), (100, 200), 200))

    def test_later_undeclared_end_passes(self):
        # A later undeclared attach is unordered against the declared
        # maximum by construction; failing it would reject a correct
        # fail-closed disclosure.
        self.check(handoff_module((100, 200), (100, 250), 200))

    def test_non_handoff_shapes_fail(self):
        late = {"reason": "late_discovery", "start_ns": 100, "end_ns": 200}
        unattached = {"reason": "mapped_unattached",
                      "start_ns": 100, "end_ns": 150}
        pre_attach = {"reason": "pre_attach", "start_ns": 100, "end_ns": 200}
        cases = {
            "swapped": {"attached_at_ns": 200,
                        "unobserved_windows": [unattached, late]},
            "single-pre-attach": {"attached_at_ns": 200,
                                  "unobserved_windows": [pre_attach]},
            "empty": {"attached_at_ns": 200, "unobserved_windows": []},
            "late-end-mismatch": {
                "attached_at_ns": 200,
                "unobserved_windows": [
                    {"reason": "late_discovery",
                     "start_ns": 100, "end_ns": 199},
                    unattached]},
            "split-starts": {
                "attached_at_ns": 200,
                "unobserved_windows": [
                    late,
                    {"reason": "mapped_unattached",
                     "start_ns": 101, "end_ns": 150}]},
            "end-before-start": {
                "attached_at_ns": 200,
                "unobserved_windows": [
                    late,
                    {"reason": "mapped_unattached",
                     "start_ns": 100, "end_ns": 99}]},
        }
        for name, module in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(AssertionError):
                    self.check(module)

    def test_handoff_pair_call_sites_are_the_two_pre68_twins(self):
        text = RECORDS.read_text()
        self.assertEqual(text.count("assert_handoff_pair("), 3,
                         "def plus exactly the held/passive pre-6.8 calls")

    def test_six_eight_plus_branch_is_unchanged(self):
        # The >= 6.8 path keeps its exact assertions: held [] and the
        # passive single pre_attach with end == attached_at.
        text = RECORDS.read_text()
        for line in (
            'require(held["unobserved_windows"] == [], PREARM_HELD, repr(held["unobserved_windows"]))',
            'require(len(windows) == 1 and windows[0]["reason"] == "pre_attach", PREARM_PASSIVE, repr(windows))',
            'require(windows[0]["end_ns"] == module["attached_at_ns"], PREARM_PASSIVE, repr(windows))',
        ):
            with self.subTest(line=line):
                self.assertIn(line, text)


class Pre68DispatchTests(unittest.TestCase):
    """The pre-6.8 twins accept exactly two disclosures each.

    The 6.6 overlay split either absorbs into the kept pre-arm object
    (the >= 6.8 shape) or joins live across the id change (the handoff
    pair). Each dispatch is AST-extracted from the shipped oracle and
    loaded per test, so a missing dispatch fails (not errors) here.
    """

    def test_pre68_held_exists_in_oracle(self):
        load_pre68_held()

    def test_pre68_passive_exists_in_oracle(self):
        load_pre68_passive()

    def test_held_accepts_merged_empty(self):
        check = load_pre68_held()
        self.assertEqual(
            check({"attached_at_ns": 200, "unobserved_windows": []}),
            "merged []")

    def test_held_accepts_handoff_pair(self):
        check = load_pre68_held()
        self.assertEqual(
            check(handoff_module((100, 200), (100, 150), 200)),
            "handoff pair")

    def test_held_rejects_other_shapes(self):
        check = load_pre68_held()
        cases = {
            "single-pre-attach": {
                "attached_at_ns": 200,
                "unobserved_windows": [
                    {"reason": "pre_attach",
                     "start_ns": 100, "end_ns": 200}]},
            "lone-late-discovery": {
                "attached_at_ns": 200,
                "unobserved_windows": [
                    {"reason": "late_discovery",
                     "start_ns": 100, "end_ns": 200}]},
            "broken-pair-end": handoff_module((100, 199), (100, 150), 200),
            "broken-pair-starts": handoff_module((100, 200), (101, 150), 200),
        }
        for name, module in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(AssertionError):
                    check(module)

    def test_held_absent_windows_fails_loud(self):
        # No silent pass on a missing disclosure: the merged arm reads
        # the key, exactly like the handoff arm does today.
        check = load_pre68_held()
        with self.assertRaises(KeyError):
            check({"attached_at_ns": 200})

    def test_passive_accepts_merged_pre_attach(self):
        check = load_pre68_passive()
        self.assertEqual(
            check({"attached_at_ns": 200, "unobserved_windows": [
                {"reason": "pre_attach",
                 "start_ns": 100, "end_ns": 200}]}),
            "merged pre_attach")

    def test_passive_accepts_handoff_pair(self):
        check = load_pre68_passive()
        self.assertEqual(
            check(handoff_module((100, 200), (100, 150), 200)),
            "handoff pair")

    def test_passive_rejects_other_shapes(self):
        check = load_pre68_passive()
        cases = {
            "empty": {"attached_at_ns": 200, "unobserved_windows": []},
            "pre-attach-end-mismatch": {
                "attached_at_ns": 200,
                "unobserved_windows": [
                    {"reason": "pre_attach",
                     "start_ns": 100, "end_ns": 199}]},
            "lone-late-discovery": {
                "attached_at_ns": 200,
                "unobserved_windows": [
                    {"reason": "late_discovery",
                     "start_ns": 100, "end_ns": 200}]},
            "broken-pair-end": handoff_module((100, 199), (100, 150), 200),
            "broken-pair-starts": handoff_module((100, 200), (101, 150), 200),
        }
        for name, module in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(AssertionError):
                    check(module)

    def test_passive_absent_windows_fails_loud(self):
        check = load_pre68_passive()
        with self.assertRaises(KeyError):
            check({"attached_at_ns": 200})

    def test_dispatch_call_sites_are_the_two_pre68_twins(self):
        text = RECORDS.read_text()
        self.assertEqual(text.count("assert_pre68_held("), 2,
                         "def plus exactly the held pre-6.8 call")
        self.assertEqual(text.count("assert_pre68_passive("), 2,
                         "def plus exactly the passive pre-6.8 call")


class PrearmExactnessTests(unittest.TestCase):
    """The run-prearm (3, 3, 1) gate executes the shipped oracle code.

    The counter and the count assertion are AST-extracted from the
    qualifier's run-prearm block (never copied), then run against
    synthetic trace text in the product's completed-call shape.
    """

    @classmethod
    def setUpClass(cls):
        cls.count = staticmethod(load_prearm_counter())
        cls.gate = staticmethod(load_prearm_gate())

    def gate_counts(self, text):
        return tuple(self.count(text, name)
                     for name in ("C_Initialize", "C_Finalize", "C_GetFunctionList"))

    def test_healthy_ascii_trace_passes_the_gate(self):
        # Seven completed calls in the product's ASCII shape count
        # exactly (3, 3, 1) and satisfy the shipped gate assertion.
        counts = self.gate_counts(prearm_trace_lines())
        self.assertEqual(counts, (3, 3, 1))
        self.gate(counts)

    def test_deficient_counts_fail_the_gate(self):
        # One missing C_Initialize completion counts (2, 3, 1): the
        # shipped gate rejects it.
        counts = self.gate_counts(prearm_trace_lines(counts=(2, 3, 1)))
        self.assertEqual(counts, (2, 3, 1))
        with self.assertRaises(AssertionError):
            self.gate(counts)

    def test_excess_counts_fail_the_gate(self):
        # One extra C_GetFunctionList completion counts (3, 3, 2):
        # the shipped gate rejects it.
        counts = self.gate_counts(prearm_trace_lines(counts=(3, 3, 2)))
        self.assertEqual(counts, (3, 3, 2))
        with self.assertRaises(AssertionError):
            self.gate(counts)

    def test_arrow_separator_counts_zero(self):
        # The wave1-early red shape: ASCII product text carries no
        # U+2192 arrow, so the shipped ASCII counter reads (0, 0, 0)
        # on arrow-shaped lines and the gate rejects it.
        counts = self.gate_counts(prearm_trace_lines(separator=" \u2192 "))
        self.assertEqual(counts, (0, 0, 0))
        with self.assertRaises(AssertionError):
            self.gate(counts)


STUB_ORACLE = """\
import json, os, sys
argv = sys.argv[1:]
open(os.environ["STUB_ARGS"], "w").write("\\n".join(argv))
cell = argv[argv.index("--cell") + 1]
print(json.dumps({"cell": cell, "pass": True, "detail": "stub",
                  "qualification": "owned-provider-counts"}))
"""


def run_judge_case(cell, release):
    """Run the real judge() with a stub oracle and stub uname; return argv seen."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        stub = tmp / "stub-oracle.py"
        stub.write_text(STUB_ORACLE)
        bindir = tmp / "bin"
        bindir.mkdir()
        fake_uname = bindir / "uname"
        fake_uname.write_text('#!/bin/sh\necho "$FAKE_RELEASE"\n')
        fake_uname.chmod(0o755)
        args_file = tmp / "argv.txt"
        funcs = extract_functions("result", "emit_judged", "judge",
                                  "clear_typed_sidecar")
        script = (funcs + "\n"
                  f'export ORACLE="{stub}" STUB_ARGS="{args_file}"\n'
                  f'export PATH="{bindir}:$PATH" FAKE_RELEASE="{release}"\n'
                  'export RUN_ID="test-run"\n'
                  f'judge report.json ledger.wl receipt.json "{cell}"; echo JUDGE_RC=$?\n')
        proc = subprocess.run(["bash", "-u", "-c", script],
                              capture_output=True, text=True, timeout=10,
                              cwd=str(tmp))
        assert "JUDGE_RC=0" in proc.stdout, proc.stdout + proc.stderr
        return args_file.read_text().splitlines()


class OptimizedCompile:
    """Re-run a run-prearm class with its oracle pieces compiled at
    optimize=2, so a check that -O would strip fails its negatives."""

    @classmethod
    def setUpClass(cls):
        global COMPILE_OPTIMIZE
        COMPILE_OPTIMIZE = 2
        super().setUpClass()

    @classmethod
    def tearDownClass(cls):
        global COMPILE_OPTIMIZE
        COMPILE_OPTIMIZE = -1
        super().tearDownClass()


class OptimizedHandoffPairTests(OptimizedCompile, HandoffPairTests):
    pass


class OptimizedPre68DispatchTests(OptimizedCompile, Pre68DispatchTests):
    pass


class OptimizedPrearmExactnessTests(OptimizedCompile, PrearmExactnessTests):
    pass


class OptimizeLevelProofTests(unittest.TestCase):
    def test_optimize_two_strips_assert_statements(self):
        # The Optimized* classes only prove something if optimize=2
        # really strips assert statements in this interpreter.
        global COMPILE_OPTIMIZE
        COMPILE_OPTIMIZE = 2
        try:
            exec(compile_oracle(ast.parse("assert False"), "<probe>", "exec"), {})
            COMPILE_OPTIMIZE = 0
            with self.assertRaises(AssertionError):
                exec(compile_oracle(ast.parse("assert False"), "<probe>", "exec"), {})
        finally:
            COMPILE_OPTIMIZE = -1


def prearm_trace(counts=(3, 3, 1)):
    names = ("C_Initialize", "C_Finalize", "C_GetFunctionList")
    rows = []
    for name, count in zip(names, counts):
        rows += ['1.0 "w" (PID 1, TID 1) %s -> CKR_OK 1.0us' % name] * count
    return rows


def prearm_evidence(windows, *, sources=("prearm", "scan"), attached=50,
                    extra=None):
    mods = [{"sources": ["scan"], "unobserved_windows": [],
             "attached_at_ns": 7}]
    mods.append({"sources": list(sources), "unobserved_windows": windows,
                 "attached_at_ns": attached})
    if extra:
        mods.append(extra)
    return {"discovery": mods}


PRE_ATTACH = [{"reason": "pre_attach", "start_ns": 10, "end_ns": 50}]
HANDOFF = [{"reason": "late_discovery", "start_ns": 10, "end_ns": 50},
           {"reason": "mapped_unattached", "start_ns": 10, "end_ns": 60}]


def prearm_twins():
    held_text = ["noise"] + prearm_trace() + [
        "EVIDENCE " + json.dumps(prearm_evidence([]))]
    passive_text = ["EVIDENCE " + json.dumps(prearm_evidence(PRE_ATTACH))]
    # The loader's real ledger: one row per completed pair, then one
    # summary (prearm-first-use.c).
    ledger = [json.dumps({"pair": n, "init_ns": 10 + n, "init_returned_ns": 20 + n,
                          "fini_returned_ns": 30 + n}) for n in range(3)]
    ledger.append(json.dumps({"initializes": 3, "finalizes": 3}))
    return {"held": [held_text, list(ledger)],
            "passive": [passive_text, list(ledger)]}


class WholePrearmBlockTests(unittest.TestCase):
    """The whole run-prearm judge of the loader against twin files,
    under the plain, -O and inherited-PYTHONOPTIMIZE interpreters, with
    a given kernel release."""

    MODES = (("plain", ["python3", "-I"], None),
             ("-O", ["python3", "-O", "-I"], None),
             ("PYTHONOPTIMIZE", ["python3"], {"PYTHONOPTIMIZE": "1"}))
    GE68 = "held [] with 3/3 ledger and 3/3/1 trace; passive keeps single pre_attach"

    def run_block(self, twins, release, argv, extra_env):
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            stamp(tmp, "run-prearm")
            # Product reports: only from the run's private output directory.
            private = tmp / ("run-" + RUN_ID)
            private.mkdir()
            for name, (text, ledger) in twins.items():
                (private / ("run-prearm-%s.txt" % name)).write_text("\n".join(text) + "\n")
                (tmp / ("run-prearm-%s.wl" % name)).write_text("\n".join(ledger) + "\n")
            env = None
            if extra_env is not None:
                import os
                env = {k: v for k, v in os.environ.items()
                       if not k.startswith("PYTHON")}
                env.update(extra_env)
            proc = subprocess.run(argv + [str(RECORDS), "run-prearm", "--stamp", "run-prearm.stamp",
                                          "--run-id", RUN_ID, "--kernel-release", release,
                                          "--held-report", str(private / "run-prearm-held.txt"),
                                          "--held-ledger", "run-prearm-held.wl",
                                          "--passive-report", str(private / "run-prearm-passive.txt"),
                                          "--passive-ledger", "run-prearm-passive.wl"],
                                  cwd=tmp, capture_output=True, text=True,
                                  timeout=30, env=env)
            return proc.returncode, verdict(proc.stdout + proc.stderr)

    def expect(self, twins, release, *, ok, marker):
        for label, argv, extra_env in self.MODES:
            with self.subTest(mode=label, release=release):
                rc, out = self.run_block(twins, release, argv, extra_env)
                if ok:
                    self.assertEqual(rc, 0, out)
                    self.assertEqual(out.strip(), marker)
                else:
                    self.assertNotEqual(rc, 0, out)
                    self.assertIn(marker, out)

    def test_healthy_twins_qualify_on_each_kernel_branch(self):
        for release in ("6.8.0", "6.12x", "7.2.9-200.fc44.x86_64"):
            self.expect(prearm_twins(), release, ok=True, marker=self.GE68)
        for release in ("6.7.12", "6.6.157"):
            self.expect(prearm_twins(), release, ok=True,
                        marker="pre-6.8 exact: held merged [], passive merged "
                               "pre_attach, 3/3 ledger and 3/3/1 trace")

    def test_handoff_pair_qualifies_only_before_6_8(self):
        twins = prearm_twins()
        twins["held"][0][-1] = "EVIDENCE " + json.dumps(prearm_evidence(HANDOFF))
        twins["passive"][0][-1] = "EVIDENCE " + json.dumps(prearm_evidence(HANDOFF))
        self.expect(twins, "6.6.0", ok=True,
                    marker="pre-6.8 exact: held handoff pair, passive handoff "
                           "pair, 3/3 ledger and 3/3/1 trace")
        self.expect(twins, "6.8.0", ok=False, marker="late_discovery")

    def test_duplicate_keys_fail(self):
        twins = prearm_twins()
        twins["held"][0][-1] = twins["held"][0][-1].replace(
            '"discovery": ', '"discovery": [], "discovery": ')
        self.expect(twins, "6.12.0", ok=False, marker="duplicate JSON key 'discovery'")
        twins = prearm_twins()
        twins["held"][1][-1] = twins["held"][1][-1].replace(
            '"initializes": 3', '"initializes": 2, "initializes": 3')
        self.expect(twins, "6.12.0", ok=False, marker="duplicate JSON key 'initializes'")

    def test_unparseable_release_fails(self):
        self.expect(prearm_twins(), "linux", ok=False,
                    marker="unparseable kernel release")

    def mutate_rows(self):
        def evidence(name, ev):
            def go(twins):
                twins[name][0][-1] = "EVIDENCE " + json.dumps(ev)
            return go

        def trace(counts):
            def go(twins):
                twins["held"][0][1:-1] = prearm_trace(counts)
            return go

        def ledger(row):
            def go(twins):
                twins["held"][1][-1] = json.dumps(row)
            return go

        def no_evidence(twins):
            twins["passive"][0] = ["no evidence here"]

        two_prearmed = prearm_evidence([], extra={"sources": ["prearm"],
                                                  "unobserved_windows": [],
                                                  "attached_at_ns": 1})
        return [
            ("no-evidence-line", no_evidence, "passive: no EVIDENCE line"),
            ("two-prearmed", evidence("held", two_prearmed), "one pre-armed module, got 2"),
            ("held-window", evidence("held", prearm_evidence(PRE_ATTACH)), "pre_attach"),
            ("held-no-scan", evidence("held", prearm_evidence([], sources=("prearm",))), "['prearm']"),
            ("ledger-short", ledger({"initializes": 2, "finalizes": 3}), "'initializes': 2"),
            ("ledger-fin", ledger({"initializes": 3, "finalizes": 4}), "'finalizes': 4"),
            ("trace-init", trace((2, 3, 1)), "(2, 3, 1)"),
            ("trace-fin", trace((3, 4, 1)), "(3, 4, 1)"),
            ("trace-gfl", trace((3, 3, 2)), "(3, 3, 2)"),
            ("passive-no-scan", evidence("passive", prearm_evidence(PRE_ATTACH, sources=("prearm",))), "['prearm']"),
            ("passive-empty", evidence("passive", prearm_evidence([])), "[]"),
            ("passive-two", evidence("passive", prearm_evidence(PRE_ATTACH * 2)), "pre_attach"),
            ("passive-reason", evidence("passive", prearm_evidence(
                [dict(PRE_ATTACH[0], reason="late_discovery")])), "late_discovery"),
            ("passive-end", evidence("passive", prearm_evidence(PRE_ATTACH, attached=51)), "'end_ns': 50"),
        ]

    def test_each_refused_twin_fails_on_each_kernel_branch(self):
        for name, mutate, marker in self.mutate_rows():
            for release in ("6.12.0", "6.6.0"):
                with self.subTest(row=name):
                    twins = prearm_twins()
                    mutate(twins)
                    self.expect(twins, release, ok=False, marker=marker)


class JudgeFlagTests(unittest.TestCase):
    """judge() passes --allow-66-discovery-gap only for its cell on 6.6."""

    FLAG = "--allow-66-discovery-gap"

    def test_flag_passed_for_select_endpoint_on_66(self):
        argv = run_judge_case("select-endpoint-system", "6.6.157-0606157-generic")
        self.assertIn(self.FLAG, argv)

    def test_flag_not_passed_for_select_endpoint_off_66(self):
        for release in ("7.3.1-070301-generic", "6.12.111-0612111-generic",
                        "6.1.188-0601188-generic", "6.60.1-060600-generic"):
            with self.subTest(release=release):
                argv = run_judge_case("select-endpoint-system", release)
                self.assertNotIn(self.FLAG, argv)

    def test_flag_not_passed_for_other_cells_on_66(self):
        for cell in ("counter-counts-system", "system", "select-endpoint-pid"):
            with self.subTest(cell=cell):
                argv = run_judge_case(cell, "6.6.157-0606157-generic")
                self.assertNotIn(self.FLAG, argv)


REFUSAL = ("counter-mode-unavailable-in-build: "
           "this build omits counter objects")
BOGUS_PID = "2147483647"


def run_counter_shell(body, *, cwd):
    """Run body with the qualifier's counter-refusal code extracted."""
    funcs = extract_functions("result", "counter_refused",
                              "counter_build_supported", "clear_typed_sidecar")
    const = subprocess.run(
        ["grep", "-E", "^COUNTER_(BUILD_REFUSAL|BOGUS_PID)=", str(QUAL)],
        capture_output=True, text=True, timeout=5)
    script = funcs + "\n" + const.stdout + "\n" + body
    return subprocess.run(
        ["bash", "-u", "-c", script],
        capture_output=True, text=True, timeout=10, cwd=str(cwd))


def write_fake_observer(path, stdout_text, stderr_text, rc, make_output=False):
    """A fake observer: canned stdout/stderr/rc, optional -o creation."""
    path.write_text(
        "#!/bin/sh\n"
        f"printf '%s' \"{stdout_text}\" \n"
        f"printf '%s' \"{stderr_text}\" >&2\n"
        + ("for arg in \"$@\"; do "
           "if [ \"$seen_o\" = 1 ]; then : > \"$arg\"; fi; "
           "if [ \"$arg\" = -o ]; then seen_o=1; else seen_o=0; fi; done\n"
           if make_output else "")
        + f"exit {rc}\n",
        encoding="utf-8")
    path.chmod(0o755)


class CounterRefusalTests(unittest.TestCase):
    def test_refusal_constant_matches_the_source_gate(self):
        gate = splitsources.read("src/attach/counter_banks.rs")
        self.assertIn(REFUSAL, gate,
                      "source build gate must emit the pinned refusal")
        script = QUAL.read_text(encoding="utf-8")
        match = re.search(r'^COUNTER_BUILD_REFUSAL="([^"]+)"', script, re.M)
        self.assertIsNotNone(match, "qualifier pins the refusal constant")
        self.assertEqual(match.group(1), REFUSAL)
        self.assertIn("REASON_COUNTER_SMALL", script)
        self.assertIn(BOGUS_PID, script,
                      "probe and refusal arm share one bogus pid")

    def test_counter_cells_run_through_the_refusal_wrapper(self):
        script = QUAL.read_text(encoding="utf-8")
        cells = ("counter-latency-mt",
                 "counter-counts-pid", "counter-timestamps-pid",
                 "counter-latency-pid", "counter-counts-system",
                 "counter-timestamps-system", "counter-latency-system",
                 "select-endpoint-pid", "select-endpoint-system")
        for cell in cells:
            with self.subTest(cell=cell):
                self.assertIn(f"counter_cell {cell} ", script,
                              f"{cell} must run through counter_cell")
        self.assertNotIn("gated counter-", script,
                         "no counter cell may bypass the wrapper")
        self.assertNotIn("gated select-endpoint-", script,
                         "no select-endpoint cell may bypass the wrapper")

    def test_probe_reads_the_exact_wide_refusal(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            fake = tmp / "observer-wide"
            write_fake_observer(fake, "", f"p11scope: {REFUSAL}\n", 1)
            body = (f"P={fake} OUT={tmp} "
                    "counter_build_supported; echo rc=$?")
            proc = run_counter_shell(body, cwd=tmp)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.strip().splitlines()[-1], "rc=1")

    def test_probe_passes_a_full_build_through(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            fake = tmp / "observer-full"
            write_fake_observer(fake, "", "p11scope: no such process\n", 1)
            body = (f"P={fake} OUT={tmp} "
                    "counter_build_supported; echo rc=$?")
            proc = run_counter_shell(body, cwd=tmp)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.strip().splitlines()[-1], "rc=0")

    def test_probe_refuses_an_impossible_success(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            fake = tmp / "observer-ok"
            write_fake_observer(fake, "", "", 0)
            body = (f"P={fake} OUT={tmp} "
                    "counter_build_supported; echo rc=$?")
            proc = run_counter_shell(body, cwd=tmp)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.strip().splitlines()[-1], "rc=64")

    def test_probe_refuses_a_noisy_refusal(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            fake = tmp / "observer-noisy"
            write_fake_observer(
                fake, "", f"p11scope: {REFUSAL}\nextra line\n", 1)
            body = (f"P={fake} OUT={tmp} "
                    "counter_build_supported; echo rc=$?")
            proc = run_counter_shell(body, cwd=tmp)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.strip().splitlines()[-1], "rc=64")

    def test_refused_cell_records_the_known_gap(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            fake = tmp / "observer-wide"
            write_fake_observer(fake, "", f"p11scope: {REFUSAL}\n", 1)
            out = tmp / "counter-counts-pid.json"
            body = (f"P={fake} "
                    "counter_refused counter-counts-pid profile "
                    "--mode metrics --counter-mode counts --pid 999 "
                    f"--duration 12 -o {out}")
            proc = run_counter_shell(body, cwd=tmp)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            rows = [json.loads(line) for line in
                    (tmp / "results.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 1, rows)
            row = rows[0]
            self.assertEqual(row["cell"], "counter-counts-pid")
            self.assertFalse(row["pass"])
            self.assertEqual(row["qualification"], "expected-failure")
            self.assertIn("SMALL build", row["detail"])
            self.assertNotIn("0.7.x", row["detail"])
            self.assertFalse(out.exists())

    def test_refused_cell_deletes_a_stale_sidecar_first(self):
        # The refusal path never runs the oracle: a leftover sidecar
        # from a reused output directory must be deleted before the
        # row is emitted, never trusted beside it.
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            fake = tmp / "observer-wide"
            write_fake_observer(fake, "", f"p11scope: {REFUSAL}\n", 1)
            out = tmp / "counter-counts-pid.json"
            stale = tmp / "counter-counts-pid.typed-failure.json"
            stale.write_text('{"cell": "counter-counts-pid", '
                             '"branch": "ambient_burst_exact_counts"}\n')
            body = (f"P={fake} "
                    "counter_refused counter-counts-pid profile "
                    "--mode metrics --counter-mode counts --pid 999 "
                    f"--duration 12 -o {out}")
            proc = run_counter_shell(body, cwd=tmp)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertFalse(stale.exists(), "stale sidecar survives refusal")

    def test_refused_cell_fails_a_full_style_error(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            fake = tmp / "observer-full"
            write_fake_observer(fake, "", "p11scope: no such process\n", 1)
            out = tmp / "counter-counts-pid.json"
            body = (f"P={fake} "
                    "counter_refused counter-counts-pid profile "
                    "--mode metrics --counter-mode counts --pid 999 "
                    f"--duration 12 -o {out}")
            proc = run_counter_shell(body, cwd=tmp)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            rows = [json.loads(line) for line in
                    (tmp / "results.jsonl").read_text().splitlines()]
            self.assertEqual(rows[0]["qualification"], "failed")

    def test_refused_cell_fails_an_unexpected_success(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            fake = tmp / "observer-ok"
            write_fake_observer(fake, "", "", 0, make_output=True)
            out = tmp / "counter-counts-pid.json"
            body = (f"P={fake} "
                    "counter_refused counter-counts-pid profile "
                    "--mode metrics --counter-mode counts --pid 999 "
                    f"--duration 12 -o {out}")
            proc = run_counter_shell(body, cwd=tmp)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            rows = [json.loads(line) for line in
                    (tmp / "results.jsonl").read_text().splitlines()]
            self.assertEqual(rows[0]["qualification"], "failed")

    def test_refused_cell_fails_stdout_noise(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            fake = tmp / "observer-noisy"
            write_fake_observer(fake, "stray output\n",
                                f"p11scope: {REFUSAL}\n", 1)
            out = tmp / "counter-counts-pid.json"
            body = (f"P={fake} "
                    "counter_refused counter-counts-pid profile "
                    "--mode metrics --counter-mode counts --pid 999 "
                    f"--duration 12 -o {out}")
            proc = run_counter_shell(body, cwd=tmp)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            rows = [json.loads(line) for line in
                    (tmp / "results.jsonl").read_text().splitlines()]
            self.assertEqual(rows[0]["qualification"], "failed")


def load_completed_calls():
    """completed_calls from the real loader."""
    return load_prearm_counter()


class CompletedCallsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.count = staticmethod(load_completed_calls())

    def test_counts_ascii_completed_calls(self):
        # Product trace is ASCII-only since 3cac05e06: " C_Foo -> CKR_OK ".
        text = (
            '13:03:29.479265 "w" (PID 1, TID 1) '
            "C_GetFunctionList -> CKR_OK 1.0us\n"
            '13:03:29.479266 "w" (PID 1, TID 1) '
            "C_Initialize -> CKR_OK 1.0ms\n"
            '13:03:29.479267 "w" (PID 1, TID 1) '
            "C_Finalize -> CKR_OK 1.0us\n"
        )
        self.assertEqual(self.count(text, "C_Initialize"), 1)
        self.assertEqual(self.count(text, "C_Finalize"), 1)
        self.assertEqual(self.count(text, "C_GetFunctionList"), 1)

    def test_oracle_uses_ascii_arrow(self):
        block = extract_handoff_oracle()
        self.assertIn('" -> "', block)
        self.assertNotIn("\\u2192", block)
        self.assertNotIn("→", block)


if __name__ == "__main__":
    unittest.main()
