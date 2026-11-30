#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Joint stall live cell twins: driver and script oracle.

The live cell (scripts/ci/joint-stall-live.sh) proves the Joint finish
neither stalls nor abandons under route pressure, refresh churn and fault
bursts. This suite pins its two owned parts without privileges:

- the refresh-churn driver (tests/fixtures/joint-stall/refresh-churn.c)
  builds warning-free, its --help/--dry-run need no provider, its
  --short mode fails closed on a missing provider, and its long mode
  alternates exec/reload with accumulated totals and an absolute
  deadline, driven against an in-suite stub provider;
- the script oracle (--check-run) accepts a healthy run and rejects a
  no-progress trip (with h0_below/staged_max/floor), an abandon, a slow
  run, a live-publication stderr line and a disposition error, plus
  malformed inputs; lane-stop conversions pass but are flagged as
  non-finish evidence, neighbouring distress subjects and the
  lane-stopped stderr line fail the wedge cell, and a non-object
  run.json yields a JSON verdict; the --summarize aggregation counts
  lane-stop and joint-finish runs, and KEY_OPS=1 on an unlinked binary
  reports nonqualifying rows; --self-test passes.

Healthy and mutation twins run unignored; no SoftHSM install is needed.
"""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DRIVER_SRC = ROOT / "tests" / "fixtures" / "joint-stall" / "refresh-churn.c"
SCRIPT = ROOT / "scripts" / "ci" / "joint-stall-live.sh"

# Mid-run lane-stop conversion subjects: counted as non-finish evidence,
# never gated (designed degradation).
LANE_STOP_SUBJECTS = (
    "joint finish abandoned for lane stop",
    "semantic lane stopped",
)

# Neighbouring joint-distress gap subjects: each appears only on a
# distress path, so each fails the wedge cell.
DISTRESS_SUBJECTS = (
    "joint finish settle bound reached",
    "joint finish held for exit",
    "retained joint publication timed out",
    "unfinished joint publication abandoned",
    "joint abandon commit failed",
    "joint wound-down failed",
)

LANE_STOPPED_STDERR = (
    "p11scope: the semantic lane stopped (test) but its unfinished "
    "joint publication still blocks the broad commit; "
    "the run cannot continue past it"
)

STUB_PROVIDER_C = r"""
/* Test-only stub PKCS#11 provider: immediate OK returns, no state. */
typedef unsigned long CK_RV;
typedef unsigned long CK_ULONG;
typedef unsigned long CK_SLOT_ID;
typedef unsigned long CK_SESSION_HANDLE;
typedef unsigned long CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { unsigned long mechanism; void *p; unsigned long len; } CK_MECHANISM;
CK_RV C_Initialize(void *a) { (void)a; return 0; }
CK_RV C_Finalize(void *a) { (void)a; return 0; }
CK_RV C_GetSlotList(int token, CK_SLOT_ID *slots, CK_ULONG *n) {
    (void)token;
    if (slots == 0 || n == 0 || *n < 1) return 1;
    slots[0] = 1; *n = 1; return 0;
}
CK_RV C_OpenSession(CK_SLOT_ID s, CK_FLAGS f, void *a, void *b, CK_SESSION_HANDLE *h) {
    (void)s; (void)f; (void)a; (void)b; *h = 42; return 0;
}
CK_RV C_CloseSession(CK_SESSION_HANDLE h) { (void)h; return 0; }
CK_RV C_DigestInit(CK_SESSION_HANDLE h, CK_MECHANISM *m) { (void)h; (void)m; return 0; }
CK_RV C_Digest(CK_SESSION_HANDLE h, CK_BYTE *in, CK_ULONG in_len, CK_BYTE *out, CK_ULONG *out_len) {
    (void)h; (void)in; (void)in_len; (void)out;
    if (out_len != 0) {
        *out_len = 32;
    }
    return 0;
}
"""


def run_ok(argv, **kwargs):
    proc = subprocess.run(argv, capture_output=True, text=True, **kwargs)
    return proc


class DriverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not DRIVER_SRC.exists():
            raise unittest.SkipTest(f"driver source missing: {DRIVER_SRC}")
        if shutil.which("gcc") is None:
            raise unittest.SkipTest("gcc required")
        cls.work = Path(tempfile.mkdtemp(prefix="joint-stall-driver-"))
        cls.exe = cls.work / "refresh-churn"
        proc = run_ok(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                       "-o", str(cls.exe), str(DRIVER_SRC), "-ldl"])
        if proc.returncode != 0:
            raise AssertionError(f"driver build failed: {proc.stderr}")
        stub_c = cls.work / "stub.c"
        stub_c.write_text(STUB_PROVIDER_C, encoding="utf-8")
        cls.stub = cls.work / "stub.so"
        proc = run_ok(["gcc", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra",
                       "-Werror", "-o", str(cls.stub), str(stub_c)])
        if proc.returncode != 0:
            raise AssertionError(f"stub build failed: {proc.stderr}")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def test_help_needs_no_provider(self):
        proc = run_ok([str(self.exe), "--help"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("PROVIDER", proc.stdout)

    def test_dry_run_needs_no_provider(self):
        proc = run_ok([str(self.exe), "--dry-run", "/nonexistent/x.so",
                       "5", "10", "60"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("total_ops=50", proc.stdout)
        self.assertIn("exec,reload,exec,reload", proc.stdout)

    def test_dry_run_rejects_bad_numbers(self):
        proc = run_ok([str(self.exe), "--dry-run", "/nonexistent/x.so",
                       "0", "10", "60"])
        self.assertEqual(proc.returncode, 2)

    def test_short_fails_closed_on_missing_provider(self):
        proc = run_ok([str(self.exe), "--short", "/nonexistent/x.so"])
        self.assertEqual(proc.returncode, 2)

    def test_short_ok_on_stub(self):
        proc = run_ok([str(self.exe), "--short", str(self.stub)])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertRegex(proc.stdout, r"LEDGER mode=short calls=2 ok=2 pid=\d+")

    def test_long_exec_reload_chain_accumulates(self):
        proc = run_ok([str(self.exe), str(self.stub), "4", "3", "30"],
                      timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        ledgers = [line for line in lines if line.startswith("LEDGER ")]
        dones = [line for line in lines if line.startswith("DONE ")]
        self.assertEqual(len(ledgers), 4, proc.stdout)
        self.assertEqual(len(dones), 1, proc.stdout)
        # Alternation: exec, reload, exec.
        self.assertIn("next=exec", ledgers[0])
        self.assertIn("next=reload", ledgers[1])
        self.assertIn("next=exec", ledgers[2])
        self.assertIn("next=done", ledgers[3])
        # Totals accumulate across the two exec images: 4 rounds x 3 ops.
        self.assertRegex(dones[0], r"rounds=4 ops=12 calls=24 ok=24")

    def test_long_deadline_cuts_with_rc1(self):
        proc = run_ok([str(self.exe), str(self.stub), "100000", "1000", "1"],
                      timeout=30)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("DONE ", proc.stdout)


class ScriptOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not SCRIPT.exists():
            raise unittest.SkipTest(f"script missing: {SCRIPT}")
        if not os.access(SCRIPT, os.X_OK):
            raise AssertionError("script is not executable")

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="joint-stall-oracle-"))

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def write(self, name, text):
        path = self.work / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def check(self, run_json, stderr_text, duration=30, wall=35,
              exit_code=0, slack=60):
        run_path = self.write("run.json", run_json)
        err_path = self.write("run.stderr", stderr_text)
        proc = run_ok([str(SCRIPT), "--check-run", run_path, err_path,
                       str(duration), str(wall), str(exit_code), str(slack)])
        try:
            payload = json.loads(proc.stdout)
        except ValueError:
            self.fail(f"oracle printed no JSON: {proc.stdout!r} {proc.stderr!r}")
        return proc.returncode, payload

    def test_help(self):
        proc = run_ok([str(SCRIPT), "--help"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("P11SCOPE OUTDIR", proc.stdout)

    def test_self_test_passes(self):
        proc = run_ok([str(SCRIPT), "--self-test"], timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("fail=0", proc.stdout)

    def test_script_lists_apt_prerequisites(self):
        text = SCRIPT.read_text(encoding="utf-8")
        for token in ("gcc", "python3", "softhsm2"):
            self.assertIn(token, text)

    def test_healthy_run_passes(self):
        rc, payload = self.check(
            '{"gaps": [], "observation": {"lifecycle": {"records": 5, "ring_loss": 0}}}',
            "")
        self.assertEqual(rc, 0, payload)
        self.assertTrue(payload["stall_ok"])
        self.assertTrue(payload["wedge_ok"])

    def test_trip_fails_with_watermarks(self):
        rc, payload = self.check(
            '{"gaps": [{"subject": "joint finish made no progress", '
            '"reason": "6s without progress across 10 polls in Audited; x; '
            'h0_below=Some(11), staged_max=None, floor=Some(7)"}]}',
            "joint finish made no progress for 6s across 10 polls")
        self.assertEqual(rc, 1, payload)
        self.assertFalse(payload["stall_ok"])
        self.assertFalse(payload["wedge_ok"])
        self.assertTrue(payload["no_progress"])
        trip = payload["trips"][0]
        self.assertEqual(trip["h0_below"], "11")
        self.assertIsNone(trip["staged_max"])
        self.assertEqual(trip["floor"], "7")

    def test_audit_trip_fails(self):
        rc, payload = self.check(
            '{"gaps": [{"subject": "joint audit made no progress", "reason": "x"}]}',
            "")
        self.assertEqual(rc, 1, payload)
        self.assertTrue(payload["no_progress"])

    def test_abandon_fails_wedge_only(self):
        rc, payload = self.check(
            '{"gaps": [{"subject": "joint finish abandoned for exit", "reason": "r"}]}',
            "")
        self.assertEqual(rc, 1, payload)
        self.assertTrue(payload["stall_ok"])
        self.assertFalse(payload["wedge_ok"])
        self.assertEqual(payload["abandons"], 1)

    def test_mutation_wrong_subject_passes(self):
        # A renamed subject must not trip the oracle: only the exact
        # production subjects fail.
        rc, payload = self.check(
            '{"gaps": [{"subject": "joint finish made progress", "reason": "x"}]}',
            "")
        self.assertEqual(rc, 0, payload)
        self.assertFalse(payload["no_progress"])

    def test_slow_run_fails_stall(self):
        rc, payload = self.check('{"gaps": []}', "", duration=30, wall=200)
        self.assertEqual(rc, 1, payload)
        self.assertFalse(payload["time_ok"])
        self.assertFalse(payload["stall_ok"])

    def test_live_publication_stderr_fails_wedge(self):
        rc, payload = self.check(
            '{"gaps": []}',
            "p11scope: live publication made no progress for 6 s; abandoned it")
        self.assertEqual(rc, 1, payload)
        self.assertTrue(payload["stderr_no_progress"])
        self.assertFalse(payload["wedge_ok"])
        # The cap can suppress a late gap, so stderr also fails the stall cell.
        self.assertFalse(payload["stall_ok"])

    def test_abandon_stderr_fails_wedge_only(self):
        rc, payload = self.check(
            '{"gaps": [], "gaps_suppressed": 1716}',
            "p11scope: abandoned the unfinished live publication, coverage is partial")
        self.assertEqual(rc, 1, payload)
        self.assertTrue(payload["stderr_abandon"])
        self.assertFalse(payload["stderr_no_progress"])
        self.assertTrue(payload["stall_ok"])
        self.assertFalse(payload["wedge_ok"])
        self.assertEqual(payload["gaps_suppressed"], 1716)

    def test_disposition_stderr_fails_wedge(self):
        rc, payload = self.check('{"gaps": []}',
                                 "joint finish disposition required",
                                 exit_code=1)
        self.assertEqual(rc, 1, payload)
        self.assertTrue(payload["stderr_disposition"])
        self.assertFalse(payload["wedge_ok"])

    def test_bad_json_fails(self):
        rc, _ = self.check("not json", "")
        self.assertEqual(rc, 1)

    def test_missing_run_json_fails(self):
        err_path = self.write("run.stderr", "")
        proc = run_ok([str(SCRIPT), "--check-run", str(self.work / "nope.json"),
                       err_path, "30", "35", "0", "60"])
        self.assertEqual(proc.returncode, 1)

    def test_lane_stop_runs_pass_as_non_finish_evidence(self):
        gaps = json.dumps(
            {"gaps": [{"subject": s, "reason": "x"}
                      for s in LANE_STOP_SUBJECTS]})
        rc, payload = self.check(gaps, "")
        self.assertEqual(rc, 0, payload)
        self.assertTrue(payload["stall_ok"])
        self.assertTrue(payload["wedge_ok"])
        self.assertTrue(payload["lane_stop"])

    def test_healthy_run_is_not_lane_stop(self):
        rc, payload = self.check('{"gaps": []}', "")
        self.assertEqual(rc, 0, payload)
        self.assertFalse(payload["lane_stop"])

    def test_distress_subjects_fail_wedge_only(self):
        for subject in DISTRESS_SUBJECTS:
            with self.subTest(subject=subject):
                rc, payload = self.check(
                    json.dumps({"gaps": [{"subject": subject,
                                          "reason": "x"}]}),
                    "")
                self.assertEqual(rc, 1, payload)
                self.assertTrue(payload["stall_ok"])
                self.assertFalse(payload["wedge_ok"])
                self.assertIn(subject, payload["distress"])

    def test_lane_stopped_stderr_fails_wedge_only(self):
        rc, payload = self.check('{"gaps": []}', LANE_STOPPED_STDERR)
        self.assertEqual(rc, 1, payload)
        self.assertTrue(payload["stall_ok"])
        self.assertFalse(payload["wedge_ok"])
        self.assertTrue(payload["stderr_lane_stopped"])

    def test_non_object_run_json_yields_json_verdict(self):
        for doc in ("[]", "42", '"x"', "null"):
            with self.subTest(doc=doc):
                rc, payload = self.check(doc, "")
                self.assertEqual(rc, 1, payload)
                self.assertIn("error", payload)
                self.assertFalse(payload["run_json_ok"])

    def write_stub_observer(self):
        stub = self.work / "noscope.sh"
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub.chmod(0o755)
        return str(stub)

    def key_ops_rows(self, outdir, extra_env):
        env = dict(os.environ)
        env.update(extra_env)
        proc = run_ok([str(SCRIPT), self.write_stub_observer(),
                       str(outdir)], env=env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rows = [json.loads(line) for line in
                (outdir / "results.jsonl").read_text(
                    encoding="utf-8").splitlines()]
        for row in rows:
            self.assertFalse(row["pass"], row)
            self.assertEqual(row["qualification"], "nonqualifying", row)
        return rows

    def test_key_ops_unlinked_reports_nonqualifying(self):
        rows = self.key_ops_rows(self.work / "linked-short",
                                 {"KEY_OPS": "1"})
        self.assertEqual([row["cell"] for row in rows],
                         ["stall-short-stops-linked",
                          "wedge-no-abandon-linked"])

    def test_key_ops_unlinked_long_reports_three_rows(self):
        rows = self.key_ops_rows(self.work / "linked-long",
                                 {"KEY_OPS": "1", "LONG": "1800"})
        self.assertEqual([row["cell"] for row in rows],
                         ["stall-short-stops-linked",
                          "wedge-no-abandon-linked",
                          "stall-long-1800-linked"])

    def test_summarize_counts_lane_stop_and_finish_runs(self):
        runs = self.work / "runs"
        runs.mkdir()
        (runs / "run-001.check.json").write_text(json.dumps(
            {"stall_ok": True, "wedge_ok": True, "run_json_ok": True,
             "subjects": [], "abandons": 0, "no_progress": False,
             "wall": 35, "duration": 30, "lane_stop": False}),
            encoding="utf-8")
        # Old-format lane-stop check (no lane_stop key): the subjects
        # alone must still exclude it from the finish claim.
        (runs / "run-002.check.json").write_text(json.dumps(
            {"stall_ok": True, "wedge_ok": True, "run_json_ok": True,
             "subjects": list(LANE_STOP_SUBJECTS), "abandons": 0,
             "no_progress": False, "wall": 36, "duration": 30}),
            encoding="utf-8")
        # A tripped run still executed a joint finish: it stays in the
        # finish count even though both cells fail on it.
        (runs / "run-003.check.json").write_text(json.dumps(
            {"stall_ok": False, "wedge_ok": False, "run_json_ok": True,
             "subjects": ["joint finish made no progress"],
             "abandons": 0, "no_progress": True,
             "wall": 40, "duration": 30, "lane_stop": False}),
            encoding="utf-8")
        (runs / "run-004.check.json").write_text("not json",
                                                 encoding="utf-8")
        (runs / "run-long.check.json").write_text(json.dumps(
            {"stall_ok": True, "run_json_ok": True, "subjects": [],
             "wall": 1825, "duration": 1800, "exit": 0,
             "no_progress": False, "abandons": 0, "lane_stop": False}),
            encoding="utf-8")
        results = self.work / "results.jsonl"
        proc = run_ok([str(SCRIPT), "--summarize", str(runs),
                       str(results), "", "testhost", "k6.1", "7",
                       "4", "1800", "0", "500", "2", "2", "0"])
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        rows = {row["cell"]: row for row in
                (json.loads(line) for line in
                 results.read_text(encoding="utf-8").splitlines())}
        for cell in ("stall-short-stops", "wedge-no-abandon"):
            self.assertIn(cell, rows)
            self.assertFalse(rows[cell]["pass"], rows[cell])
            self.assertIn("lane_stop_runs=1", rows[cell]["detail"])
            self.assertIn("joint_finish_runs=2", rows[cell]["detail"])
        self.assertTrue(rows["stall-long-1800"]["pass"])
        self.assertIn("lane_stop=False",
                      rows["stall-long-1800"]["detail"])

    def test_summarize_judges_stall_from_per_run_stops(self):
        # A wedge-only failure (abandons, stops fine) fails the wedge
        # cell but must not fail stall-short-stops, which judges stops.
        runs = self.work / "runs2"
        runs.mkdir()
        (runs / "run-001.check.json").write_text(json.dumps(
            {"stall_ok": True, "wedge_ok": False, "run_json_ok": True,
             "subjects": [], "abandons": 2, "no_progress": False,
             "wall": 35, "duration": 30, "lane_stop": False}),
            encoding="utf-8")
        results = self.work / "results2.jsonl"
        proc = run_ok([str(SCRIPT), "--summarize", str(runs),
                       str(results), "", "testhost", "k6.1", "7",
                       "1", "0", "0", "100", "0", "1", "skip"])
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        rows = {row["cell"]: row for row in
                (json.loads(line) for line in
                 results.read_text(encoding="utf-8").splitlines())}
        self.assertTrue(rows["stall-short-stops"]["pass"], rows)
        self.assertFalse(rows["wedge-no-abandon"]["pass"], rows)

    def test_summarize_refuses_zero_run_selection(self):
        # An empty run directory with runs=0 must fail closed: no
        # observed run ever qualifies.
        runs = self.work / "runs0"
        runs.mkdir()
        results = self.work / "results0.jsonl"
        proc = run_ok([str(SCRIPT), "--summarize", str(runs),
                       str(results), "", "testhost", "k6", "testseed",
                       "0", "0", "0", "100", "0", "0", "skip"])
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rows = [json.loads(line) for line in
                results.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(rows, "empty selection wrote no rows")
        for row in rows:
            self.assertFalse(row["pass"], row)

    def test_live_refuses_zero_runs(self):
        # RUNS=0 never reaches the live campaign: the shell refuses it
        # before any probe runs.
        env = dict(os.environ, RUNS="0")
        proc = subprocess.run(
            [str(SCRIPT), "/bin/true", str(self.work / "out")],
            capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("RUNS must be a positive integer",
                      proc.stdout + proc.stderr)

    def test_live_accepts_positive_runs(self):
        # A positive RUNS passes validation (it fails later on the
        # missing observer, which proves the check ran first).
        env = dict(os.environ, RUNS="50")
        proc = subprocess.run(
            [str(SCRIPT), "/nonexistent-observer", str(self.work / "out")],
            capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(proc.returncode, 77, proc.stdout + proc.stderr)

    def test_summarize_accepts_single_valid_run(self):
        runs = self.work / "runs1"
        runs.mkdir()
        (runs / "run-001.check.json").write_text(json.dumps(
            {"stall_ok": True, "wedge_ok": True, "run_json_ok": True,
             "subjects": [], "abandons": 0, "no_progress": False,
             "wall": 35, "duration": 30, "lane_stop": False}),
            encoding="utf-8")
        results = self.work / "results1.jsonl"
        proc = run_ok([str(SCRIPT), "--summarize", str(runs),
                       str(results), "", "testhost", "k6.1", "7",
                       "1", "0", "0", "100", "1", "0", "skip"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rows = {row["cell"]: row for row in
                (json.loads(line) for line in
                 results.read_text(encoding="utf-8").splitlines())}
        self.assertTrue(rows["stall-short-stops"]["pass"], rows)
        self.assertTrue(rows["wedge-no-abandon"]["pass"], rows)


if __name__ == "__main__":
    unittest.main()
