#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Uploaded-log privacy: one guard site collapses every failure to fixed text.

When any privacy canary fails, nothing derived from the capture is
uploaded or printed: no diagnostics, no keys, no counts objects, no event
text. Every checker/qualify CLI entry point is exactly
'raise SystemExit(guarded_main(main))'; guarded_main (in _canary_emit.py)
catches every exception, including AssertionError and message-carrying
SystemExit, and prints only 'privacy canary failed: <N> hits in <M>
files; diagnostics withheld' with code-formatted integers. Validator
messages still carry raw content in-process (disk verdicts need it); the
CLI boundary is the single collapse point, pinned structurally below.

Guard assertions (fixed message, zero planted bytes on stdout/stderr)
run the REAL scripts as subprocesses, never runpy, and the test never
catches the script's exception: a test-side try/except would mask a
bypassed guard (Devin fix5 #1). Detection assertions (the scan finds the
planted sentinel) call the scan functions directly and assert they raise;
they assert nothing about output. Each guard test has a committed mutant
proof: the same plant under Devin's exact mutant ('main()' outside the
guard) must leak the planted bytes to stderr.
"""
import ast
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.dont_write_bytecode = True
from _loader import load_path

capture_checker = load_path(ROOT / "scripts/check-capture-evidence.py", "capture_evidence")
canary_checker = load_path(ROOT / "scripts/check-canary-evidence.py", "canary_evidence")
e16_qualify = load_path(ROOT / "scripts/qualify-e16-surfaces.py", "e16_qualify")
fixtures = load_path(ROOT / "tests/python/test_canary_evidence.py", "canary_fixtures")
import _canary_emit as emit

FIXED_FAILURE = "privacy canary failed: 1 hits in 1 files; diagnostics withheld"


def build_profile_document():
    """A valid default-safe-profile capture, mirroring the checker self-test."""
    chk = capture_checker
    version = chk.evidence_fixture(
        chk.VERSION_SURFACES_SCANNED,
        sources=("scan", "manifest"),
        discovery_skipped=0,
    )
    version["discovery"][0]["tables"] = chk.version_tables_fixture(chk.VERSION_TABLES_SCANNED)
    version["surfaces"] = chk.canary_surface_dicts(
        version["discovery"][0]["path"], chk.MATRIX_SCAN_BASELINE_LP64)
    version.update(
        table_entries=1056, slots=104, attached_probes=208, vendor_interfaces=1,
        interface_list="ok", discovery_conflicts=1)
    version["discovery"][0]["corroboration"] = ["conflict"]
    safe = chk.document_fixture(copy.deepcopy(version))
    safe["evidence"].update(chk.SAFE_ALLOWANCES)
    chk.settle_fixture_verdict(safe)
    chk.validate_canary("default-safe-profile", safe)
    return safe


def run_canary_cli(lane, document, directory, tag):
    """Run the canary checker exactly as verify-canaries.sh does, to files."""
    output = directory / f"{tag}.output"
    output.write_text(json.dumps(document))
    stdout_log = directory / f"{tag}.stdout.log"
    stderr_log = directory / f"{tag}.stderr.log"
    with open(stdout_log, "wb") as out, open(stderr_log, "wb") as err:
        result = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts/check-capture-evidence.py"),
             "canary", lane, str(output), "64"],
            stdout=out, stderr=err, cwd=ROOT)
    return result.returncode, stdout_log.read_bytes(), stderr_log.read_bytes()


def run_hostile_cli(manifest, log, directory, tag):
    """Run check-canary-evidence --hostile-starts as a real subprocess."""
    stdout_log = directory / f"{tag}.stdout.log"
    stderr_log = directory / f"{tag}.stderr.log"
    with open(stdout_log, "wb") as out, open(stderr_log, "wb") as err:
        result = subprocess.run(
            [sys.executable, "-I",
             str(ROOT / "scripts/check-canary-evidence.py"),
             "--hostile-starts", str(manifest), str(log), "4242", "64"],
            stdout=out, stderr=err, cwd=ROOT)
    return result.returncode, stdout_log.read_bytes(), stderr_log.read_bytes()


def run_dump_cli(argv, directory, tag):
    """Run dump-owned-bpf-maps.py as a real subprocess."""
    stdout_log = directory / f"{tag}.stdout.log"
    stderr_log = directory / f"{tag}.stderr.log"
    with open(stdout_log, "wb") as out, open(stderr_log, "wb") as err:
        result = subprocess.run(
            [sys.executable, "-I",
             str(ROOT / "scripts/dump-owned-bpf-maps.py"), *argv],
            stdout=out, stderr=err, cwd=ROOT)
    return result.returncode, stdout_log.read_bytes(), stderr_log.read_bytes()


def run_qualify_verify_cli(artifacts, directory, tag):
    """Run qualify-e16-surfaces verify as a real subprocess."""
    stdout_log = directory / f"{tag}.stdout.log"
    stderr_log = directory / f"{tag}.stderr.log"
    with open(stdout_log, "wb") as out, open(stderr_log, "wb") as err:
        result = subprocess.run(
            [sys.executable, "-I",
             str(ROOT / "scripts/qualify-e16-surfaces.py"),
             "verify", "--artifacts", str(artifacts)],
            stdout=out, stderr=err, cwd=ROOT)
    return result.returncode, stdout_log.read_bytes(), stderr_log.read_bytes()


# Extra tree files each mutant copy needs beside the script itself: the
# scripts resolve sibling inputs relative to __file__, so the mutant runs
# in a tmpdir with its import closure staged next to it. _canary_emit.py
# is always staged; a missing sibling fails the mutant proof loudly (no
# leak without the plant reaching the raise), never silently.
_MUTANT_CLOSURE = {
    "scripts/check-capture-evidence.py": [],
    "scripts/dump-owned-bpf-maps.py": [],
    "scripts/check-canary-evidence.py": [
        "scripts/check-bpf-map-defs.py",
        "scripts/fixtures/canary_workload.c",
        "scripts/fixtures/privacy-stack-workload.c",
    ],
    "scripts/qualify-e16-surfaces.py": [
        "scripts/_loader.py",
        "scripts/system-scope-receipt.py",
        "scripts/system-scope-measure.py",
        "scripts/check-capture-evidence.py",
    ],
}
_GUARD_LINE = "raise SystemExit(guarded_main(main))"
_MUTANT_LINE = "raise SystemExit(main())"


def run_mutant_cli(rel, argv, directory, tag):
    """Run Devin's exact mutant: the same script with main() unguarded.

    Copies the script plus its import closure into a directory, rewrites
    exactly the guard entry line to a direct main() call, and runs the
    real CLI there. The plant must leak to stderr: if the guard test
    cannot see the leak under this mutant, it cannot see a bypass.
    """
    import shutil

    stage = directory / f"{tag}-mutant"
    stage.mkdir()
    src = (ROOT / rel).read_text()
    old = f"    {_GUARD_LINE}\n"
    assert src.count(old) == 1, f"{rel}: guard entry line is not unique"
    (stage / Path(rel).name).write_text(src.replace(old, f"    {_MUTANT_LINE}\n"))
    shutil.copy(ROOT / "scripts/_canary_emit.py", stage / "_canary_emit.py")
    for extra in _MUTANT_CLOSURE[rel]:
        target = stage / Path(extra).name
        if extra.startswith("scripts/fixtures/"):
            (stage / "fixtures").mkdir(exist_ok=True)
            target = stage / "fixtures" / Path(extra).name
        shutil.copy(ROOT / extra, target)
    stdout_log = directory / f"{tag}.mutant.stdout.log"
    stderr_log = directory / f"{tag}.mutant.stderr.log"
    with open(stdout_log, "wb") as out, open(stderr_log, "wb") as err:
        result = subprocess.run(
            [sys.executable, "-I", str(stage / Path(rel).name), *argv],
            stdout=out, stderr=err, cwd=ROOT)
    return result.returncode, stdout_log.read_bytes(), stderr_log.read_bytes()


class CapturePrivacyRedactionTests(unittest.TestCase):
    maxDiff = 4096

    @classmethod
    def setUpClass(cls):
        canary_checker.initialize(64)

    # -- The single emit function: exact message, integer-only counts. --

    def test_emit_renders_exact_default(self):
        self.assertEqual(emit.render_privacy_failure(), FIXED_FAILURE)
        self.assertEqual(
            emit.FAILURE_MESSAGES,
            {"canary_failed": (
                "privacy canary failed: {hits} hits in {files} files; "
                "diagnostics withheld")})

    def test_emit_renders_counts(self):
        self.assertEqual(
            emit.render_privacy_failure(hits=3, files=2),
            "privacy canary failed: 3 hits in 2 files; diagnostics withheld")

    def test_emit_rejects_non_integer_counts(self):
        for bad in ("1", True, False, -1, 10 ** 6, 1.0, None, b"1", [1]):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    emit.render_privacy_failure(hits=bad)
                with self.assertRaises(TypeError):
                    emit.render_privacy_failure(files=bad)

    def test_emit_exits_nonzero_with_only_fixed_line(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            stdout_log = directory / "emit.stdout.log"
            stderr_log = directory / "emit.stderr.log"
            with open(stdout_log, "wb") as out, open(stderr_log, "wb") as err:
                result = subprocess.run(
                    [sys.executable, "-I", "-c",
                     "import sys; sys.path.insert(0, 'scripts');"
                     "from _canary_emit import emit_privacy_failure;"
                     "emit_privacy_failure()"],
                    stdout=out, stderr=err, cwd=ROOT)
            stdout, stderr = stdout_log.read_bytes(), stderr_log.read_bytes()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(stdout, b"")
        self.assertEqual(stderr, (FIXED_FAILURE + "\n").encode())

    # -- Planted secrets: every failure is exactly the fixed message. --

    def assert_fixed_failure(self, code, stdout, stderr, secrets):
        self.assertEqual(code, 1)
        self.assertEqual(stdout, b"")
        self.assertEqual(stderr, (FIXED_FAILURE + "\n").encode())
        for secret in secrets:
            self.assertNotIn(secret, stdout + stderr)

    def test_clean_capture_passes_control(self):
        with tempfile.TemporaryDirectory() as directory:
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile", build_profile_document(),
                Path(directory), "control")
        self.assertEqual(code, 0, stderr.decode()[-500:])
        self.assertEqual(stdout, b"")
        self.assertEqual(stderr, b"")

    def test_value_leak_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        secret = pin.decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            document = build_profile_document()
            document["evidence"]["slots"] = secret
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile", document, Path(directory), "value-leak")
        self.assert_fixed_failure(code, stdout, stderr, [pin])

    def test_dict_leak_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        secret = pin.decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            document = build_profile_document()
            document["evidence"]["interface_selection"]["leak"] = secret
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile", document, Path(directory), "dict-leak")
        self.assert_fixed_failure(code, stdout, stderr, [pin])

    def test_key_leak_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        secret = pin.decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            document = build_profile_document()
            document["evidence"][secret] = 1
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile", document, Path(directory), "key-leak")
        self.assert_fixed_failure(code, stdout, stderr, [pin])

    # -- Detection: the scan finds each planted shape (direct calls). --
    #
    # These assert the scan RAISES on the plant; they assert nothing about
    # output. Guard behavior (fixed message, zero bytes) is asserted only
    # by the real-CLI tests below: a test-side catch around output
    # assertions would mask a bypassed guard.

    def test_key_path_leak_detected(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "evil-path.output"
            artifact.write_bytes(
                json.dumps({"outer": {"pause_" + pin.decode("ascii"): 1}}).encode() + b"\n")
            with self.assertRaises(AssertionError):
                canary_checker.assert_final_artifact_privacy([artifact])

    def test_rv_counts_key_leak_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        secret = pin.decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            document = build_profile_document()
            document["evidence"]["selected_detail"] = self._detail_fragment(
                {"C_Initialize": 1, secret: 2})
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile", document, Path(directory), "rvcounts-key")
        self.assert_fixed_failure(code, stdout, stderr, [pin])

    def test_nonascii_leak_absent_from_logs(self):
        secret = "éüß"
        with tempfile.TemporaryDirectory() as directory:
            document = build_profile_document()
            document["evidence"]["selected_detail"] = self._detail_fragment({secret: 1})
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile", document, Path(directory), "rvcounts-unicode")
        self.assert_fixed_failure(code, stdout, stderr, [secret.encode()])

    def test_digit_string_leak_absent_from_logs(self):
        secret = "01234567890123456789012"
        with tempfile.TemporaryDirectory() as directory:
            document = build_profile_document()
            document["evidence"][secret] = 1
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile", document, Path(directory), "digit-key")
        self.assert_fixed_failure(code, stdout, stderr, [secret.encode()])

    def test_surface_pin_detected(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "evil.json"
            artifact.write_bytes(b'{"note": "prefix-' + pin + b'-suffix"}\n')
            with self.assertRaises(AssertionError):
                canary_checker.assert_final_artifact_privacy([artifact])

    def test_identity_detected(self):
        identities = canary_checker.LOADER_PAUSE_IDENTITIES
        value = str(identities["child_pid"]).encode()
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "evil-id.json"
            artifact.write_bytes(b'{"note": "pad-' + value + b'-pad"}\n')
            with self.assertRaises(AssertionError):
                canary_checker.assert_final_artifact_privacy([artifact])

    def test_trace_line_leak_detected(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            line = b"GARBAGE-" + pin + b"-LINE\n"
            artifact = Path(directory) / "evil.output"
            artifact.write_bytes(b"CAPTURE privacy=allowlisted\n" + line)
            with self.assertRaises(AssertionError):
                canary_checker.assert_final_artifact_privacy([artifact])

    # -- Guard: real CLI, planted content, fixed message, zero bytes. --
    #
    # Each plant trips a validator that interpolates capture content into
    # its message; the exception escapes main() (no inner catch-all) and
    # the __main__ guard collapses it. The paired mutant proof reruns the
    # identical plant under Devin's exact mutant and must observe the leak.

    def test_capture_cli_schema_plant_collapses(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        secret = "WRONG-" + pin.decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile",
                {"schema": secret, "lane": "x", "evidence": {}},
                Path(directory), "schema-plant")
        self.assert_fixed_failure(code, stdout, stderr, [pin])

    def test_capture_cli_diagnostic_log_goes_to_file_only(self):
        # The attach flow's explicit file channel: the validator message
        # lands on disk (allowed there) while stdio stays collapsed.
        pin = canary_checker.fixture_sentinels()["PIN"]
        secret = "WRONG-" + pin.decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            output = directory / "evil.output"
            output.write_text(json.dumps(
                {"schema": secret, "lane": "x", "evidence": {}}))
            diagnostic = directory / "checker.diagnostic.log"
            stdout_log = directory / "diag.stdout.log"
            stderr_log = directory / "diag.stderr.log"
            with open(stdout_log, "wb") as out, open(stderr_log, "wb") as err:
                result = subprocess.run(
                    [sys.executable, "-I",
                     str(ROOT / "scripts/check-capture-evidence.py"),
                     "canary", "default-safe-profile", str(output), "64",
                     "--diagnostic-log", str(diagnostic)],
                    stdout=out, stderr=err, cwd=ROOT)
            stdout, stderr = stdout_log.read_bytes(), stderr_log.read_bytes()
            logged = diagnostic.read_bytes()
        self.assert_fixed_failure(result.returncode, stdout, stderr, [pin])
        self.assertIn(pin, logged)

    def test_canary_lanes_never_request_diagnostics(self):
        # The file channel is attach-only: no canary-lane invoker may pass
        # --diagnostic-log, or canary evidence diagnostics would reach disk
        # where a bounded dump could print them.
        allowed = {"scripts/check-capture-evidence.py",
                   "scripts/verify-attach-e2e.sh"}
        offenders = []
        for path in list((ROOT / "scripts").rglob("*.py")) + \
                list((ROOT / "scripts").rglob("*.sh")) + \
                list((ROOT / ".github/workflows").glob("*.yml")):
            rel = str(path.relative_to(ROOT))
            if rel in allowed:
                continue
            if "diagnostic-log" in path.read_text():
                offenders.append(rel)
        self.assertEqual(offenders, [])

    def test_diagnostic_log_is_write_only_reraise(self):
        self.assertEqual(_diagnostic_violations(
            "scripts/check-capture-evidence.py"), [])

    def test_capture_cli_mutant_leaks_schema_plant(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        secret = "WRONG-" + pin.decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            output = directory / "evil.output"
            output.write_text(json.dumps(
                {"schema": secret, "lane": "x", "evidence": {}}))
            code, stdout, stderr = run_mutant_cli(
                "scripts/check-capture-evidence.py",
                ["canary", "default-safe-profile", str(output), "64"],
                directory, "schema-plant")
        self.assertNotEqual(code, 0)
        self.assertIn(pin, stderr)
        self.assertNotEqual(stderr, (FIXED_FAILURE + "\n").encode())

    def _hostile_plant(self, directory, pin):
        entries = directory / "entries.json"
        entries.write_text("[]")
        manifest = directory / "manifest.json"
        manifest.write_text(json.dumps([{
            "name": "START", "oracle": "dump", "type": "hash",
            "file": str(entries)}]))
        log = directory / "workload.log"
        log.write_text(
            'P11SCOPE_POINTERS {"a": 1}\n'
            f'P11SCOPE_POINTERS {{"evil": "{pin.decode("ascii")}"}}\n')
        return manifest, log

    def test_canary_cli_hostile_plant_collapses(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            manifest, log = self._hostile_plant(directory, pin)
            code, stdout, stderr = run_hostile_cli(
                manifest, log, directory, "hostile-plant")
        self.assert_fixed_failure(code, stdout, stderr, [pin])

    def test_canary_cli_mutant_leaks_hostile_plant(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            manifest, log = self._hostile_plant(directory, pin)
            code, stdout, stderr = run_mutant_cli(
                "scripts/check-canary-evidence.py",
                ["--hostile-starts", str(manifest), str(log),
                 "4242", "64"],
                directory, "hostile-plant")
        self.assertNotEqual(code, 0)
        self.assertIn(pin, stderr)
        self.assertNotEqual(stderr, (FIXED_FAILURE + "\n").encode())

    def _qualify_plant(self, directory, pin):
        artifacts = directory / "artifacts"
        (artifacts / "observer").mkdir(parents=True)
        (artifacts / "e16-record.json").write_text(json.dumps({
            "schema": "p11scope/e16-qualification/v2",
            "campaign": "hinted-" + pin.decode("ascii")}))
        (artifacts / "observer" / "p11scope").write_bytes(b"")
        return artifacts

    def test_qualify_cli_campaign_plant_collapses(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            artifacts = self._qualify_plant(directory, pin)
            code, stdout, stderr = run_qualify_verify_cli(
                artifacts, directory, "campaign-plant")
        self.assert_fixed_failure(code, stdout, stderr, [pin])

    def test_qualify_cli_mutant_leaks_campaign_plant(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            artifacts = self._qualify_plant(directory, pin)
            code, stdout, stderr = run_mutant_cli(
                "scripts/qualify-e16-surfaces.py",
                ["verify", "--artifacts", str(artifacts)],
                directory, "campaign-plant")
        self.assertNotEqual(code, 0)
        self.assertIn(pin, stderr)
        self.assertNotEqual(stderr, (FIXED_FAILURE + "\n").encode())

    def _qualify_v3_plant(self, directory, pin):
        # A consistent system-mixed record (one run) whose capture holds
        # the PIN in a profile-v3 functions[] row; the artifact digest is
        # updated consistently. The row trips the release oracle with the
        # whole row in the message; the record embeds the re-derived cells
        # so verify reaches the tail that renders reasons into Unknown.
        import hashlib

        qualify = e16_qualify
        frozen = b"frozen-observer-fixture-bytes." * 16
        manifest = {
            "schema": qualify.PROVENANCE_SCHEMA,
            "source": {"revision": "a" * 40, "tree_clean": True,
                       "files": {rel: "b" * 64 for rel in qualify.BOUND_SOURCES}},
            "observer": {"sha256": hashlib.sha256(frozen).hexdigest(),
                         "size": len(frozen),
                         "rustc": ["rustc version 1.99.1 (fixture probe)"]},
            "release_rust_version": "1.99.1",
            "bpf_objects": [{"name": "p11scope-ebpf", "observer_offset": 0,
                             "size": 64,
                             "sha256": hashlib.sha256(frozen[0:64]).hexdigest()}],
        }
        row = {"module": None, "module_ambiguous": False,
               "module_unresolved": True,
               "calls": "prefix-" + pin.decode("ascii") + "-suffix"}
        capture = {"schema": qualify.PROFILE_SCHEMA, "functions": [row],
                   "evidence": {"completeness": "PARTIAL"}}
        capture_bytes = json.dumps(capture).encode()
        clean = {"launched": True, "signal": None, "exit_code": 0,
                 "timed_out": False,
                 "cleanup": {"error": None, "attempted": False}}
        participants = []
        for name in list(qualify.CELL_ORDER) + ["foreign-traffic"]:
            spec = qualify.FOREIGN if name == "foreign-traffic" \
                else qualify.SURFACES[name]
            participants.append({"name": name, "receipts": [],
                                 "hint": spec["hint"], "ready": {},
                                 **{k: v for k, v in clean.items()}})
        run = {"id": "system", "participants": participants,
               "observer": dict(clean),
               "timeline": {key: index
                            for index, key in enumerate(qualify.TIMELINE)}}
        files = {"system/capture.json": capture_bytes}
        derived = qualify.reduce_run(
            qualify.helpers(), "system-mixed", run, files, 10, 20)
        record = {"schema": qualify.SCHEMA, "campaign": "system-mixed",
                  "calls": 10, "foreign_calls": 20, "provenance": manifest,
                  "runs": [run], "cells": derived,
                  "files": {"system/capture.json":
                            hashlib.sha256(capture_bytes).hexdigest()}}
        artifacts = directory / "v3-artifacts"
        (artifacts / "observer").mkdir(parents=True)
        (artifacts / "e16-record.json").write_text(json.dumps(record))
        (artifacts / "observer" / "p11scope").write_bytes(frozen)
        (artifacts / "system").mkdir(exist_ok=True)
        (artifacts / "system" / "capture.json").write_bytes(capture_bytes)
        return artifacts

    def test_qualify_cli_v3_row_plant_collapses(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            artifacts = self._qualify_v3_plant(directory, pin)
            code, stdout, stderr = run_qualify_verify_cli(
                artifacts, directory, "v3-row-plant")
        self.assert_fixed_failure(code, stdout, stderr, [pin])

    def _dump_plant(self, directory, pin):
        # The reader/object path check echoes the operator path into the
        # RuntimeError; capture-content raises need live BPF maps, but the
        # guard site is input-agnostic and structurally pinned.
        secret = pin.decode("ascii")
        return ["999999", str(directory / "dump-out"), "case", "0", "1",
                f"/nonexistent-{secret}-reader",
                f"/nonexistent-{secret}-object"]

    def test_dump_cli_reader_plant_collapses(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            code, stdout, stderr = run_dump_cli(
                self._dump_plant(directory, pin), directory, "dump-plant")
        self.assert_fixed_failure(code, stdout, stderr, [pin])

    def test_dump_cli_mutant_leaks_reader_plant(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            code, stdout, stderr = run_mutant_cli(
                "scripts/dump-owned-bpf-maps.py",
                self._dump_plant(directory, pin), directory, "dump-plant")
        self.assertNotEqual(code, 0)
        self.assertIn(pin, stderr)
        self.assertNotEqual(stderr, (FIXED_FAILURE + "\n").encode())

    def test_qualify_cli_mutant_leaks_v3_row_plant(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            artifacts = self._qualify_v3_plant(directory, pin)
            code, stdout, stderr = run_mutant_cli(
                "scripts/qualify-e16-surfaces.py",
                ["verify", "--artifacts", str(artifacts)],
                directory, "v3-row-plant")
        self.assertNotEqual(code, 0)
        self.assertIn(pin, stderr)
        self.assertNotEqual(stderr, (FIXED_FAILURE + "\n").encode())

    @staticmethod
    def _detail_fragment(rv_counts):
        return {"events": [], "detail": {
            "scope": "detail", "unit": "calls", "mode": "counts",
            "detail_generation": 0, "mode_mixed": False,
            "rows": [{"slot": 0, "object": 0, "file_offset": 0, "entered": 0,
                      "returned": 0, "errors": 0, "rv_counts": rv_counts}]}}

    # -- Mechanical self-check: every emit site is pinned. --
    #
    # Any print, stream write or process exit outside the pinned sets below
    # fails this test before it can ship: a re-enabled diagnostic, a new
    # log line echoing capture content, or a bypassed emit call cannot land
    # without explicitly extending this pin (with a documented rationale).
    # Validator *messages* need no pinning: they are never printed, since
    # every guarded __main__ block is exactly the guard call (pinned
    # structurally below), which the real-CLI byte-search tests verify.

    def test_emit_sites_pinned(self):
        for rel, expected in _EMIT_PIN.items():
            with self.subTest(rel=rel):
                self.assertEqual(_emit_sites(rel), expected)
        with self.subTest(rel="scripts/check-capture-evidence.py"):
            self.assertEqual(_capture_print_shapes(), [])

    def test_entry_point_is_exact_guard_call(self):
        for rel in _GUARDED_SCRIPTS:
            with self.subTest(rel=rel):
                self.assertEqual(_entry_violations(rel), [])

    def test_capture_readers_are_guarded_or_allowlisted(self):
        discovered = _discover_capture_readers()
        self.assertTrue(discovered, "discovery found no readers at all")
        for rel in sorted(discovered):
            with self.subTest(rel=rel):
                if rel in _GUARDED_SCRIPTS:
                    self.assertEqual(_entry_violations(rel), [])
                else:
                    self.assertIn(
                        rel, _CAPTURE_READER_ALLOWLIST,
                        f"new capture-reading script {rel}: guard its entry "
                        "or allowlist it with an audited reason")
        for rel in sorted(_CAPTURE_READER_ALLOWLIST):
            with self.subTest(rel=f"allowlist:{rel}"):
                self.assertIn(rel, discovered,
                              f"allowlist row {rel} matches no discovery "
                              "signal (stale or mistyped)")
                self.assertTrue(_CAPTURE_READER_ALLOWLIST[rel].strip(),
                                f"allowlist row {rel} has no reason")

    def test_no_traceback_or_raw_stream_writes(self):
        for rel in list(_EMIT_PIN) + [r for r in _GUARDED_SCRIPTS
                                      if r not in _EMIT_PIN]:
            with self.subTest(rel=rel):
                self.assertEqual(_bypass_violations(rel), [])


def _norm(node, src):
    return " ".join(ast.get_source_segment(src, node).split())


def _emit_sites(rel):
    """Multiset of (function, normalized-statement) for every emit site."""
    src = (ROOT / rel).read_text()
    tree = ast.parse(src)
    sites = Counter()

    class Visit(ast.NodeVisitor):
        def __init__(self):
            self.func = []

        def visit_FunctionDef(self, node):
            self.func.append(node.name)
            self.generic_visit(node)
            self.func.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def located(self, node, kind):
            func = self.func[-1] if self.func else "<module>"
            sites[(func, kind, _norm(node, src))] += 1

        def visit_Call(self, node):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else ""
            if name == "print":
                self.located(node, "print")
            if name in ("SystemExit", "exit", "quit") or (
                    isinstance(func, ast.Attribute) and func.attr == "exit"):
                self.located(node, "exit")
            if isinstance(func, ast.Attribute) and func.attr in ("write", "writelines"):
                self.located(node, "write")
            self.generic_visit(node)

    Visit().visit(tree)
    return sites


# Every print/stream-write/exit in the canary body scripts, with the reason
# each is safe to emit. check-capture-evidence.py is omitted: it has no
# print/write/exit sites outside self_test (verified below), and all of
# those are constant OK labels or lane/name loop labels over fixed
# synthetic fixtures, so they are pinned by shape instead.
_EMIT_PIN = {
    "scripts/check-canary-evidence.py": Counter({
        # Usage prologue: static text, runs before any capture byte is read.
        ("main", "print", 'print("usage: check-canary-evidence.py [--object-attributes=MODE] MODE ... BITS", file=sys.stderr)'): 2,
        ("main", "print", 'print("usage: check-canary-evidence.py --object-pilot WORK BITS", file=sys.stderr)'): 1,
        # Operator argv echoes (mode string / bit width); the operator's own
        # input, emitted before any capture file is opened.
        ("main", "print", "print(error, file=sys.stderr)"): 2,
        # Self-test pass labels; synthetic fixtures only.
        ("assert_object_pilot", "print", 'print("object canary pilot OK: 2 cells; no ordinary or safe-policy alias leak")'): 1,
        ("main", "print", 'print("--self-test asserts FULL bytes; it runs in present mode only", file=sys.stderr)'): 1,
        ("main", "print", 'print("a fabricated cgroup_array value is never a refusal: OK")'): 1,
        ("main", "print", 'print("canary lane assertion self-test: OK")'): 1,
        ("main", "print", 'print("every owned map is a scanned canary surface: OK")'): 1,
        ("main", "print", 'print("full CallStart safe defaults self-test: OK")'): 1,
        ("main", "print", 'print("loader/pause identity scanner self-test: OK")'): 1,
        ("main", "print", 'print("loader/pause structural field checks: OK")'): 1,
        ("main", "print", 'print("object-attributes mode gate: OK")'): 1,
        ("main", "print", 'print("owned map inventory routes every map by type: OK")'): 1,
        ("main", "print", 'print("owned map surface mutations are all rejected: OK")'): 1,
        ("main", "print", 'print("raw binary alias scanner self-test: OK")'): 1,
        ("main", "print", 'print("raw policy oracle self-test: OK")'): 1,
        ("main", "print", 'print("scan-only hostile output contract: OK")'): 1,
        ("main", "print", 'print("target-width scalar oracles: OK")'): 1,
        ("main", "print", 'print("unsafe raw template oracle self-test: OK")'): 1,
        # Sentinel family name from the closed expected set (asserted inside
        # fixture_sentinels before this loop runs), never the value.
        ("main", "print", 'print(f"scanner sentinel OK: {family}")'): 1,
        # Constructed temp path of the positive-control file, not content.
        ("main", "print", 'print(f"positive control OK: scanner found PIN in {control}")'): 1,
        # Pass summary: a lane count plus static text.
        ("main", "print", 'print(f"canary matrix OK: {len(all_lanes)} lanes; no ordinary or safe-policy alias leak")'): 1,
        # The single CLI entry: failures collapse inside guarded_main.
        ("<module>", "exit", "SystemExit(guarded_main(main))"): 1,
    }),
    "scripts/capture-stopped-canary.py": Counter({
        # Trusted code locations (fixed script names + line numbers).
        ("report_failure_locations", "print", 'print(f\'canary-failure-location: {script}:{line}\', file=sys.stderr)'): 1,
        # Host facts (uname release label + configured seconds), not capture content.
        ("run", "print", "print(f'CANARY_READY_BOUND_DECLARED kernel={declared_kernel_label(release)} seconds={ready_seconds}', flush=True)"): 1,
        # Sanitized coordinator issues (phase:Kind labels only, never values).
        ("main", "print", "print(f'capture-stopped-canary: {error}', file=sys.stderr)"): 1,
        # Constructed staging manifest path.
        ("main", "print", "print(f'stopped canary manifest: {result}')"): 1,
        ("<module>", "exit", "sys.exit(main())"): 1,
        # Staging-only artifact writes (workdir stage/out_dir); never
        # receipt/, public/ or the uploaded logs.
        ("write", "write", "stream.write(raw)"): 1,
        ("acquire", "write", "self.files.write(evidence.ring_raw_path(self.files.stage / cfg.lane, name), raw)"): 1,
        ("acquire", "write", "self.files.write(self.files.stage / f'mapdump_{item[\"name\"]}_{cfg.lane}.bin', raw)"): 1,
        ("acquire", "write", "self.files.write(self.files.stage / f'mapdump_{item[\"name\"]}_{cfg.lane}.json', raw)"): 2,
        ("acquire", "write", "self.files.write(self.files.stage / self.receipt_name, encoded(receipt))"): 1,
        ("publish", "write", "self.files.write(staged_manifest, encoded(final))"): 1,
    }),
    "scripts/_canary_emit.py": Counter({
        ("emit_privacy_failure", "print",
         "print(render_privacy_failure(hits=hits, files=files), file=sys.stderr)"): 1,
        ("emit_privacy_failure", "exit", "SystemExit(1)"): 1,
    }),
    "scripts/qualify-e16-surfaces.py": Counter({
        # The single CLI entry: failures collapse inside guarded_main.
        ("<module>", "exit", "SystemExit(guarded_main(main))"): 1,
        # Pre-capture root refusal: constant operator instructions plus
        # the OPERATOR_COMMAND constant; exits via the integer below.
        ("command_run", "print", 'print("run needs root; use: " + " ".join(OPERATOR_COMMAND) + " ...", file=sys.stderr)'): 1,
        ("command_run", "exit", "SystemExit(1)"): 1,
        # Pass-only summaries (printed after verify_record succeeds, so
        # every cell verdict is PASS and every reasons list is empty).
        ("command_run", "print", 'print(json.dumps({**summary, "record": str(private.path / "e16-record.json")}, sort_keys=True))'): 1,
        ("command_verify", "print", "print(json.dumps(summary, sort_keys=True))"): 1,
        # Provenance publisher output: operator path, source revision and
        # observer digest labels.
        ("command_provenance", "print", 'print(json.dumps({"provenance": str(out), "revision": manifest["source"]["revision"], "observer_sha256": manifest["observer"]["sha256"]}, sort_keys=True))'): 1,
        # Provenance file newline (operator --out, O_EXCL manifest JSON).
        ("command_provenance", "write", 'stream.write("\\n")'): 1,
        # Self-test pass labels; synthetic fixtures only.
        ("self_test", "print", 'print("qualify-e16-surfaces self-test")'): 1,
        ("self_test", "print", 'print("qualify-e16-surfaces self-test: PASS")'): 1,
        ("self_test_model", "print", 'print(" model: identity/offset reduction, foreign and refusal binding ok")'): 1,
        ("self_test_fixtures", "print", 'print(" fixtures: six drivers, hold protocol, pre-GO receipts and ledgers ok")'): 1,
        # Self-test child driving: single synthetic control bytes.
        ("self_test_fixtures", "write", 'process.stdin.write(b"G")'): 1,
        ("self_test_fixtures", "write", 'process.stdin.write(b"X")'): 1,
        # Runtime fixture control byte to a held child stdin pipe.
        ("send", "write", "self.process.stdin.write(byte)"): 1,
        # Private-root file bytes (mode 0o600).
        ("write_bytes", "write", "os.write(fd, view)"): 1,
    }),
    "scripts/dump-owned-bpf-maps.py": Counter({
        # The single CLI entry: failures collapse inside guarded_main.
        ("<module>", "exit", "SystemExit(guarded_main(main))"): 1,
        # Usage raise: message-carrying, so the guard collapses it to
        # the fixed line (usage wart shared with check-capture-evidence).
        ("main", "exit", 'SystemExit( f"usage: {sys.argv[0]} OBSERVER_PID OUT_DIR LABEL MIN_START_ENTRIES " "EXPECTED_START_MAX TASK_STORAGE_READER TASK_STORAGE_OBJECT" )'): 1,
        # Pass summary: operator pid plus map/entry counts, no content.
        ("main", "print", 'print( f"observer pid {pid}: dumped {len(manifest)} owned maps; " f"START id={start[\'id\']} max_entries={start[\'max_entries\']}" )'): 1,
        # Refusal-probe pass label; constant plus the ENOTSUPP constant.
        ("refusal_probe", "print", 'print(f"cgroup_array userspace lookup is refused ENOTSUPP={ENOTSUPP}: OK")'): 1,
        # Self-test pass labels; synthetic fixtures only.
        ("self_test", "print", 'print("EVENTS ringbuf build guard: OK")'): 1,
        ("self_test", "print", 'print("PROC_EPOCH record shape validation: OK")'): 1,
        ("self_test", "print", 'print("a cgroup_array is never dumpable, even empty: OK")'): 1,
        ("self_test", "print", 'print("a refused lookup records the kernel errno and never a value: OK")'): 1,
        ("self_test", "print", 'print("dump-owned-bpf-maps self-test: OK")'): 1,
        ("self_test", "print", 'print("every owned ringbuf routes to the mmap oracle: OK")'): 1,
        ("self_test", "print", 'print("nonzero valid JSON rejected: OK")'): 1,
        ("self_test", "print", 'print("ordinary dump list validation: OK")'): 1,
        ("self_test", "print", 'print("receipt breaks a planted hardlink: OK")'): 1,
        ("self_test", "print", 'print("receipt fresh write is 0600: OK")'): 1,
        ("self_test", "print", 'print("receipt re-run overwrites a stale receipt: OK")'): 1,
        ("self_test", "print", 'print("receipt refuses a planted symlink: OK")'): 1,
        # Self-test hardlink/symlink victims; constant synthetic bytes.
        ("self_test", "write", 'open(hard_victim, "w").write("precious")'): 1,
        ("self_test", "write", 'open(victim, "w").write("precious")'): 1,
        # Receipt file bodies (0600 from creation).
        ("write_binary_receipt", "write", "handle.write(value)"): 1,
        ("write_receipt", "write", "handle.write(text)"): 1,
    }),
}

# check-capture-evidence.py prints only inside self_test: constant OK labels
# plus lane/name loop labels over fixed synthetic lane lists. Any print
# anywhere else, or any new interpolation shape, fails the pin.
_CAPTURE_SELF_TEST_PRINTS = Counter({
    (): 104,
    ("lane",): 16,
    ("lane", "past"): 1,
    ("lane", "label"): 1,
})


def _capture_print_shapes():
    """(func, interpolation-root-tuple) multiset of every print call."""
    rel = "scripts/check-capture-evidence.py"
    tree = ast.parse((ROOT / rel).read_text())
    shapes = Counter()

    class Visit(ast.NodeVisitor):
        def __init__(self):
            self.func = []

        def visit_FunctionDef(self, node):
            self.func.append(node.name)
            self.generic_visit(node)
            self.func.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Call(self, node):
            func = node.func
            if isinstance(func, ast.Name) and func.id == "print":
                fn = self.func[-1] if self.func else "<module>"
                if fn != "self_test":
                    shapes[("!!" + fn,)] += 1
                else:
                    for arg in node.args:
                        roots = []
                        for part in ast.walk(arg):
                            if isinstance(part, ast.FormattedValue):
                                target = part.value
                                while isinstance(target, (ast.Subscript, ast.Attribute)):
                                    target = target.value
                                roots.append(target.id if isinstance(target, ast.Name)
                                             else type(target).__name__)
                        shapes[tuple(roots)] += 1
            self.generic_visit(node)

    Visit().visit(tree)
    problems = []
    for shape in shapes:
        if shape and shape[0].startswith("!!"):
            problems.append(f"print outside self_test: {shape}")
    for shape, count in _CAPTURE_SELF_TEST_PRINTS.items():
        if shapes[shape] != count:
            problems.append(f"shape {shape}: want {count}, got {shapes[shape]}")
    for shape in shapes:
        if (shape and not shape[0].startswith("!!")
                and shape not in _CAPTURE_SELF_TEST_PRINTS):
            problems.append(f"unpinned shape: {shape}")
    return problems


_GUARDED_SCRIPTS = (
    "scripts/check-capture-evidence.py",
    "scripts/check-canary-evidence.py",
    "scripts/qualify-e16-surfaces.py",
    "scripts/dump-owned-bpf-maps.py",
)


# Artifacts whose bytes a script opens, and loader modules a script pulls
# capture bytes through. A script under scripts/ naming either is a
# capture reader: it fails this test until it is guarded (exact entry)
# or allowlisted below with an audited reason. Docstrings are excluded
# (prose, not opens); dynamic argv paths without domain vocabulary escape
# static discovery and stay a review obligation.
_CAPTURE_ARTIFACTS = (
    "capture.json", "e16-record.json", "e16-verdict.json", "ledger.json",
    "receipt-", "mapdump_", "driver.stderr", "workload.log",
)
_CAPTURE_LOADERS = (
    "dump-owned-bpf-maps.py", "check-capture-evidence.py",
    "check-canary-evidence.py", "qualify-e16-surfaces.py",
    "system-scope-receipt.py", "system-scope-measure.py",
    "capture-stopped-canary.py",
)


def _code_strings(path):
    """String constants outside docstrings."""
    tree = ast.parse(path.read_text())
    docs = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef)):
            body = node.body
            if (body and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                docs.add(id(body[0].value))
    return [node.value for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str) and id(node) not in docs]


def _discover_capture_readers():
    """Every script under scripts/ that opens capture artifacts or loads
    capture loaders, plus any loader such a script loads (one hop)."""
    flagged = set()
    for path in sorted((ROOT / "scripts").rglob("*.py")):
        rel = str(path.relative_to(ROOT))
        strings = _code_strings(path)
        if (any(any(artifact in text for text in strings)
                   for artifact in _CAPTURE_ARTIFACTS)
                or any(Path(text).name in _CAPTURE_LOADERS for text in strings)):
            flagged.add(rel)
    for rel in list(flagged):
        for text in _code_strings(ROOT / rel):
            if Path(text).name in _CAPTURE_LOADERS:
                candidate = f"scripts/{Path(text).name}"
                if (ROOT / candidate).is_file():
                    flagged.add(candidate)
    return flagged


# Flagged but not guarded, each with its audited output contract. The
# guarded scripts (above) plus the sanitized producer are the only paths
# that handle forbidden bytes (payload, pointers, keys); everything below
# handles allowlisted rows, ledger protocol lines, issuance records, or
# harness IO, and prints counts, labels, verdicts, or harness diagnostics.
_CAPTURE_READER_ALLOWLIST = {
    "scripts/capture-stopped-canary.py":
        "capture producer; sanitize-at-site (BaseException to phase:Kind "
        "labels, pinned); collapsing would blind capture triage.",
    "scripts/check-subset-oracle.py":
        "subset oracle; loads the evidence oracle for terminal counter "
        "checks; prints counts/labels; validator messages quote counters "
        "and attach labels.",
    "scripts/fixtures/soak-observer-stub.py":
        "soak-test observer stub; the loader string is --help prose; "
        "prints static labels and operator argv.",
    "scripts/ci/joint_stop_verdict.py":
        "joint verdict renderer over harness cell logs; prints verdict "
        "fields with bounded repr excerpts (300 chars) plus IO errors.",
    "scripts/inventory-native-oracle.py":
        "capacity/inventory oracle over ledgers and receipts; diagnostics "
        "quote ledger validator text (harness pids/labels); ledgers carry "
        "protocol lines, not call arguments.",
    "scripts/lane-build-release-oracle-1.py":
        "synthetic receipt-case matrix oracle (import-only, silent); "
        "receipt- is matrix prose; checker strings are framed transcripts, "
        "never loads.",
    "scripts/lane-induced-gaps-oracle-6.py":
        "synthetic receipt-case matrix checker (top-level, silent unless "
        "rows mismatch); no capture reads.",
    "scripts/lane-receipt-lane16-oracle-1.py":
        "synthetic receipt-case matrix oracle (import-only, silent); no "
        "capture reads.",
    "scripts/public-cli-oracle.py":
        "public CLI oracle; loads the evidence oracle in-process; prints "
        "a verdict JSON whose detail quotes validator text over "
        "allowlisted rows plus harness IO errors.",
    "scripts/qualify-abi-execution.py":
        "ABI campaign driver over fixture ledgers; prints counts and "
        "verdicts with static ledger-refusal labels; the workload.log "
        "path is passed to the fixture, never read.",
    "scripts/qualify-automatic-exec.py":
        "automatic-exec oracle; prints counts and verdicts; errors are "
        "backend labels and independent-evidence key/position labels; "
        "evaluate_* never raises on evidence input.",
    "scripts/qualify-cgroup-trace.py":
        "cgroup trace oracle over ledgers; prints selected count keys; "
        "errors are ledger validator diagnostics.",
    "scripts/qualify-object-journal.py":
        "test-driven journal oracle (no lane invoker); stub provider plus "
        "frozen ledger; prints harness diagnostics.",
    "scripts/qualify-return-probe-admission.py":
        "return-probe oracle; calls evidence validators in-process "
        "(diagnostics quote allowlisted rows); Refused paths are static.",
    "scripts/qualify-task-storage-canary.py":
        "seed qualification; loads the stopped-canary coordinator for "
        "file/receipt infrastructure; prints the issuance document "
        "(paths/digests/counts) plus harness errors.",
    "scripts/release-matrix-contract.py":
        "staging contractor; names capture artifacts without opening "
        "(hash/copy by name); checker children run guarded; inventory "
        "raises quote labels.",
    "scripts/run-first-use-sweep.py":
        "sweep driver; prints verdicts and counts; SweepError quotes "
        "argv/paths/labels.",
    "scripts/runner_inputs.py":
        "staging declaration; loader strings are staged-file lists, "
        "never loads; prints staging metadata.",
    "scripts/system-scope-measure.py":
        "scope measurement; imports oracle COUNTERS constants only; "
        "prints counts/verdicts plus import errors.",
    "scripts/system-scope-soak-oracle.py":
        "soak oracle; prints verdict labels with count/timing details; "
        "errors are harness IO.",
    "scripts/system-scope-supervisor.py":
        "child supervisor; prints process-management errors; pids are "
        "recorded to receipts, not printed.",
    "scripts/system_first_use_receipt.py":
        "receipt helper (import-only, silent).",
    "scripts/task-1.6-lane-a.py":
        "timing lane driver; loads measure aggregation; prints "
        "counts/labels/verdicts.",
    "scripts/verify-system-test-manifest.py":
        "static closure-catalog validator; quotes finding IDs/labels.",
    "scripts/system-scope-receipt.py":
        "receipt validator; errors quote receipt issuance fields "
        "(harness pids/digests) plus IO errors.",
}


def _diagnostic_violations(rel):
    """The diagnostic channel writes best-effort to disk, then re-raises.

    main() may catch Exception only to record str(error) at the explicit
    path and re-raise: no print, no swallowed failure, no changed exit.
    The writer swallows only IO/encoding errors and opens write-only.
    """
    src = (ROOT / rel).read_text()
    tree = ast.parse(src)
    problems = []
    mains = [node for node in ast.walk(tree)
             if isinstance(node, ast.FunctionDef) and node.name == "main"]
    writers = [node for node in ast.walk(tree)
               if isinstance(node, ast.FunctionDef)
               and node.name == "_write_diagnostic_log"]
    if len(mains) != 1 or len(writers) != 1:
        return [f"{rel}: want one main and one _write_diagnostic_log"]
    tries = [node for node in ast.walk(mains[0]) if isinstance(node, ast.Try)]
    if len(tries) != 1 or len(tries[0].handlers) != 1:
        problems.append(f"{rel}: main wants exactly one guarded try")
        return problems
    handler = tries[0].handlers[0]
    if not (isinstance(handler.type, ast.Name) and handler.type.id == "Exception"):
        problems.append(f"{rel}: main must catch exactly Exception")
    kinds = [type(stmt).__name__ for stmt in handler.body]
    if kinds != ["Expr", "Raise"] or handler.body[1].exc is not None:
        problems.append(f"{rel}: handler must write then bare-raise, got {kinds}")
    else:
        call = handler.body[0].value
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                and call.func.id == "_write_diagnostic_log"):
            problems.append(f"{rel}: handler must call _write_diagnostic_log")
    for node in ast.walk(mains[0]):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "print":
            problems.append(f"{rel}: main prints (diagnostics go to the file)")
        if isinstance(node, ast.Return) and node.value is not None:
            problems.append(f"{rel}: main returns a code from the guarded path")
    writer = writers[0]
    wtries = [node for node in ast.walk(writer) if isinstance(node, ast.Try)]
    if len(wtries) != 1 or len(wtries[0].handlers) != 1:
        problems.append(f"{rel}: writer wants exactly one guarded try")
        return problems
    caught = wtries[0].handlers[0].type
    names = sorted(e.id for e in caught.elts) if isinstance(caught, ast.Tuple) else []
    if names != ["OSError", "UnicodeError"]:
        problems.append(f"{rel}: writer must swallow only OSError/UnicodeError")
    for node in ast.walk(writer):
        if isinstance(node, (ast.Raise, ast.Call)) and (
                isinstance(node, ast.Raise)
                or (isinstance(node.func, ast.Name) and node.func.id == "print")):
            problems.append(f"{rel}: writer must never raise or print")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "open":
            modes = [kw.value.value for kw in node.keywords if kw.arg == "mode"]
            if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                modes.append(node.args[1].value)
            if modes != ["w"]:
                problems.append(f"{rel}: diagnostic file must open write-only")
    return problems


def _entry_violations(rel):
    """__main__ must be exactly `raise SystemExit(guarded_main(main))`."""
    src = (ROOT / rel).read_text()
    tree = ast.parse(src)
    problems = []
    blocks = [node for node in ast.walk(tree)
              if isinstance(node, ast.If)
              and isinstance(node.test, ast.Compare)
              and isinstance(node.test.left, ast.Name)
              and node.test.left.id == "__name__"]
    if len(blocks) != 1:
        return [f"{rel}: want exactly one __main__ block, got {len(blocks)}"]
    block = blocks[0]
    if block.orelse:
        problems.append(f"{rel}: __main__ block has an else branch")
    if len(block.body) != 1:
        problems.append(
            f"{rel}: __main__ body has {len(block.body)} statements, want 1")
    else:
        got = " ".join(ast.get_source_segment(src, block.body[0]).split())
        if got != _GUARD_LINE:
            problems.append(f"{rel}: __main__ body is {got!r}")
    imported = any(
        isinstance(node, ast.ImportFrom) and node.module == "_canary_emit"
        and any(alias.name == "guarded_main" for alias in node.names)
        for node in ast.walk(tree))
    if not imported:
        problems.append(f"{rel}: guarded_main is not imported from _canary_emit")
    return problems


def _bypass_violations(rel):
    """No traceback/raw-stream machinery that could bypass the emit gate."""
    src = (ROOT / rel).read_text()
    tree = ast.parse(src)
    problems = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "traceback":
                    problems.append(f"{rel}:{node.lineno} imports traceback")
        elif isinstance(node, ast.ImportFrom) and node.module == "traceback":
            problems.append(f"{rel}:{node.lineno} imports traceback")
        elif isinstance(node, ast.Attribute) and node.attr in (
                "print_exc", "format_exc", "format_exception", "print_exception"):
            problems.append(f"{rel}:{node.lineno} traceback printer {node.attr}")
        elif isinstance(node, ast.Attribute) and node.attr == "write" \
                and isinstance(node.value, ast.Attribute) \
                and node.value.attr in ("stdout", "stderr"):
            problems.append(f"{rel}:{node.lineno} raw stream write")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id in ("input", "eval", "exec", "breakpoint"):
            problems.append(f"{rel}:{node.lineno} call {node.func.id}")
    return problems


if __name__ == "__main__":
    unittest.main()
